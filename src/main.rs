//! mtcap — live packet capture from MikroTik routers into Wireshark.

mod act;
mod api;
mod capture;
mod cli;
mod config;
mod diagnostics;
mod geo;
mod library;
mod multi;
mod report;
mod secret;
mod session;
mod tui;
mod view;

use api::{Api, Row};
use cli::{interactive, on_path, pick_device, Opts, View};
use config::{Config, Device, Preset};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::IsTerminal;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: i32) {
    STOP.store(true, Ordering::SeqCst);
}

extern "C" {
    fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
}

// ---------- router ----------

fn password_for(device: &Device) -> Result<(String, bool), String> {
    if let Ok(password) = std::env::var("MTCAP_PASSWORD") {
        return Ok((password, false));
    }
    if let Some(password) = secret::lookup(&device.name) {
        return Ok((password, true));
    }
    if !interactive() {
        return Err(format!(
            "no stored password for {}: run mtcap in a terminal once, or set MTCAP_PASSWORD",
            device.name
        ));
    }
    Ok((
        secret::prompt(&format!("password for {}@{}: ", device.user, device.host))?,
        false,
    ))
}

fn login(mut api: Api, device: &Device, password: &str) -> Result<Api, String> {
    api.login(&device.user, password)
        .map_err(|e| format!("login to {} failed: {e}", device.name))?;
    Ok(api)
}

fn connect(device: &Device, password: &str) -> Result<Api, String> {
    login(Api::connect(device)?, device, password)
}

/// Connects, asking for the password when needed and offering to remember it.
fn open(device: &Device) -> Result<(Api, String), String> {
    let transport = Api::connect(device)?;
    let (password, stored) = password_for(device)?;
    let api = login(transport, device, &password).map_err(|e| {
        if stored {
            format!(
                "{e} (the stored password was used; `mtcap forget {}` removes it)",
                device.name
            )
        } else {
            e
        }
    })?;
    if !stored
        && std::env::var_os("MTCAP_PASSWORD").is_none()
        && interactive()
        && secret::ask_yes("remember this password?")
    {
        match secret::store(&device.name, &password) {
            Some(place) => eprintln!(
                "mtcap: kept in {place}; `mtcap forget {}` removes it",
                device.name
            ),
            None => eprintln!(
                "mtcap: neither a keyring nor systemd-creds could keep it; it will be asked again"
            ),
        }
    }
    Ok((api, password))
}

fn token() -> Result<String, String> {
    let mut bytes = [0; 16];
    openssl::rand::rand_bytes(&mut bytes).map_err(|e| e.to_string())?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

fn private_dir(dir: &Path) -> std::io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

fn new_file(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

fn lock_exclusive(file: &fs::File, nonblocking: bool) -> std::io::Result<()> {
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    let operation = if nonblocking {
        LOCK_EX | LOCK_NB
    } else {
        LOCK_EX
    };
    loop {
        if unsafe { flock(file.as_raw_fd(), operation) } == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

// ---------- viewer ----------

fn resolve_view(opts: &Opts, saving: bool) -> Result<View, String> {
    let gui =
        std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some();
    let view = match opts.view {
        View::Auto if gui && on_path("wireshark") => View::Wireshark,
        View::Auto if on_path("tshark") => View::Tshark,
        View::Auto => View::None,
        chosen => chosen,
    };
    if view == View::None && !saving {
        return Err("nothing to do with the packets: neither a viewer nor a file".into());
    }
    Ok(view)
}

/// A Wireshark profile whose filter toolbar has one button per preset.
fn write_profile(presets: &[Preset]) -> bool {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    let dir = home
        .join(".config")
        .join("wireshark")
        .join("profiles")
        .join("mtcap");
    let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let mut text =
        String::from("# Generated by mtcap from its presets; rewritten at every start.\n");
    for p in presets.iter().filter(|p| !p.display.is_empty()) {
        text.push_str(&format!(
            "\"TRUE\",\"{}\",\"{}\",\"{}\"\n",
            quote(&p.name),
            quote(&p.display),
            quote(&p.about)
        ));
    }
    fs::create_dir_all(&dir)
        .and_then(|_| fs::write(dir.join("dfilter_buttons"), text))
        .is_ok()
}

fn spawn_viewer(
    view: View,
    display: &str,
    presets: &[Preset],
    raw: bool,
) -> Result<Option<Child>, String> {
    let mut cmd = match view {
        View::Wireshark => {
            let mut cmd = Command::new("wireshark");
            cmd.args(["-k", "-i", "-"]);
            if write_profile(presets) {
                cmd.args(["-C", "mtcap"]);
            }
            if let Some(option) = geo::tshark_option() {
                cmd.args(["-o", &option]);
            }
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
            cmd
        }
        View::Tshark => {
            let mut cmd = Command::new("tshark");
            cmd.args(["-Q", "-l", "-i", "-"]);
            // no name lookups, except in the local country and owner databases
            match geo::tshark_option() {
                Some(option) => cmd.args(["-N", "g", "-o", &option]),
                None => cmd.arg("-n"),
            };
            if raw {
                // -Q also silences the packet lines unless they are asked for explicitly
                cmd.arg("-P");
            } else {
                // fields for our own layout
                cmd.args(["-T", "fields", "-E", "occurrence=a", "-E", "aggregator=|"]);
                for field in view::FIELDS {
                    cmd.args(["-e", field]);
                }
                cmd.stdout(Stdio::piped());
            }
            cmd
        }
        _ => return Ok(None),
    };
    if !display.is_empty() {
        cmd.args(["-Y", display]);
    }
    // own process group: Ctrl-C must reach us first, so that the viewer gets the last packets
    cmd.stdin(Stdio::piped()).process_group(0);
    cmd.spawn()
        .map(Some)
        .map_err(|e| format!("cannot start the viewer: {e}"))
}

/// Names for the terminal view: the router's own addresses and DHCP leases, then the config's.
fn host_names(
    api: Option<&mut Api>,
    device: Option<&Device>,
    config: &Config,
) -> HashMap<String, String> {
    let mut names = HashMap::new();
    let mut leases = Vec::new();
    if let (Some(api), Some(device)) = (api, device) {
        for row in api
            .run(&["/ip/address/print", "=.proplist=address"])
            .unwrap_or_default()
        {
            if let Some(address) = row.get("address").and_then(|a| a.split('/').next()) {
                names.insert(address.to_string(), device.name.clone());
            }
        }
        for row in api
            .run(&[
                "/ip/dhcp-server/lease/print",
                "=.proplist=address,host-name,comment",
            ])
            .unwrap_or_default()
        {
            let name = ["host-name", "comment"]
                .iter()
                .filter_map(|k| row.get(*k))
                .map(|n| n.trim())
                .find(|n| !n.is_empty());
            if let (Some(address), Some(name)) = (row.get("address"), name) {
                leases.push((
                    address.clone(),
                    name.chars().filter(|c| !c.is_control()).collect::<String>(),
                ));
            }
        }
    }
    names.extend(distinct(leases));
    names.extend(
        config
            .hosts
            .iter()
            .map(|(address, name)| (address.clone(), name.clone())),
    );
    names
}

/// Hosts that gave the same name are told apart by the last part of the address: name-25.
fn distinct(leases: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut shared: HashMap<String, u32> = HashMap::new();
    for (_, name) in &leases {
        *shared.entry(name.to_lowercase()).or_default() += 1;
    }
    leases
        .into_iter()
        .map(|(address, name)| {
            let tail = address.rsplit(['.', ':']).next().unwrap_or("").to_string();
            let name = if shared[&name.to_lowercase()] > 1 {
                format!("{name}-{tail}")
            } else {
                name
            };
            (address, name)
        })
        .collect()
}

/// `--ip` takes a host name too: the exact name, or a part of it when only one host has it.
fn resolve_host(value: &str, names: &HashMap<String, String>) -> Result<String, String> {
    if value
        .split('/')
        .next()
        .is_some_and(|a| a.parse::<IpAddr>().is_ok())
    {
        return Ok(value.to_string());
    }
    let wanted = value.to_lowercase();
    let mut exact: Vec<(&String, &String)> = names
        .iter()
        .filter(|(_, n)| n.to_lowercase() == wanted)
        .collect();
    if exact.is_empty() {
        exact = names
            .iter()
            .filter(|(_, n)| n.to_lowercase().contains(&wanted))
            .collect();
    }
    exact.sort();
    match exact.as_slice() {
        [(address, _)] => Ok(address.to_string()),
        [] => Err(format!(
            "no host named {value}; `mtcap hosts <device>` lists the known ones"
        )),
        many => Err(format!(
            "{value} fits several hosts: {}",
            many.iter()
                .map(|(a, n)| format!("{n} ({a})"))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// One host of the network, as the router sees it.
#[derive(Debug, PartialEq)]
struct Host {
    address: IpAddr,
    name: String,
    mac: String,
    interface: String,
    /// "online", "seen" (in the ARP table, not confirmed lately), "offline" or "this router".
    state: &'static str,
}

/// The router's ARP table and DHCP leases put together, named where a name is known.
fn host_table(
    arp: &[Row],
    leases: &[Row],
    names: &HashMap<String, String>,
    own: &[String],
) -> Vec<Host> {
    let mut hosts: BTreeMap<IpAddr, Host> = BTreeMap::new();
    let get = |row: &Row, key: &str| row.get(key).cloned().unwrap_or_default();
    let blank = |address: IpAddr| Host {
        address,
        name: String::new(),
        mac: String::new(),
        interface: String::new(),
        state: "offline",
    };
    for row in leases {
        let Ok(address) = get(row, "address").parse::<IpAddr>() else {
            continue;
        };
        let host = hosts.entry(address).or_insert_with(|| blank(address));
        host.mac = get(row, "mac-address");
        if get(row, "status") == "bound" {
            host.state = "seen";
        }
    }
    for row in arp {
        let Ok(address) = get(row, "address").parse::<IpAddr>() else {
            continue;
        };
        let status = get(row, "status");
        if get(row, "mac-address").is_empty() || matches!(status.as_str(), "failed" | "incomplete")
        {
            continue; // nobody answered at this address
        }
        let host = hosts.entry(address).or_insert_with(|| blank(address));
        host.mac = get(row, "mac-address");
        host.interface = get(row, "interface");
        host.state = if matches!(
            status.as_str(),
            "reachable" | "delay" | "probe" | "permanent"
        ) {
            "online"
        } else {
            "seen"
        };
    }
    for (address, name) in names {
        if let Ok(address) = address.parse::<IpAddr>() {
            if let Some(host) = hosts.get_mut(&address) {
                host.name = name.clone();
            } else if !own.contains(&address.to_string()) {
                hosts.insert(
                    address,
                    Host {
                        name: name.clone(),
                        ..blank(address)
                    },
                );
            }
        }
    }
    for address in own.iter().filter_map(|a| a.parse::<IpAddr>().ok()) {
        let name = names.get(&address.to_string()).cloned().unwrap_or_default();
        hosts.insert(
            address,
            Host {
                name,
                state: "this router",
                ..blank(address)
            },
        );
    }
    hosts.into_values().collect()
}

fn cmd_hosts(opts: Opts) -> Result<(), String> {
    let config = Config::load()?;
    let device = pick_device(&config, opts.positional.get(1))?.clone();
    let (mut api, _) = open(&device)?;
    let names = host_names(Some(&mut api), Some(&device), &config);
    let arp = api.run(&[
        "/ip/arp/print",
        "=.proplist=address,mac-address,interface,status",
    ])?;
    let leases = api
        .run(&[
            "/ip/dhcp-server/lease/print",
            "=.proplist=address,mac-address,status",
        ])
        .unwrap_or_default();
    let own: Vec<String> = api
        .run(&["/ip/address/print", "=.proplist=address"])
        .unwrap_or_default()
        .iter()
        .filter_map(|r| Some(r.get("address")?.split('/').next()?.to_string()))
        .collect();
    let hosts = host_table(&arp, &leases, &names, &own);
    if opts.json {
        let rows:Vec<_>=hosts.iter().map(|h|serde_json::json!({"address":h.address,"name":h.name,"mac":h.mac,"interface":h.interface,"state":h.state})).collect();
        diagnostics::output(serde_json::json!({"schema_version":1,"hosts":rows}), true);
        return Ok(());
    }
    let online = hosts.iter().filter(|h| h.state == "online").count();
    println!(
        "{:<16} {:<24} {:<18} {:<16} state",
        "address", "name", "mac", "interface"
    );
    for h in &hosts {
        println!(
            "{:<16} {:<24} {:<18} {:<16} {}",
            h.address.to_string(),
            if h.name.is_empty() { "-" } else { &h.name },
            if h.mac.is_empty() { "-" } else { &h.mac },
            if h.interface.is_empty() {
                "-"
            } else {
                &h.interface
            },
            h.state
        );
    }
    eprintln!(
        "{} hosts, {online} online. A name or a part of it works in --ip.",
        hosts.len()
    );
    Ok(())
}

/// "192.0.2.1:443" → ("192.0.2.1", "443"); protocols without ports have only the address.
fn endpoint(value: &str) -> (&str, &str) {
    if let Some((ip, port)) = value.strip_prefix('[').and_then(|v| v.split_once("]:")) {
        return (ip, port);
    }
    match value.rsplit_once(':') {
        Some((host, port)) if host.parse::<Ipv4Addr>().is_ok() => (host, port),
        _ => (value, ""),
    }
}

fn address_fits(address: &str, filter: &str) -> bool {
    let (net, length) = filter
        .split_once('/')
        .map_or((filter, None), |(a, n)| (a, Some(n)));
    match (address.parse::<IpAddr>(), net.parse::<IpAddr>()) {
        (Ok(a), Ok(b)) => {
            let (a, b, bits) = match (a, b) {
                (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) as u128, u32::from(b) as u128, 32),
                (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b), 128),
                _ => return false,
            };
            let Some(n) = length.map_or(Some(bits), |v| v.parse::<u32>().ok()) else {
                return false;
            };
            n <= bits && (n == 0 || a >> (bits - n) == b >> (bits - n))
        }
        _ => false,
    }
}

/// The preset's display filter narrowed by --filter.
fn shown(preset: &str, opts: &Opts) -> String {
    match (
        preset.is_empty(),
        opts.filter.as_deref().filter(|f| !f.trim().is_empty()),
    ) {
        (_, None) => preset.to_string(),
        (true, Some(extra)) => extra.to_string(),
        (false, Some(extra)) => format!("({preset}) && ({extra})"),
    }
}

/// A saved capture, shown the way a live one is.
fn cmd_show(opts: Opts) -> Result<(), String> {
    let config = Config::load()?;
    // "mtcap show dns" means the latest capture through the dns preset
    let (file, preset) = match (opts.positional.get(1), opts.positional.get(2)) {
        (Some(first), None)
            if config.preset(first).is_some() && !std::path::Path::new(first).exists() =>
        {
            (None, Some(first))
        }
        (file, preset) => (file, preset),
    };
    let file = match file {
        Some(name) => PathBuf::from(name),
        None => report::latest()?,
    };
    if !file.exists() {
        return Err(format!("no file {}", file.display()));
    }
    let display = match preset {
        Some(name) => config
            .preset(name)
            .ok_or_else(|| format!("no preset {name}; see mtcap presets"))?
            .display
            .clone(),
        None => String::new(),
    };
    let mut cmd = Command::new("tshark");
    cmd.arg("-r").arg(&file);
    match geo::tshark_option() {
        Some(option) => cmd.args(["-N", "g", "-o", &option]),
        None => cmd.arg("-n"),
    };
    if opts.raw {
        cmd.arg("-P");
    } else {
        cmd.args(["-T", "fields", "-E", "occurrence=a", "-E", "aggregator=|"]);
        for field in view::FIELDS {
            cmd.args(["-e", field]);
        }
        cmd.stdout(Stdio::piped());
    }
    let display = shown(&display, &opts);
    if !display.is_empty() {
        cmd.args(["-Y", &display]);
    }
    let mut child = cmd
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start tshark: {e}"))?;
    eprintln!("mtcap: {}", file.display());
    if let Some(out) = child.stdout.take() {
        let terminal = std::io::stdout().is_terminal();
        let names = if opts.no_names {
            HashMap::new()
        } else {
            host_names(None, None, &config)
        };
        let layout = view::Layout::detect(
            terminal && std::env::var_os("NO_COLOR").is_none(),
            names,
            geo::available(),
            opts.wide,
        );
        view::pump(out, layout, terminal && !opts.wide);
    }
    // a mistyped filter is tshark's to explain
    let complaint = child
        .stderr
        .take()
        .map(|mut e| {
            let mut s = String::new();
            let _ = std::io::Read::read_to_string(&mut e, &mut s);
            s
        })
        .unwrap_or_default();
    match child.wait() {
        Ok(status) if !status.success() && !complaint.trim().is_empty() => {
            Err(complaint.trim().to_string())
        }
        _ => Ok(()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{}", cli::HELP);
        return;
    }
    // SIGINT, SIGTERM, SIGHUP: finish the loop and restore the router
    for sig in [2, 15, 1] {
        unsafe { signal(sig, on_signal) };
    }
    if args.first().is_some_and(|a| a == "tui") {
        if let Err(e) = tui::run(&args[1..]) {
            eprintln!("mtcap: {}", tui::clean(&e));
            std::process::exit(1);
        }
        return;
    }
    let opts = cli::parse_args(args).unwrap_or_else(|e| {
        eprintln!("mtcap: {e}");
        std::process::exit(2)
    });
    if let Err(e) = cli::run(opts) {
        eprintln!("mtcap: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::cli::opts;

    #[test]
    fn hosts_are_found_by_name() {
        let names: HashMap<String, String> = [
            ("192.0.2.5", "Galaxy-S23"),
            ("192.0.2.6", "galaxy-tab"),
            ("192.0.2.7", "printer"),
        ]
        .iter()
        .map(|(a, n)| (a.to_string(), n.to_string()))
        .collect();
        assert_eq!(resolve_host("192.0.2.99", &names).unwrap(), "192.0.2.99");
        assert_eq!(
            resolve_host("192.0.2.0/24", &names).unwrap(),
            "192.0.2.0/24"
        );
        assert_eq!(resolve_host("PRINTER", &names).unwrap(), "192.0.2.7");
        assert_eq!(resolve_host("s23", &names).unwrap(), "192.0.2.5"); // a part of the name, when unique
        assert_eq!(resolve_host("galaxy-tab", &names).unwrap(), "192.0.2.6");
        assert!(resolve_host("galaxy", &names)
            .unwrap_err()
            .contains("several hosts: Galaxy-S23 (192.0.2.5), galaxy-tab (192.0.2.6)"));
        assert!(resolve_host("fridge", &names).is_err());
    }

    #[test]
    fn host_table_joins_arp_leases_and_names() {
        let row = |pairs: &[(&str, &str)]| -> Row {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let arp = [
            row(&[
                ("address", "192.0.2.5"),
                ("mac-address", "AA:00:00:00:00:05"),
                ("interface", "bridge"),
                ("status", "reachable"),
            ]),
            row(&[
                ("address", "192.0.2.6"),
                ("mac-address", "AA:00:00:00:00:06"),
                ("interface", "bridge"),
                ("status", "stale"),
            ]),
            row(&[
                ("address", "192.0.2.9"),
                ("mac-address", ""),
                ("interface", "bridge"),
                ("status", "failed"),
            ]),
        ];
        let leases = [
            row(&[
                ("address", "192.0.2.5"),
                ("mac-address", "AA:00:00:00:00:05"),
                ("status", "bound"),
            ]),
            row(&[
                ("address", "192.0.2.7"),
                ("mac-address", "AA:00:00:00:00:07"),
                ("status", "waiting"),
            ]),
        ];
        let names: HashMap<String, String> = [
            ("192.0.2.5", "laptop"),
            ("192.0.2.1", "home"),
            ("192.0.2.8", "nas"),
        ]
        .iter()
        .map(|(a, n)| (a.to_string(), n.to_string()))
        .collect();
        let hosts = host_table(&arp, &leases, &names, &["192.0.2.1".to_string()]);
        let brief: Vec<(String, &str, &str)> = hosts
            .iter()
            .map(|h| (h.address.to_string(), h.name.as_str(), h.state))
            .collect();
        assert_eq!(
            brief,
            [
                ("192.0.2.1".to_string(), "home", "this router"),
                ("192.0.2.5".to_string(), "laptop", "online"),
                ("192.0.2.6".to_string(), "", "seen"),
                ("192.0.2.7".to_string(), "", "offline"), // a lease nobody holds now
                ("192.0.2.8".to_string(), "nas", "offline"), // known from the config only
            ]
        );
        assert_eq!(hosts[1].interface, "bridge");
    }

    #[test]
    fn connections_are_filtered_and_marks_lead_to_tables() {
        assert_eq!(endpoint("192.0.2.1:443"), ("192.0.2.1", "443"));
        assert_eq!(endpoint("192.0.2.1"), ("192.0.2.1", ""));
        assert!(address_fits("192.0.2.77", "192.0.2.0/24"));
        assert!(address_fits("192.0.2.77", "192.0.2.77"));
        assert!(!address_fits("192.0.3.77", "192.0.2.0/24"));
        assert_eq!(endpoint("[2001:db8::1]:443"), ("2001:db8::1", "443"));
        assert!(address_fits("2001:db8::1", "2001:db8::/64"));
    }

    #[test]
    fn hosts_with_the_same_name_are_told_apart() {
        let leases = vec![
            ("192.0.2.22".to_string(), "archlinux".to_string()),
            ("192.0.2.25".to_string(), "Archlinux".to_string()),
            ("192.0.2.30".to_string(), "printer".to_string()),
        ];
        let names: HashMap<String, String> = distinct(leases).into_iter().collect();
        assert_eq!(names["192.0.2.22"], "archlinux-22");
        assert_eq!(names["192.0.2.25"], "Archlinux-25");
        assert_eq!(names["192.0.2.30"], "printer");
        assert_eq!(resolve_host("archlinux-25", &names).unwrap(), "192.0.2.25");
        assert!(resolve_host("archlinux", &names)
            .unwrap_err()
            .contains("archlinux-22 (192.0.2.22)"));
    }

    #[test]
    fn a_filter_narrows_the_preset() {
        assert_eq!(shown("dns", &opts(&[])), "dns");
        assert_eq!(
            shown("", &opts(&["-Y", "ip.addr == 192.0.2.1"])),
            "ip.addr == 192.0.2.1"
        );
        assert_eq!(
            shown("dns || icmp", &opts(&["--filter", "ip.addr == 192.0.2.1"])),
            "(dns || icmp) && (ip.addr == 192.0.2.1)"
        );
    }
}
