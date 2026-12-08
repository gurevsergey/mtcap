//! mtcap — live packet capture from MikroTik routers into Wireshark.

mod act;
mod api;
mod capture;
mod config;
mod diagnostics;
mod geo;
mod library;
mod multi;
mod report;
mod secret;
mod view;

use api::{Api, Row};
use config::{Config, Device, Preset};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, IsTerminal, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::time::{Duration, Instant};

const HELP: &str = "\
mtcap — live packet capture from MikroTik routers into Wireshark.

mtcap                       pick a device, a filter preset and an interface, then capture
mtcap <device> [preset]     capture from a device (preset defaults to \"all\")
mtcap listen <ip> [preset]  only receive a stream that is already being sent from <ip>
mtcap report [file.pcap]    summary of a capture (the latest one by default)
mtcap show [file] [preset]  a saved capture in the terminal, laid out like a live one;
                            a preset filters the view; pipe into `less -R` for long ones

mtcap tui                   terminal picker for devices, profiles, diagnostics and reports
mtcap flows|conns <device>  original/reply tuples, policy and candidate routes; actual path unknown
mtcap doctor <pcap|device>  frame evidence or link status; --src IP --dst IP, optional --probe on a device
mtcap doctor --check-deps   inspect local dependencies
mtcap l2 <device>           bridge ports, STP, VLAN/PVID, FDB and neighbor evidence
mtcap captures list|search [text]; tag <file> [tags]; open <file>; export <file> json|markdown
mtcap captures prune <retention-days> <quota-bytes> [--apply]
mtcap multi <preset> <device> <device> ...   synchronized receiver clock, separate capture points
mtcap correlate <combined.pcapng>           cross-point TCP fingerprint candidates
mtcap completions bash|zsh|fish
      --json                machine output for report, flows, doctor, l2, correlate, captures list
      --rotate-bytes N      start a new PCAP segment after roughly N bytes

                            --ip <addr|name> and --port narrow the list

changing the router (each change is shown and confirmed first):
mtcap <device> dhcp make <host> [new address]   keep the address for the host (static lease)
mtcap <device> dhcp free <host>                 remove the static lease
mtcap <device> fw [chain]                       firewall filter rules, numbered; also: nat, mangle, raw
mtcap <device> fw add chain=forward src-address=<host> action=drop [place-before=<n>]
mtcap <device> fw del|on|off <n>                disable, enable or disable a rule by number or .id
mtcap <device> route [table]                    routes, numbered
mtcap <device> route check <address|name>       which route of every table carries this address
mtcap <device> route add <dst> <gateway> [routing-table=<name>] [distance=<n>]
mtcap <device> route del <n>
mtcap <device> run <menu> <command> [key=value ...]
                            raw RouterOS API without rollback, e.g. run ip address print
      --dry-run             preview a change (default)\n      --apply               execute after confirmation\n      --health IP           require a reply from this address before committing a guarded change\n  -y, --yes                 confirm --apply noninteractively
      --comment <text>      comment for what is added (default \"mtcap\")
  A new or re-enabled rule or route is undone by the router itself within a minute if
  mtcap cannot log in again right after it.

mtcap geoip                 download the country and owner databases (DB-IP Lite) for the \"where\" column
mtcap devices               list devices
mtcap hosts [device]        hosts of the network as the router sees them: address, name, MAC, state
mtcap presets               list filter presets
mtcap add <name> <host> <user> [port]
                            add a device to the config
mtcap stop <device>         stop the sniffer and restore its settings after a crash
mtcap forget <device>       remove the stored password

what the router sends:
  -i, --interface <name>    only this router interface (\"?\" to pick from a list)
      --ip <addr|name>      only packets from or to this address; a host name works too
      --port <list>         these TCP/UDP ports instead of the preset's, e.g. 53 or 80,443
      --proto <list>        these IP protocols instead of the preset's, e.g. tcp,icmp
      --headers             headers only, no payload (the default when nothing narrows the capture)
      --full                whole packets even then
limits and output:
  -t, --time <seconds>      stop after this long (default 600, 0 = no limit)
  -w, --write <file.pcap>   save here instead of ~/captures/<device>-<preset>-<time>.pcap
      --no-save             do not save
      --tshark              show packets in the terminal even if Wireshark is installed
  -Y, --filter <filter>     show only what this Wireshark display filter matches, on top of the
                            preset's; the file still gets everything
      --raw                 in the terminal, tshark's own lines instead of mtcap's layout
      --no-names            in the terminal, addresses instead of host names
      --wide                in the terminal, do not cut lines to the window width
      --no-view             no viewer, only the file
      --takeover            take over an unmanaged running sniffer
      --override-cpu        override the CPU preflight threshold
      --max-bytes N         PCAP bytes per session (default 256 MiB)
      --max-rate N          stop above N received bytes per second (default 16 MiB/s)

Ctrl-C (or closing Wireshark's capture) stops the sniffer and puts its settings back.
A watchdog on the router does the same if this computer disappears.
config: ~/.config/mtcap/config.toml";

/// Stop after this long unless -t says otherwise.
const DEFAULT_SECONDS: u64 = 600;
/// Refuse to start above this router CPU load, and stop when it stays above the second one.
const CPU_START_LIMIT: u32 = 80;
const CPU_RUN_LIMIT: u32 = 90;
const TICK: Duration = Duration::from_secs(15);

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: i32) {
    STOP.store(true, Ordering::SeqCst);
}

extern "C" {
    fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
}

#[derive(PartialEq, Clone, Copy)]
enum View {
    Auto,
    Wireshark,
    Tshark,
    None,
}

struct Opts {
    positional: Vec<String>,
    interface: Option<String>,
    ip: Option<String>,
    port: Option<String>,
    proto: Option<String>,
    write: Option<PathBuf>,
    seconds: Option<u64>,
    view: View,
    src: Option<IpAddr>,
    dst: Option<IpAddr>,
    probe: bool,
    check_deps: bool,
    health: Vec<IpAddr>,
    apply: bool,
    dry_run: bool,
    json: bool,
    takeover: bool,
    override_cpu: bool,
    rotate_bytes: Option<u64>,
    max_bytes: u64,
    max_rate: u64,
    headers: bool,
    full: bool,
    no_save: bool,
    raw: bool,
    no_names: bool,
    /// An extra display filter for the view, on top of the preset's.
    filter: Option<String>,
    wide: bool,
    /// Change the router without asking.
    yes: bool,
    comment: Option<String>,
}

fn parse_args(args: Vec<String>) -> Result<Opts, String> {
    let mut opts = Opts {
        positional: Vec::new(),
        interface: None,
        ip: None,
        port: None,
        proto: None,
        write: None,
        seconds: None,
        view: View::Auto,
        src: None,
        dst: None,
        probe: false,
        check_deps: false,
        health: Vec::new(),
        apply: false,
        dry_run: false,
        json: false,
        takeover: false,
        override_cpu: false,
        rotate_bytes: None,
        max_bytes: 256 << 20,
        max_rate: 16 << 20,
        headers: false,
        full: false,
        no_save: false,
        raw: false,
        no_names: false,
        filter: None,
        wide: false,
        yes: false,
        comment: None,
    };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "-i" | "--interface" => opts.interface = Some(value("--interface")?),
            "--ip" => opts.ip = Some(value("--ip")?),
            "--port" => opts.port = Some(value("--port")?),
            "--proto" => opts.proto = Some(value("--proto")?),
            "-Y" | "--filter" => opts.filter = Some(value("--filter")?),
            "-w" | "--write" => opts.write = Some(PathBuf::from(value("--write")?)),
            "-t" | "--time" => {
                opts.seconds = Some(
                    value("--time")?
                        .parse()
                        .map_err(|_| "--time needs a number of seconds")?,
                )
            }
            "--tshark" => opts.view = View::Tshark,
            "--no-view" => opts.view = View::None,
            "--src" => {
                opts.src = Some(
                    value("--src")?
                        .parse()
                        .map_err(|_| "invalid source address")?,
                )
            }
            "--dst" => {
                opts.dst = Some(
                    value("--dst")?
                        .parse()
                        .map_err(|_| "invalid destination address")?,
                )
            }
            "--probe" => opts.probe = true,
            "--check-deps" => opts.check_deps = true,
            "--health" => opts.health.push(
                value("--health")?
                    .parse()
                    .map_err(|_| "invalid health-check IP")?,
            ),
            "--apply" => opts.apply = true,
            "--dry-run" => opts.dry_run = true,
            "--json" => opts.json = true,
            "--force" => return Err("select --takeover and/or --override-cpu explicitly".into()),
            "--takeover" => opts.takeover = true,
            "--override-cpu" => opts.override_cpu = true,
            "--max-bytes" => {
                opts.max_bytes = value("--max-bytes")?
                    .parse()
                    .map_err(|_| "invalid --max-bytes")?
            }
            "--rotate-bytes" => {
                opts.rotate_bytes = Some(
                    value("--rotate-bytes")?
                        .parse()
                        .map_err(|_| "invalid rotation size")?,
                )
            }
            "--max-rate" => {
                opts.max_rate = value("--max-rate")?
                    .parse()
                    .map_err(|_| "invalid --max-rate")?
            }
            "--headers" => opts.headers = true,
            "--full" => opts.full = true,
            "--no-save" => opts.no_save = true,
            "--raw" => opts.raw = true,
            "--no-names" => opts.no_names = true,
            "--wide" => opts.wide = true,
            "-y" | "--yes" => opts.yes = true,
            "--comment" => opts.comment = Some(value("--comment")?),
            other if other.starts_with('-') && other.len() > 1 => {
                return Err(format!("unknown option {other}"))
            }
            _ => opts.positional.push(arg),
        }
    }
    if opts.max_bytes < 24 || opts.max_rate == 0 || opts.rotate_bytes.is_some_and(|v| v < 24) {
        return Err("invalid capture limits".into());
    }
    Ok(opts)
}

fn on_path(program: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(program).is_file()))
}

fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// Lets the user pick one of `labels`: fzf when available, a numbered list otherwise.
fn choose(prompt: &str, labels: &[String]) -> Result<usize, String> {
    if !interactive() {
        return Err(format!(
            "{prompt}: not a terminal, give it on the command line"
        ));
    }
    if labels.is_empty() {
        return Err(format!("{prompt}: no choices available"));
    }
    if on_path("fzf") {
        let mut child = Command::new("fzf")
            .args([
                "--height=40%",
                "--reverse",
                "--no-sort",
                &format!("--prompt={prompt} › "),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot run fzf: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(labels.join("\n").as_bytes());
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        let picked = String::from_utf8_lossy(&out.stdout);
        let picked = picked.trim_end_matches('\n');
        return labels
            .iter()
            .position(|l| l == picked)
            .ok_or_else(|| "nothing chosen".to_string());
    }
    let mut query = String::new();
    loop {
        let matches: Vec<_> = labels
            .iter()
            .enumerate()
            .filter(|(_, label)| label.to_lowercase().contains(&query))
            .collect();
        for (i, label) in &matches {
            eprintln!("{:3}  {label}", i + 1);
        }
        eprint!("{prompt} [number or search, / clears]: ");
        let mut line = String::new();
        if std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| e.to_string())?
            == 0
        {
            return Err("nothing chosen".into());
        }
        let input = line.trim();
        if let Ok(n) = input.parse::<usize>() {
            if let Some((index, _)) = matches.iter().find(|(i, _)| i + 1 == n) {
                return Ok(*index);
            }
        } else if input.is_empty() {
            if let [(i, _)] = matches.as_slice() {
                return Ok(*i);
            }
            return Err("nothing chosen".into());
        } else {
            query = input.trim_start_matches('/').to_lowercase();
        }
    }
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

fn sniffer(api: &mut Api) -> Result<Row, String> {
    api.run(&["/tool/sniffer/print"])?
        .into_iter()
        .next()
        .ok_or_else(|| "the router returned no sniffer settings".into())
}

fn sniffer_set(api: &mut Api, changes: &BTreeMap<String, String>) -> Result<(), String> {
    if changes.is_empty() {
        return Ok(());
    }
    // RouterOS prints lists with ";" but takes them with ","
    let words: Vec<String> = changes
        .iter()
        .map(|(k, v)| {
            if k.starts_with("filter-") {
                format!("={k}={}", v.replace(';', ","))
            } else {
                format!("={k}={v}")
            }
        })
        .collect();
    let mut sentence = vec!["/tool/sniffer/set"];
    sentence.extend(words.iter().map(String::as_str));
    api.run(&sentence).map(|_| ())
}

fn same(a: &str, b: &str) -> bool {
    let norm = |v: &str| match v {
        "true" => "yes".to_string(),
        "false" => "no".to_string(),
        other => other.replace(';', ","),
    };
    norm(a) == norm(b)
}

/// The sniffer settings to change for this capture, and remarks for the user.
///
/// How RouterOS combines filters: several values of one property mean "any of them"
/// (`filter-operator-between-entries=or`), and different properties narrow each other.
/// So the preset and the command line simply add up; a command-line value replaces the
/// preset's value of the same property. With no filter at all only headers are streamed.
fn plan(
    current: &Row,
    preset: &Preset,
    opts: &Opts,
    target: Ipv4Addr,
) -> (BTreeMap<String, String>, Vec<String>) {
    let mut notes = Vec::new();
    let mut entries: BTreeMap<String, String> = preset.router.clone();
    for (key, value) in [
        ("filter-interface", &opts.interface),
        ("filter-ip-address", &opts.ip),
        ("filter-port", &opts.port),
        ("filter-ip-protocol", &opts.proto),
    ] {
        if let Some(value) = value {
            entries.insert(key.to_string(), value.clone());
        }
    }
    // an interface alone still means every packet on it
    let unfiltered = !entries
        .iter()
        .any(|(k, v)| k.starts_with("filter-") && k != "filter-interface" && !v.is_empty());
    let headers = !opts.full && (opts.headers || unfiltered);
    if unfiltered && headers {
        notes.push("nothing narrows the capture: headers only (--full for whole packets; a preset, --ip or --port to narrow)".to_string());
    } else if unfiltered {
        notes.push(
            "nothing narrows the capture and --full is set: the router streams every packet whole"
                .to_string(),
        );
    }

    let mut want: BTreeMap<String, String> = BTreeMap::new();
    // start from a clean slate: whatever filters were left on the router would hide packets
    for key in current.keys().filter(|k| k.starts_with("filter-")) {
        let neutral = match key.as_str() {
            "filter-direction" => "any",
            "filter-operator-between-entries" => "or",
            _ => "",
        };
        want.insert(key.clone(), neutral.to_string());
    }
    for (key, value) in &entries {
        if !current.contains_key(key) {
            notes.push(format!(
                "this RouterOS has no sniffer property {key}; skipped"
            ));
        }
        want.insert(key.clone(), value.clone());
    }
    // RouterOS 7 takes address:port, RouterOS 6 only an address
    let with_port = current
        .get("streaming-server")
        .is_some_and(|s| s.contains(':'));
    let server = if with_port {
        format!("{target}:{}", capture::TZSP_PORT)
    } else {
        target.to_string()
    };
    want.insert("streaming-enabled".into(), "yes".into());
    want.insert("streaming-server".into(), server);
    // filter-stream keeps the stream out of the capture, but also hides all ICMP of this computer.
    // The stream is UDP: when the protocol filter cannot match UDP, the stream is out anyway.
    let no_udp = entries
        .get("filter-ip-protocol")
        .is_some_and(|v| !v.is_empty() && !v.split([',', ';']).any(|p| p.trim() == "udp"));
    want.insert(
        "filter-stream".into(),
        if no_udp { "no" } else { "yes" }.into(),
    );
    want.insert(
        "only-headers".into(),
        if headers { "yes" } else { "no" }.into(),
    );
    want.insert("file-name".into(), String::new());
    want.retain(|key, value| current.get(key).is_some_and(|now| !same(now, value)));
    (want, notes)
}

// ---------- guards on the router ----------

const WATCHDOG: &str = "mtcap-watchdog";
const WATCHDOG_LIVES: &str = "4";

fn token() -> Result<String, String> {
    let mut bytes = [0; 16];
    openssl::rand::rand_bytes(&mut bytes).map_err(|e| e.to_string())?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

// A single, unique scheduler name is the cross-client lock. Keep it after expiry
// until the owning client has restored the snapshot.
fn watchdog_script(owner: &str) -> String {
    format!(
        r#":local id [/system scheduler find name="mtcap-watchdog"]; :local owner "{owner}"; :local c [:tonum [/system scheduler get $id comment]]; :if ($c < 0) do={{:return}}; :if ($c > 0) do={{/system scheduler set $id comment=($c - 1)}} else={{/tool sniffer stop; /tool sniffer set streaming-enabled=no}}"#
    )
}

fn guard(api: &mut Api) -> Result<Option<Row>, String> {
    let mut rows = api.run(&[
        "/system/scheduler/print",
        "=.proplist=.id,on-event,comment,disabled",
        &format!("?name={WATCHDOG}"),
    ])?;
    if rows.len() > 1 {
        return Err("ambiguous watchdog ownership".into());
    }
    Ok(rows.pop())
}

fn owned(api: &mut Api, owner: &str) -> Result<String, String> {
    let row = guard(api)?.ok_or("watchdog absent; router state requires inspection")?;
    if row.get("disabled").is_some_and(|v| same(v, "yes")) {
        return Err("watchdog disabled".into());
    }
    if row.get("on-event") != Some(&watchdog_script(owner)) {
        return Err("watchdog belongs to another session".into());
    }
    row.get(".id").cloned().ok_or("watchdog missing .id".into())
}

fn watchdog_arm(api: &mut Api, owner: &str) -> Result<(), String> {
    api.run(&[
        "/system/scheduler/add",
        &format!("=name={WATCHDOG}"),
        "=interval=30s",
        "=comment=-1",
        "=policy=read,write,sniff,test",
        &format!("=on-event={}", watchdog_script(owner)),
    ])?;
    owned(api, owner).map(|_| ())
}

fn cpu_load(api: &mut Api) -> Option<u32> {
    let rows = api
        .run(&["/system/resource/print", "=.proplist=cpu-load"])
        .ok()?;
    rows.first()?.get("cpu-load")?.parse().ok()
}

/// What the capture loop asks of the far end.
trait Hooks {
    /// Everything local is ready: make the router send.
    fn start(&mut self) -> Result<(), String>;
    /// Called every `TICK`; an error ends the capture.
    fn tick(&mut self) -> Result<(), String>;
}

struct Idle;

impl Hooks for Idle {
    fn start(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn tick(&mut self) -> Result<(), String> {
        Ok(())
    }
}

struct Router<'a> {
    api: &'a mut Api,
    changes: &'a BTreeMap<String, String>,
    state: &'a Session,
    current: &'a Row,
    hot: u32,
}

impl Hooks for Router<'_> {
    fn start(&mut self) -> Result<(), String> {
        watchdog_arm(self.api, &self.state.owner)?;
        let now = sniffer(self.api)?;
        if now.get("running") != self.current.get("running")
            || self.state.saved.iter().any(|(k, v)| now.get(k) != Some(v))
        {
            return Err("sniffer changed during preparation".into());
        }
        // Persist intent before the first sniffer mutation, including an ambiguous API reply.
        let id = owned(self.api, &self.state.owner)?;
        mark_started(&self.state.device)?;
        self.api.run(&[
            "/system/scheduler/set",
            &format!("=.id={id}"),
            &format!("=comment={WATCHDOG_LIVES}"),
        ])?;
        if now.get("running").is_some_and(|v| same(v, "yes")) {
            self.api.run(&["/tool/sniffer/stop"])?;
        }
        sniffer_set(self.api, self.changes)?;
        self.api.run(&["/tool/sniffer/start"]).map(|_| ())
    }

    fn tick(&mut self) -> Result<(), String> {
        let id = owned(self.api, &self.state.owner)?;
        self.api.run(&[
            "/system/scheduler/set",
            &format!("=.id={id}"),
            &format!("=comment={WATCHDOG_LIVES}"),
        ])?;
        match cpu_load(self.api) {
            Some(load) if load >= CPU_RUN_LIMIT => self.hot += 1,
            Some(_) => self.hot = 0,
            None => return Err("cannot verify running CPU load".into()),
        }
        if self.hot >= 2 {
            return Err(format!(
                "the router's CPU stays above {CPU_RUN_LIMIT}%: capture stopped to spare it"
            ));
        }
        Ok(())
    }
}

fn state_file(device: &str) -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    home.join(".local")
        .join("state")
        .join("mtcap")
        .join(format!("{device}.json"))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Session {
    owner: String,
    device: String,
    host: String,
    #[serde(default)]
    running: bool,
    saved: BTreeMap<String, String>,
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

fn device_lock(device: &str) -> Result<fs::File, String> {
    config::validate_device_name(device)?;
    let path = state_file(device);
    private_dir(path.parent().unwrap()).map_err(|e| e.to_string())?;
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path.with_extension("lock"))
        .map_err(|e| e.to_string())?;
    lock_exclusive(&f, true).map_err(|e| {
        if e.kind() == std::io::ErrorKind::WouldBlock {
            "device is locked by another local client".into()
        } else {
            format!("cannot lock device: {e}")
        }
    })?;
    Ok(f)
}

fn mark_started(device: &str) -> Result<(), String> {
    new_file(&state_file(device).with_extension("started"))
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())
}

fn recover(api: &mut Api, session: &Session) -> Result<(), String> {
    let path = state_file(&session.device);
    let marker = path.with_extension("started");
    let started = marker.try_exists().map_err(|e| e.to_string())?;
    match guard(api)? {
        Some(row) if row.get("on-event") == Some(&watchdog_script(&session.owner)) => {
            let id = row.get(".id").ok_or("watchdog missing .id")?;
            if started {
                api.run(&["/tool/sniffer/stop"])?;
                api.run(&[
                    "/system/scheduler/set",
                    &format!("=.id={id}"),
                    "=comment=-1",
                ])?;
                sniffer_set(api, &session.saved)?;
                if session.running {
                    api.run(&["/tool/sniffer/start"])?;
                }
                fs::remove_file(&marker).map_err(|e| e.to_string())?;
            }
            api.run(&["/system/scheduler/remove", &format!("=.id={id}")])?;
        }
        _ if started => {
            return Err("watchdog ownership lost; inspect sniffer and saved state manually".into())
        }
        _ => {}
    }
    fs::remove_file(path).map_err(|e| e.to_string())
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

fn human(bytes: u64) -> String {
    match bytes {
        0..=1023 => format!("{bytes} B"),
        1024..=1_048_575 => format!("{:.1} KiB", bytes as f64 / 1024.0),
        _ => format!("{:.1} MiB", bytes as f64 / 1_048_576.0),
    }
}

struct Stats {
    segments: Vec<(PathBuf, u64, u64)>,
    quality: capture::Quality,
    incomplete: bool,
    packets: u64,
    bytes: u64,
    seconds: u64,
}

/// Where this capture is saved: -w, or a named file in ~/captures unless --no-save.
fn save_path(opts: &Opts, label: &str) -> Option<PathBuf> {
    if let Some(path) = &opts.write {
        return Some(path.clone());
    }
    if opts.no_save {
        return None;
    }
    let stamp = Command::new("date")
        .arg("+%Y%m%d-%H%M%S")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let label = label.replace('/', "_");
    Some(report::captures_dir().join(format!("{label}-{stamp}.pcap")))
}

/// Receives the stream from `source` and feeds the viewer and the file until stopped.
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

fn capture(
    source: Ipv4Addr,
    display: &str,
    opts: &Opts,
    presets: &[Preset],
    names: HashMap<String, String>,
    save: Option<&PathBuf>,
    hooks: &mut dyn Hooks,
) -> (Stats, Result<(), String>) {
    let mut stats = Stats {
        segments: Vec::new(),
        quality: Default::default(),
        incomplete: false,
        packets: 0,
        bytes: 0,
        seconds: 0,
    };
    let prepared = (|| {
        let view = resolve_view(opts, save.is_some())?;
        let interface = capture::interface_for(source)?;
        let (tx, rx) = sync_channel(128);
        let mut receiver = capture::spawn(&interface, source, tx, opts.max_rate)?;
        std::thread::sleep(Duration::from_millis(400));
        if receiver.child.try_wait().ok().flatten().is_some() {
            let log = receiver.log.lock().unwrap().trim().to_string();
            return Err(format!("dumpcap could not capture on {interface}: {log}\n(is your user in the wireshark group?)"));
        }
        Ok((view, interface, rx, receiver))
    })();
    let (view, interface, rx, mut receiver) = match prepared {
        Ok(parts) => parts,
        Err(e) => return (stats, Err(e)),
    };

    let mut result = Ok(());
    let mut file = None;
    if let Some(path) = save {
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let created = (if opts.write.is_none() {
            private_dir(dir)
        } else {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
        })
        .and_then(|_| new_file(path))
        .and_then(|mut f| f.write_all(&capture::pcap_header()).map(|_| f));
        match created {
            Ok(f) => {
                stats.segments.push((path.clone(), 0, 0));
                file = Some(f);
            }
            Err(e) => result = Err(format!("cannot write {}: {e}", path.display())),
        }
    }
    let mut viewer = None;
    if result.is_ok() {
        match spawn_viewer(view, display, presets, opts.raw) {
            Ok(child) => viewer = child,
            Err(e) => result = Err(e),
        }
    }
    // tshark's field lines come back to us to be laid out
    let painter = viewer.as_mut().and_then(|v| v.stdout.take()).map(|out| {
        let terminal = std::io::stdout().is_terminal();
        let layout = view::Layout::detect(
            terminal && std::env::var_os("NO_COLOR").is_none(),
            names,
            geo::available(),
            opts.wide,
        );
        let rewrite = terminal && !opts.wide; // a wrapped line cannot be taken back
        std::thread::spawn(move || view::pump(out, layout, rewrite))
    });
    let mut preview_drops = 0u64;
    let pipe = viewer
        .as_mut()
        .and_then(|v| v.stdin.take())
        .map(|mut stdin| {
            let (tx, rx) = sync_channel::<capture::Frame>(32);
            std::thread::spawn(move || {
                if stdin.write_all(&capture::pcap_header()).is_ok() {
                    for frame in rx {
                        if capture::write_frame(&mut stdin, &frame).is_err() {
                            break;
                        }
                    }
                }
            });
            tx
        });
    if result.is_ok() {
        result = hooks.start();
    }

    let limit = match opts.seconds {
        None => Some(DEFAULT_SECONDS),
        Some(0) => None,
        Some(n) => Some(n),
    };
    let started = Instant::now();
    let mut segment_bytes = 24u64;
    let mut stored = 24u64;
    let mut shown = Instant::now();
    let mut ticked = Instant::now();
    let mut hinted = false;
    let quiet_terminal = view != View::Tshark && std::io::stderr().is_terminal();
    if result.is_ok() {
        let until = limit.map_or("until stopped".to_string(), |s| format!("for up to {s} s"));
        eprintln!("mtcap: capturing from {source} on {interface} {until}; Ctrl-C to stop");
    }
    while result.is_ok() && !STOP.load(Ordering::SeqCst) {
        if limit.is_some_and(|s| started.elapsed() >= Duration::from_secs(s)) {
            eprintln!("\nmtcap: time limit reached (-t changes it)");
            break;
        }
        if viewer
            .as_mut()
            .is_some_and(|v| v.try_wait().ok().flatten().is_some())
        {
            break; // the viewer was closed
        }
        receiver.fragments.lock().unwrap().expire();
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(frame) => {
                stored += frame.data.len() as u64 + 16;
                if stored > opts.max_bytes {
                    result = Err("capture size limit reached".into());
                    break;
                }
                let record_len = frame.data.len() as u64 + 16;
                if let (Some(size), Some(path)) = (opts.rotate_bytes, save) {
                    if segment_bytes > 24 && segment_bytes + record_len > size {
                        stored += 24;
                        if stored > opts.max_bytes {
                            result = Err("capture size limit reached".into());
                            break;
                        }
                        let base = path.file_stem().unwrap_or_default().to_string_lossy();
                        let next = path.with_file_name(format!(
                            "{base}-part{:04}.pcap",
                            stats.segments.len() + 1
                        ));
                        match new_file(&next)
                            .and_then(|mut f| f.write_all(&capture::pcap_header()).map(|_| f))
                        {
                            Ok(f) => {
                                file = Some(f);
                                stats.segments.push((next, 0, 0));
                                segment_bytes = 24;
                            }
                            Err(e) => {
                                result = Err(format!("cannot rotate capture: {e}"));
                                break;
                            }
                        }
                    }
                }
                if let Some(f) = file.as_mut() {
                    if let Err(e) = capture::write_frame(f, &frame) {
                        result = Err(format!("writing the capture file failed: {e}"));
                        break;
                    }
                    segment_bytes += record_len;
                    let (_, packets, bytes) = stats.segments.last_mut().unwrap();
                    *packets += 1;
                    *bytes += u64::from(frame.orig);
                }
                stats.packets += 1;
                stats.bytes += u64::from(frame.orig);
                if let Some(p) = &pipe {
                    match p.try_send(frame) {
                        Ok(()) => {}
                        Err(std::sync::mpsc::TrySendError::Full(_)) => preview_drops += 1,
                        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => break,
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            // Ctrl-C reaches dumpcap too: its leaving first is then not a failure
            Err(RecvTimeoutError::Disconnected) if STOP.load(Ordering::SeqCst) => break,
            Err(RecvTimeoutError::Disconnected) => {
                let log = receiver.log.lock().unwrap().trim().to_string();
                result = if receiver.fragments.lock().unwrap().rate_exceeded {
                    Err("TZSP receive rate exceeded".into())
                } else {
                    Err(format!("dumpcap stopped or PCAP input was invalid: {log}"))
                };
            }
        }
        if ticked.elapsed() >= TICK {
            ticked = Instant::now();
            if let Err(e) = hooks.tick() {
                result = Err(e);
            }
        }
        if quiet_terminal && shown.elapsed() >= Duration::from_secs(1) {
            eprint!("\r  {} packets, {}   ", stats.packets, human(stats.bytes));
            shown = Instant::now();
        }
        if !hinted && stats.packets == 0 && started.elapsed() >= Duration::from_secs(20) {
            hinted = true;
            eprintln!("\nmtcap: still waiting for the first packet. If it does not come: no traffic matches the filter, \
                       or it is switched between bridge ports past the interface given with -i, \
                       or it is fasttracked, or it is ICMP of this very computer (see README).");
        }
    }

    let _ = receiver.child.kill();
    let _ = receiver.child.wait();
    if receiver.worker.join().is_err() && result.is_ok() {
        result = Err("capture reader terminated unexpectedly".into());
    }
    stats.quality = receiver.fragments.lock().unwrap().finish(stats.packets);
    stats.incomplete = result.is_err()
        || stats.quality.dropped > 0
        || stats.quality.invalid > 0
        || stats.quality.expired > 0
        || stats.quality.unfinished_datagrams > 0
        || (save.is_none() && preview_drops > 0);
    drop(pipe); // end of capture for the viewer
    if preview_drops > 0 {
        eprintln!("preview skipped {preview_drops} frames");
    }
    if view == View::Tshark {
        if let Some(mut v) = viewer {
            let deadline = Instant::now() + Duration::from_secs(2);
            while matches!(v.try_wait(), Ok(None)) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            if matches!(v.try_wait(), Ok(None)) {
                let _ = v.kill();
                let _ = v.wait();
            }
        }
    }
    if let Some(painter) = painter {
        if painter.is_finished() {
            let _ = painter.join();
        }
    }
    if quiet_terminal {
        eprintln!();
    }
    stats.seconds = started.elapsed().as_secs();
    (stats, result)
}

/// Prints the totals; drops an empty file, or writes how the capture was made next to it.
fn finish(stats: &Stats, save: Option<&PathBuf>, note: serde_json::Value) {
    eprint!(
        "mtcap: {} packets, {} in {} s",
        stats.packets,
        human(stats.bytes),
        stats.seconds
    );
    eprintln!(
        "; receiver {:?}, incomplete={}",
        stats.quality, stats.incomplete
    );
    if save.is_none() {
        return;
    }
    for (path, packets, bytes) in &stats.segments {
        if *packets == 0 {
            let _ = fs::remove_file(path);
            continue;
        }
        let mut note = note.clone();
        note["quality_scope"] = "session".into();
        note["quality"] = serde_json::json!(stats.quality);
        note["incomplete"] = stats.incomplete.into();
        note["packets"] = (*packets).into();
        note["bytes"] = (*bytes).into();
        note["seconds"] = stats.seconds.into();
        if let Err(e) = new_file(&path.with_extension("json"))
            .and_then(|mut f| f.write_all(note.to_string().as_bytes()))
        {
            eprintln!("metadata write failed for {}: {e}", path.display());
        }
        eprintln!("saved to {}", path.display());
    }
}

fn ipv4(ip: Option<IpAddr>, what: &str) -> Result<Ipv4Addr, String> {
    match ip {
        Some(IpAddr::V4(ip)) => Ok(ip),
        _ => Err(format!(
            "{what} is not an IPv4 address; set it in the config"
        )),
    }
}

fn configured(
    value: &Option<String>,
    fallback: Option<IpAddr>,
    what: &str,
) -> Result<Ipv4Addr, String> {
    match value {
        Some(text) => text
            .parse()
            .map_err(|_| format!("{what} in the config is not an IPv4 address: {text}")),
        None => ipv4(fallback, what),
    }
}

// ---------- commands ----------

fn pick_device<'a>(config: &'a Config, name: Option<&String>) -> Result<&'a Device, String> {
    if config.devices.is_empty() {
        return Err(format!(
            "no devices yet: mtcap add <name> <host> <user>  (or edit {})",
            config::path().display()
        ));
    }
    if let Some(name) = name {
        return config.device(name).ok_or_else(|| {
            let known: Vec<&str> = config.devices.iter().map(|d| d.name.as_str()).collect();
            format!(
                "no device {name}. Known: {}. Add one with: mtcap add <name> <host> <user>",
                known.join(", ")
            )
        });
    }
    let labels: Vec<String> = config
        .devices
        .iter()
        .map(|d| format!("{:16} {}@{}", d.name, d.user, d.host))
        .collect();
    Ok(&config.devices[choose("device", &labels)?])
}

fn pick_preset<'a>(
    config: &'a Config,
    name: Option<&String>,
    ask: bool,
) -> Result<&'a Preset, String> {
    if let Some(name) = name {
        return config
            .preset(name)
            .ok_or_else(|| format!("no preset {name}; see mtcap presets"));
    }
    if !ask {
        return config
            .preset("all")
            .ok_or_else(|| "no preset all".to_string());
    }
    let labels: Vec<String> = config
        .presets
        .iter()
        .map(|p| format!("{:14} {}", p.name, p.about))
        .collect();
    Ok(&config.presets[choose("filter", &labels)?])
}

fn pick_interface(api: &mut Api) -> Result<Option<String>, String> {
    let rows = api.run(&["/interface/print", "=.proplist=name,type,running"])?;
    let mut labels = vec!["(all interfaces)".to_string()];
    let names: Vec<&String> = rows.iter().filter_map(|r| r.get("name")).collect();
    for row in &rows {
        let get = |k: &str| row.get(k).map_or("", String::as_str);
        let state = if get("running") == "true" {
            ""
        } else {
            "  (down)"
        };
        labels.push(format!("{:24} {}{state}", get("name"), get("type")));
    }
    let i = choose("interface", &labels)?;
    Ok(if i == 0 {
        None
    } else {
        names.get(i - 1).map(|n| n.to_string())
    })
}

fn cmd_capture(mut opts: Opts) -> Result<(), String> {
    let config = Config::load()?;
    let guided = opts.positional.is_empty();
    let device = pick_device(&config, opts.positional.first())?.clone();
    let preset = pick_preset(&config, opts.positional.get(1), guided)?.clone();
    let save = save_path(&opts, &format!("{}-{}", device.name, preset.name));
    resolve_view(&opts, save.is_some())?;
    let (mut api, password) = open(&device)?;

    let _lock = device_lock(&device.name)?;
    if state_file(&device.name).exists() {
        return Err(format!(
            "pending capture state; inspect it and run mtcap stop {}",
            device.name
        ));
    }
    if guard(&mut api)?.is_some() {
        return Err("router already has a capture watchdog".into());
    }
    let current = sniffer(&mut api)?;
    if current.get("running").is_some_and(|v| same(v, "yes")) && !opts.takeover {
        return Err("the sniffer is already running; --takeover takes it over".into());
    }
    if !opts.override_cpu
        && cpu_load(&mut api).ok_or("cannot verify router CPU")? >= CPU_START_LIMIT
    {
        return Err("CPU start threshold reached; --override-cpu overrides the preflight".into());
    }
    if opts.interface.as_deref() == Some("?") || (guided && opts.interface.is_none()) {
        opts.interface = pick_interface(&mut api)?;
    }
    let known = host_names(Some(&mut api), Some(&device), &config);
    if let Some(value) = opts.ip.clone() {
        let address = resolve_host(&value, &known)?;
        if address != value {
            eprintln!("mtcap: {value} is {address}");
        }
        opts.ip = Some(address);
    }
    let target = configured(&device.stream_to, api.local_ip(), "this computer's address")?;
    let source = configured(&device.source, api.peer_ip(), "the router's address")?;

    let (changes, notes) = plan(&current, &preset, &opts, target);
    let mut saved: BTreeMap<String, String> = changes
        .keys()
        .map(|k| (k.clone(), current.get(k).cloned().unwrap_or_default()))
        .collect();
    if let Some(enabled) = current.get("streaming-enabled") {
        saved.insert("streaming-enabled".into(), enabled.clone());
    }
    let running = current.get("running").is_some_and(|v| same(v, "yes"));
    let session = Session {
        running,
        owner: token()?,
        device: device.name.clone(),
        host: device.host.clone(),
        saved,
    };
    let path = state_file(&device.name);
    let bytes = serde_json::to_vec_pretty(&session).map_err(|e| e.to_string())?;
    let mut state = new_file(&path).map_err(|e| e.to_string())?;
    state
        .write_all(&bytes)
        .and_then(|_| state.sync_all())
        .map_err(|e| e.to_string())?;
    // the filter as the router will have it: what we set, plus what was already right
    let effective = |key: &str| {
        changes
            .get(key)
            .or_else(|| current.get(key))
            .cloned()
            .unwrap_or_default()
    };
    let mut filters: Vec<String> = current
        .keys()
        .filter(|k| {
            k.starts_with("filter-")
                && !matches!(
                    k.as_str(),
                    "filter-stream" | "filter-direction" | "filter-operator-between-entries"
                )
        })
        .map(|k| (k, effective(k)))
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{}={}", &k[7..], v.replace(';', ",")))
        .collect();
    let headers = same(&effective("only-headers"), "yes");
    if filters.is_empty() {
        filters.push("everything".to_string());
    }
    let router_filter = filters.join(" and ");
    eprintln!(
        "mtcap: {} → {target}, preset {}\n       router sends: {router_filter}{}",
        device.name,
        preset.name,
        if headers { ", headers only" } else { "" }
    );
    for note in &notes {
        eprintln!("       note: {note}");
    }

    let names = if opts.no_names { HashMap::new() } else { known };
    let (stats, result) = {
        let mut hooks = Router {
            api: &mut api,
            changes: &changes,
            state: &session,
            current: &current,
            hot: 0,
        };
        capture(
            source,
            &shown(&preset.display, &opts),
            &opts,
            &config.presets,
            names,
            save.as_ref(),
            &mut hooks,
        )
    };
    let restored = recover(&mut api, &session)
        .or_else(|_| recover(&mut connect(&device, &password)?, &session))
        .map_err(|e| format!("recovery unconfirmed: {e}; run mtcap stop {}", device.name));
    finish(
        &stats,
        save.as_ref(),
        serde_json::json!({
            "session": session.owner, "device": device.name, "host": device.host, "preset": preset.name, "display": preset.display,
            "interface": opts.interface.clone().unwrap_or_else(|| "all".into()),
            "router_filter": router_filter, "headers_only": headers,
        }),
    );
    restored.and(result)
}

/// A saved capture, shown the way a live one is.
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

fn cmd_listen(opts: Opts) -> Result<(), String> {
    let config = Config::load()?;
    let address = opts
        .positional
        .get(1)
        .ok_or("usage: mtcap listen <ip> [preset]")?;
    let source: Ipv4Addr = address
        .parse()
        .map_err(|_| "listen needs an IPv4 address")?;
    let preset = pick_preset(&config, opts.positional.get(2), false)?.clone();
    let save = save_path(&opts, &format!("listen-{address}"));
    let (stats, result) = capture(
        source,
        &shown(&preset.display, &opts),
        &opts,
        &config.presets,
        if opts.no_names {
            HashMap::new()
        } else {
            host_names(None, None, &config)
        },
        save.as_ref(),
        &mut Idle,
    );
    finish(
        &stats,
        save.as_ref(),
        serde_json::json!({
            "device": address, "preset": preset.name, "display": preset.display,
            "interface": "-", "router_filter": "set by hand",
        }),
    );
    result
}

fn cmd_stop(opts: Opts) -> Result<(), String> {
    let config = Config::load()?;
    let name = opts.positional.get(1).ok_or("usage: mtcap stop <device>")?;
    let device = config
        .device(name)
        .ok_or_else(|| format!("no device {name}"))?
        .clone();
    let _lock = device_lock(name)?;
    let raw = fs::read(state_file(name)).map_err(|e| format!("no readable recovery state: {e}"))?;
    let session: Session = serde_json::from_slice(&raw).map_err(|_| {
        "legacy or damaged snapshot: inspect the saved settings and restore manually"
    })?;
    if session.device != *name || session.host != device.host {
        return Err("snapshot belongs to another device".into());
    }
    let (mut api, _) = open(&device)?;
    recover(&mut api, &session)?;
    println!("capture session recovered");
    Ok(())
}

fn run(opts: Opts) -> Result<(), String> {
    let arg = |i: usize| opts.positional.get(i).map(String::as_str);
    match arg(0) {
        Some("help") => println!("{HELP}"),
        Some("devices") => {
            let devices = Config::load()?.devices;
            if opts.json {
                let rows: Vec<_> = devices
                    .iter()
                    .map(|d| serde_json::json!({"name":d.name,"host":d.host,"port":d.port}))
                    .collect();
                diagnostics::output(serde_json::json!({"schema_version":1,"devices":rows}), true);
                return Ok(());
            }
            for d in devices {
                println!("{:16} {}@{}:{}", d.name, d.user, d.host, d.port);
            }
        }
        Some("presets") => {
            let presets = Config::load()?.presets;
            if opts.json {
                let rows:Vec<_>=presets.iter().map(|p|serde_json::json!({"name":p.name,"about":p.about,"router":p.router,"display":p.display})).collect();
                diagnostics::output(serde_json::json!({"schema_version":1,"presets":rows}), true);
                return Ok(());
            }
            for p in presets {
                let router: Vec<String> =
                    p.router.iter().map(|(k, v)| format!("{k}={v}")).collect();
                println!(
                    "{:14} {}\n{:14}   view:   {}\n{:14}   router: {}",
                    p.name,
                    p.about,
                    "",
                    if p.display.is_empty() {
                        "everything"
                    } else {
                        &p.display
                    },
                    "",
                    if router.is_empty() {
                        "everything, headers only".to_string()
                    } else {
                        router.join(" and ")
                    }
                );
            }
        }
        Some("add") => {
            let (Some(name), Some(host), Some(user)) = (arg(1), arg(2), arg(3)) else {
                return Err("usage: mtcap add <name> <host> <user> [port]".into());
            };
            let port = match arg(4) {
                Some(p) => p.parse().map_err(|_| "the port must be a number")?,
                None => config::default_port(),
            };
            config::add_device(name, host, user, port)?;
            println!("added {name}; the password is asked at the first capture");
        }
        Some("forget") => {
            secret::forget(arg(1).ok_or("usage: mtcap forget <device>")?)?;
            println!("forgotten");
        }
        Some("stop") => return cmd_stop(opts),
        Some("hosts") => return cmd_hosts(opts),
        Some("tui") => return library::tui(),
        Some("captures") => return library::browse(opts),
        Some("multi") => return multi::capture(opts),
        Some("correlate") => {
            return multi::correlate(
                Path::new(arg(1).ok_or("correlate <combined.pcapng>")?),
                opts.json,
            )
        }
        Some("completions") => {
            let commands="devices presets hosts conns flows doctor l2 stop listen report show captures multi correlate tui add forget geoip";
            match arg(1).unwrap_or("bash") {
                "bash" => println!("complete -W '{commands}' mtcap"),
                "zsh" => {
                    println!("#compdef mtcap\n_arguments '1:command:({commands})' '*:file:_files'")
                }
                "fish" => println!("complete -c mtcap -n '__fish_use_subcommand' -a '{commands}'"),
                _ => return Err("supported shells: bash, zsh, fish".into()),
            }
        }
        Some("conns" | "flows") => return diagnostics::flows(opts),
        Some("l2") => return diagnostics::router(opts, true),
        Some("doctor") => return diagnostics::doctor(opts),
        Some("geoip") => return geo::update(),
        Some("report") => return report::run(arg(1), opts.json),
        Some("show") => return cmd_show(opts),
        Some("listen") => return cmd_listen(opts),
        _ if act::handles(&opts.positional) => return act::run(opts),
        _ => return cmd_capture(opts),
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{HELP}");
        return;
    }
    // SIGINT, SIGTERM, SIGHUP: finish the loop and restore the router
    for sig in [2, 15, 1] {
        unsafe { signal(sig, on_signal) };
    }
    let opts = parse_args(args).unwrap_or_else(|e| {
        eprintln!("mtcap: {e}");
        std::process::exit(2)
    });
    if let Err(e) = run(opts) {
        eprintln!("mtcap: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn current() -> Row {
        [
            ("running", "false"),
            ("streaming-enabled", "false"),
            ("streaming-server", "0.0.0.0:37008"),
            ("filter-stream", "false"),
            ("file-name", ""),
            ("filter-dst-port", "53"),
            ("filter-port", ""),
            ("filter-interface", ""),
            ("filter-ip-address", ""),
            ("filter-ip-protocol", ""),
            ("filter-direction", "any"),
            ("filter-operator-between-entries", "or"),
            ("memory-limit", "100KiB"),
            ("only-headers", "false"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    fn opts(args: &[&str]) -> Opts {
        parse_args(args.iter().map(|s| s.to_string()).collect()).unwrap()
    }

    fn preset(router: &[(&str, &str)]) -> Preset {
        Preset {
            name: "p".into(),
            about: String::new(),
            display: String::new(),
            router: router
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    fn planned(preset: &Preset, args: &[&str]) -> BTreeMap<String, String> {
        plan(
            &current(),
            preset,
            &opts(args),
            "192.0.2.10".parse().unwrap(),
        )
        .0
    }

    #[test]
    fn plan_clears_leftovers_and_enables_streaming() {
        let changes = planned(&preset(&[]), &[]);
        assert_eq!(changes["streaming-enabled"], "yes");
        assert_eq!(changes["streaming-server"], "192.0.2.10:37008");
        assert_eq!(changes["filter-stream"], "yes");
        assert_eq!(changes["filter-dst-port"], ""); // a filter left on the router is cleared
        assert_eq!(changes["only-headers"], "yes"); // nothing narrows it: headers only
        assert!(!changes.contains_key("filter-port")); // already empty: untouched
        assert!(!changes.contains_key("memory-limit"));
        assert!(!changes.contains_key("file-name"));
        assert!(!planned(&preset(&[]), &["--full"]).contains_key("only-headers"));
        // already off
    }

    #[test]
    fn command_line_adds_to_the_preset() {
        let web = preset(&[("filter-port", "80,443,53")]);
        let narrowed = planned(&web, &["--ip", "192.0.2.50", "-i", "bridge"]);
        assert_eq!(narrowed["filter-port"], "80,443,53");
        assert_eq!(narrowed["filter-ip-address"], "192.0.2.50");
        assert_eq!(narrowed["filter-interface"], "bridge");
        assert!(!narrowed.contains_key("only-headers")); // narrowed: whole packets, as the router has it
        assert_eq!(planned(&web, &["--port", "8443"])["filter-port"], "8443"); // replaces the preset's ports
    }

    #[test]
    fn an_interface_alone_is_still_everything() {
        let (changes, notes) = plan(
            &current(),
            &preset(&[]),
            &opts(&["-i", "ether1"]),
            "192.0.2.10".parse().unwrap(),
        );
        assert_eq!(changes["filter-interface"], "ether1");
        assert_eq!(changes["only-headers"], "yes");
        assert_eq!(notes.len(), 1);
    }

    #[test]
    fn a_stray_operator_is_reset() {
        let mut strict = current();
        strict.insert("filter-operator-between-entries".into(), "and".into());
        let changes = plan(
            &strict,
            &preset(&[("filter-port", "53")]),
            &opts(&[]),
            "192.0.2.10".parse().unwrap(),
        )
        .0;
        assert_eq!(changes["filter-operator-between-entries"], "or"); // lists must mean "any of"
    }

    #[test]
    fn the_stream_filter_is_off_when_udp_cannot_match() {
        // filter-stream would hide this computer's pings
        assert!(
            !planned(&preset(&[("filter-ip-protocol", "tcp,icmp")]), &[])
                .contains_key("filter-stream")
        );
        assert_eq!(
            planned(&preset(&[("filter-ip-protocol", "udp,icmp")]), &[])["filter-stream"],
            "yes"
        );
        assert_eq!(
            planned(&preset(&[("filter-port", "53")]), &[])["filter-stream"],
            "yes"
        );
    }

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

    #[test]
    fn watchdog_script_is_one_line() {
        assert!(!watchdog_script("abc").contains('\n'));
        assert_ne!(watchdog_script("abc"), watchdog_script("def"));
    }

    #[test]
    fn routeros6_gets_a_bare_address() {
        let mut old = current();
        old.insert("streaming-server".into(), "0.0.0.0".into());
        let changes = plan(
            &old,
            &preset(&[]),
            &opts(&[]),
            "192.0.2.10".parse().unwrap(),
        )
        .0;
        assert_eq!(changes["streaming-server"], "192.0.2.10");
    }

    #[test]
    fn lists_compare_regardless_of_separator() {
        assert!(same("http;https", "http,https") && same("true", "yes") && !same("53", "54"));
    }

    #[test]
    fn options() {
        let o = opts(&[
            "home",
            "dns",
            "-w",
            "x.pcap",
            "-t",
            "30",
            "--tshark",
            "--takeover",
        ]);
        assert_eq!(o.positional, ["home", "dns"]);
        assert_eq!(o.seconds, Some(30));
        assert!(o.view == View::Tshark && o.takeover && !o.override_cpu);
        assert!(parse_args(vec!["--bogus".into()]).is_err());
        assert!(parse_args(vec!["-t".into()]).is_err());
    }
}
