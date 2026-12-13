//! Capture session lifecycle, RouterOS sniffer settings and recovery.

mod record;
mod watchdog;

use crate::{
    api::{Api, Row},
    capture,
    cli::{pick_device, pick_interface, pick_preset, Opts},
    config::{self, Config, Preset},
    connect, host_names, lock_exclusive, new_file, open, private_dir, resolve_host, resolve_view,
    shown, token,
};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

/// Refuse to start above this router CPU load, and stop when it stays above the second one.
const CPU_START_LIMIT: u32 = 80;
const CPU_RUN_LIMIT: u32 = 90;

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
        watchdog::arm(self.api, &self.state.owner)?;
        let now = sniffer(self.api)?;
        if now.get("running") != self.current.get("running")
            || self.state.saved.iter().any(|(k, v)| now.get(k) != Some(v))
        {
            return Err("sniffer changed during preparation".into());
        }
        // Persist intent before the first sniffer mutation, including an ambiguous API reply.
        let id = watchdog::owned(self.api, &self.state.owner)?;
        mark_started(&self.state.device)?;
        watchdog::renew(self.api, &id)?;
        if now.get("running").is_some_and(|v| same(v, "yes")) {
            self.api.run(&["/tool/sniffer/stop"])?;
        }
        sniffer_set(self.api, self.changes)?;
        self.api.run(&["/tool/sniffer/start"]).map(|_| ())
    }

    fn tick(&mut self) -> Result<(), String> {
        let id = watchdog::owned(self.api, &self.state.owner)?;
        watchdog::renew(self.api, &id)?;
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

pub(crate) fn state_file(device: &str) -> PathBuf {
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

pub(crate) fn device_lock(device: &str) -> Result<fs::File, String> {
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

// A profile lock alone cannot distinguish aliases behind the same NAT.
fn source_lock(ip: Ipv4Addr) -> Result<fs::File, String> {
    let dir = state_file("unused").parent().unwrap().join("receivers");
    private_dir(&dir).map_err(|e| e.to_string())?;
    let f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(dir.join(ip.to_string()))
        .map_err(|e| e.to_string())?;
    lock_exclusive(&f, true).map_err(|e| {
        format!("Cannot reserve TZSP source {ip}. Check NAT or an active session: {e}")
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
    match watchdog::guard(api)? {
        Some(row) if row.get("on-event") == Some(&watchdog::script(&session.owner)) => {
            let id = row.get(".id").ok_or("watchdog missing .id")?;
            if started {
                api.run(&["/tool/sniffer/stop"])?;
                watchdog::suspend(api, id)?;
                sniffer_set(api, &session.saved)?;
                if session.running {
                    api.run(&["/tool/sniffer/start"])?;
                }
                fs::remove_file(&marker).map_err(|e| e.to_string())?;
            }
            watchdog::remove(api, id)?;
        }
        _ if started => {
            return Err("watchdog ownership lost; inspect sniffer and saved state manually".into())
        }
        _ => {}
    }
    fs::remove_file(path).map_err(|e| e.to_string())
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

pub(crate) fn cmd_capture(opts: Opts) -> Result<(), String> {
    capture_with_config(opts, Config::load()?)
}
pub(crate) fn capture_with_config(mut opts: Opts, config: Config) -> Result<(), String> {
    let guided = opts.positional.is_empty();
    let device = pick_device(&config, opts.positional.first())?.clone();
    let preset = pick_preset(&config, opts.positional.get(1), guided)?.clone();
    let save = record::save_path(&opts, &format!("{}-{}", device.name, preset.name));
    resolve_view(&opts, save.is_some())?;
    let (mut api, password) = open(&device)?;

    let _lock = device_lock(&device.name)?;
    if state_file(&device.name).exists() {
        return Err(format!(
            "pending capture state; inspect it and run mtcap stop {}",
            device.name
        ));
    }
    if watchdog::guard(&mut api)?.is_some() {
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

    let _source_lock = source_lock(source)?;
    let (changes, notes) = plan(&current, &preset, &opts, target);
    if opts.monitor && notes.iter().any(|s| s.contains("skipped")) {
        return Err(notes.join(", "));
    }
    if crate::STOP.load(std::sync::atomic::Ordering::SeqCst) {
        return Err("start cancelled".into());
    }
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
        record::capture(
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
    record::finish(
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

pub(crate) fn cmd_listen(opts: Opts) -> Result<(), String> {
    let config = Config::load()?;
    let address = opts
        .positional
        .get(1)
        .ok_or("usage: mtcap listen <ip> [preset]")?;
    let source: Ipv4Addr = address
        .parse()
        .map_err(|_| "listen needs an IPv4 address")?;
    let _source_lock = source_lock(source)?;
    let preset = pick_preset(&config, opts.positional.get(2), false)?.clone();
    let save = record::save_path(&opts, &format!("listen-{address}"));
    let (stats, result) = record::capture(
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
    record::finish(
        &stats,
        save.as_ref(),
        serde_json::json!({
            "device": address, "preset": preset.name, "display": preset.display,
            "interface": "-", "router_filter": "set by hand",
        }),
    );
    result
}

pub(crate) fn cmd_stop(opts: Opts) -> Result<(), String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    use crate::cli::opts;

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
}
