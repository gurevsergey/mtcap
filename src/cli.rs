//! Command-line parsing, selection menus and dispatch.

use crate::{
    act,
    api::Api,
    cmd_hosts, cmd_show,
    config::{self, Config, Device, Preset},
    diagnostics, geo, library, multi, report, secret, session,
};
use std::io::{BufRead, IsTerminal, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub(crate) const HELP: &str = "\
mtcap — live packet capture from MikroTik routers into Wireshark.

mtcap                       pick a device, a filter preset and an interface, then capture
mtcap <device> [preset]     capture from a device (preset defaults to \"all\")
mtcap listen <ip> [preset]  only receive a stream that is already being sent from <ip>
mtcap report [file.pcap]    summary of a capture (the latest one by default)
mtcap show [file] [preset]  a saved capture in the terminal, laid out like a live one;
                            a preset filters the view; pipe into `less -R` for long ones

mtcap tui [device]          interactive workspace (Ctrl+P routers, ? help)
mtcap tui --pcap FILE       inspect a saved capture
mtcap tui --demo            offline demo with the bundled PCAP
mtcap tui --legacy          classic terminal picker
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

#[derive(PartialEq, Clone, Copy)]
pub(crate) enum View {
    Auto,
    Wireshark,
    Tshark,
    None,
}

pub(crate) struct Opts {
    pub(crate) positional: Vec<String>,
    pub(crate) interface: Option<String>,
    pub(crate) ip: Option<String>,
    pub(crate) port: Option<String>,
    pub(crate) proto: Option<String>,
    pub(crate) write: Option<PathBuf>,
    pub(crate) seconds: Option<u64>,
    pub(crate) view: View,
    pub(crate) src: Option<IpAddr>,
    pub(crate) dst: Option<IpAddr>,
    pub(crate) probe: bool,
    pub(crate) check_deps: bool,
    pub(crate) health: Vec<IpAddr>,
    pub(crate) apply: bool,
    pub(crate) dry_run: bool,
    pub(crate) json: bool,
    pub(crate) takeover: bool,
    pub(crate) override_cpu: bool,
    pub(crate) rotate_bytes: Option<u64>,
    pub(crate) max_bytes: u64,
    pub(crate) max_rate: u64,
    pub(crate) headers: bool,
    pub(crate) full: bool,
    pub(crate) no_save: bool,
    pub(crate) raw: bool,
    pub(crate) no_names: bool,
    pub(crate) monitor: bool,
    /// An extra display filter for the view, on top of the preset's.
    pub(crate) filter: Option<String>,
    pub(crate) wide: bool,
    /// Change the router without asking.
    pub(crate) yes: bool,
    pub(crate) comment: Option<String>,
}

pub(crate) fn parse_args(args: Vec<String>) -> Result<Opts, String> {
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
        monitor: false,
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

pub(crate) fn on_path(program: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(program).is_file()))
}

pub(crate) fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// Lets the user pick one of `labels`: fzf when available, a numbered list otherwise.
pub(crate) fn choose(prompt: &str, labels: &[String]) -> Result<usize, String> {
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

pub(crate) fn pick_device<'a>(
    config: &'a Config,
    name: Option<&String>,
) -> Result<&'a Device, String> {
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

pub(crate) fn pick_preset<'a>(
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

pub(crate) fn pick_interface(api: &mut Api) -> Result<Option<String>, String> {
    let rows = api.run(&["/interface/print", "=.proplist=name,type,running"])?;
    let mut labels = vec!["(all interfaces)".to_string()];
    let mut names = vec![None];
    for row in &rows {
        let Some(name) = row.get("name").filter(|n| !n.trim().is_empty()) else {
            continue;
        };
        let get = |k: &str| row.get(k).map_or("", String::as_str);
        let state = if get("running") == "true" {
            ""
        } else {
            "  (down)"
        };
        labels.push(format!("{name:24} {}{state}", get("type")));
        names.push(Some(name));
    }
    let i = choose("interface", &labels)?;
    Ok(names[i].cloned())
}

pub(crate) fn run(opts: Opts) -> Result<(), String> {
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
        Some("stop") => return session::cmd_stop(opts),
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
        Some("listen") => return session::cmd_listen(opts),
        _ if act::handles(&opts.positional) => return act::run(opts),
        _ => return session::cmd_capture(opts),
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn opts(args: &[&str]) -> Opts {
    parse_args(args.iter().map(|s| s.to_string()).collect()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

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
