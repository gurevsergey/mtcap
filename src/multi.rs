use crate::cli::Opts;
use crate::{config::Config, diagnostics::output, library::group_dir, new_file, report, STOP};
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::Ordering;
use std::time::Duration;

struct Point {
    input: BufReader<File>,
    next: Option<(u64, u32, Vec<u8>)>,
}

fn block(w: &mut impl Write, kind: u32, mut data: Vec<u8>) -> std::io::Result<()> {
    data.resize(data.len().next_multiple_of(4), 0);
    let len = (data.len() + 12) as u32;
    w.write_all(&kind.to_le_bytes())?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(&data)?;
    w.write_all(&len.to_le_bytes())
}

impl Point {
    fn advance(&mut self) -> std::io::Result<()> {
        let mut h = [0; 16];
        if self.input.read(&mut h[..1])? == 0 {
            self.next = None;
            return Ok(());
        }
        self.input.read_exact(&mut h[1..])?;
        let n = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().unwrap());
        if n(8) > 262144 || n(8) > n(12) || n(4) >= 1_000_000 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid capture record",
            ));
        }
        let mut data = vec![0; n(8) as usize];
        self.input.read_exact(&mut data)?;
        self.next = Some((n(0) as u64 * 1_000_000 + n(4) as u64, n(12), data));
        Ok(())
    }
}

/// Each input is a classic little-endian Ethernet PCAP produced by this process.
pub fn merge(inputs: &[(String, PathBuf)], out: &Path) -> Result<(), String> {
    let build = || -> std::io::Result<()> {
        let mut w = BufWriter::new(new_file(out)?);
        let mut section = vec![0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0];
        section.extend([0xff; 8]);
        block(&mut w, 0x0a0d0d0a, section)?;
        let mut points = Vec::new();
        for (name, path) in inputs {
            let mut input = BufReader::new(File::open(path)?);
            let mut head = [0; 24];
            input.read_exact(&mut head)?;
            if head.as_slice() != crate::capture::pcap_header() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "unexpected PCAP header",
                ));
            }
            let mut idb = vec![1, 0, 0, 0];
            idb.extend(262144u32.to_le_bytes());
            idb.extend(2u16.to_le_bytes());
            let len = u16::try_from(name.len()).map_err(std::io::Error::other)?;
            idb.extend(len.to_le_bytes());
            idb.extend(name.as_bytes());
            idb.resize(idb.len().next_multiple_of(4), 0);
            idb.extend([0; 4]);
            block(&mut w, 1, idb)?;
            let mut p = Point { input, next: None };
            p.advance()?;
            points.push(p);
        }
        while let Some((id, _)) = points
            .iter()
            .enumerate()
            .filter_map(|(i, p)| Some((i, p.next.as_ref()?.0)))
            .min_by_key(|(_, t)| *t)
        {
            let (time, len, data) = points[id].next.take().unwrap();
            let mut epb = Vec::with_capacity(data.len() + 24);
            for n in [
                id as u32,
                (time >> 32) as u32,
                time as u32,
                data.len() as u32,
                len,
            ] {
                epb.extend(n.to_le_bytes());
            }
            epb.extend(data);
            block(&mut w, 6, epb)?;
            points[id].advance()?;
        }
        w.flush()
    };
    build().map_err(|e| e.to_string())
}

fn stop(children: &mut [Child]) {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    for ch in children.iter_mut() {
        if ch.try_wait().ok() == Some(None) {
            unsafe {
                kill(ch.id() as i32, 15);
            }
        }
    }
    for ch in children {
        let _ = ch.wait();
    }
}

pub fn capture(opts: Opts) -> Result<(), String> {
    let preset = opts
        .positional
        .get(1)
        .ok_or("multi <preset> <device> <device> ...")?;
    let devices = &opts.positional[2..];
    if !(2..=16).contains(&devices.len()) {
        return Err("select 2–16 distinct devices".into());
    }
    let cfg = Config::load()?;
    if cfg.preset(preset).is_none() {
        return Err("unknown preset".into());
    }
    let mut sources = std::collections::HashSet::new();
    for d in devices {
        let device = cfg.device(d).ok_or_else(|| format!("unknown device {d}"))?;
        let source = match &device.source {
            Some(ip) => ip
                .parse::<std::net::Ipv4Addr>()
                .map_err(|_| format!("invalid source for {d}"))?,
            None => {
                use std::net::ToSocketAddrs;
                let addr = (device.host.as_str(), device.port)
                    .to_socket_addrs()
                    .map_err(|e| e.to_string())?
                    .next()
                    .ok_or("no router address")?;
                let std::net::IpAddr::V4(ip) = addr.ip() else {
                    return Err(format!("set IPv4 TZSP source for {d}"));
                };
                ip
            }
        };
        if !sources.insert(source) {
            return Err(format!("indistinguishable TZSP source {source} for {d}"));
        }
    }
    if opts.write.is_some() || opts.no_save || opts.rotate_bytes.is_some() {
        return Err("multi manages its individual capture files".into());
    }
    let dir = group_dir()?;
    let mut children = Vec::new();
    let mut points = Vec::new();
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let run = (|| {
        for (i, d) in devices.iter().enumerate() {
            let path = dir.join(format!("point-{i}.pcap"));
            let mut cmd = Command::new(&exe);
            cmd.args([d, preset, "--no-view", "-w"]).arg(&path).args([
                "-t",
                &opts.seconds.unwrap_or(600).to_string(),
                "--max-bytes",
                &opts.max_bytes.to_string(),
                "--max-rate",
                &opts.max_rate.to_string(),
            ]);
            for (name, value) in [
                ("-i", &opts.interface),
                ("--ip", &opts.ip),
                ("--proto", &opts.proto),
                ("--port", &opts.port),
            ] {
                if let Some(value) = value {
                    cmd.args([name, value]);
                }
            }
            for (flag, on) in [
                ("--headers", opts.headers),
                ("--full", opts.full),
                ("--takeover", opts.takeover),
                ("--override-cpu", opts.override_cpu),
            ] {
                if on {
                    cmd.arg(flag);
                }
            }
            children.push(
                cmd.stdin(std::process::Stdio::null())
                    .spawn()
                    .map_err(|e| e.to_string())?,
            );
            points.push((d.to_string(), path));
        }
        loop {
            if STOP.load(Ordering::SeqCst) {
                break;
            }
            let mut done = 0;
            for child in &mut children {
                if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                    if !status.success() {
                        return Err(format!(
                            "capture point failed ({status}); inspect {}",
                            dir.display()
                        ));
                    }
                    done += 1;
                }
            }
            if done == children.len() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    })();
    stop(&mut children);
    run?;
    let mut manifest = Vec::new();
    for (name, path) in &points {
        let side = std::fs::read(path.with_extension("json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
        manifest.push(json!({"point":name,"session":side.as_ref().and_then(|v|v.get("session")),"file":path.file_name(),"observed":path.is_file(),"incomplete":side.as_ref().and_then(|v|v.get("incomplete"))}));
    }
    points.retain(|(_, p)| p.is_file());
    if points.is_empty() {
        return Err("no frames at any capture point".into());
    }
    let path = dir.join("combined.pcapng");
    merge(&points, &path)?;
    let meta = json!({"schema_version":1,"points":manifest,"time_basis":"host arrival at TZSP receiver","clock_error_us":null,"incomplete":manifest.iter().any(|p|p["observed"]!=true || p["incomplete"]!=false)});
    new_file(&path.with_extension("json"))
        .and_then(|mut f| f.write_all(meta.to_string().as_bytes()))
        .map_err(|e| e.to_string())?;
    println!("{}", path.display());
    Ok(())
}

pub fn correlate(path: &Path, machine: bool) -> Result<(), String> {
    struct Observation {
        time: f64,
        fingerprint: [u8; 32],
        sequence: String,
        section: String,
        interface: String,
        frame: String,
        tuple: Option<String>,
    }
    let mut seen = VecDeque::<Observation>::new();
    let mut candidates = Vec::new();
    let mut total = 0u64;
    let mut points = BTreeMap::<String, u64>::new();
    report::rows(
        path,
        "tcp.len > 0 && !(icmp || icmpv6)",
        &[
            "frame.number",
            "frame.time_epoch",
            "frame.interface_id",
            "tcp.seq_raw",
            "tcp.payload",
            "ip.src",
            "ipv6.src",
            "tcp.srcport",
            "ip.dst",
            "ipv6.dst",
            "tcp.dstport",
            "frame.section_number",
            "frame.protocols",
        ],
        |r| {
            if r[2].is_empty() || r[4].is_empty() || r[11].is_empty() {
                return;
            }
            *points.entry(r[2].into()).or_default() += 1;
            let t = r[1].parse::<f64>().unwrap_or_default();
            let fingerprint = openssl::sha::sha256(r[4].as_bytes());
            let network_layers: Vec<_> = r[12]
                .split(':')
                .take_while(|p| *p != "tcp")
                .filter(|p| matches!(*p, "ip" | "ipv6"))
                .collect();
            let tuple = match network_layers.as_slice() {
                ["ip"] => Some((r[5], r[8])),
                ["ipv6"] => Some((r[6], r[9])),
                _ => None,
            }
            .map(|(src, dst)| format!("[{src}]:{} → [{dst}]:{}", r[7], r[10]));
            if let Some(previous) = seen.iter().rev().find(|p| {
                (t - p.time).abs() <= 1.0
                    && p.fingerprint == fingerprint
                    && p.sequence == r[3]
                    && p.section == r[11]
                    && p.interface != r[2]
            }) {
                total += 1;
                if candidates.len() < 100 {
                    let changed = previous
                        .tuple
                        .as_ref()
                        .zip(tuple.as_ref())
                        .map(|(a, b)| a != b);
                    candidates.push(json!({"frames":[previous.frame,r[0]], "section":r[11],
                        "interfaces":[previous.interface,r[2]], "tuple_changed":changed}));
                }
            }
            if seen.len() >= 1024 {
                seen.pop_front();
            }
            seen.push_back(Observation {
                time: t,
                fingerprint,
                sequence: r[3].into(),
                section: r[11].into(),
                interface: r[2].into(),
                frame: r[0].into(),
                tuple,
            });
        },
    )?;
    output(
        json!({"schema_version":1,"points":points,"candidate_count":total,"examples":candidates,"inference":"TCP sequence and payload match within a 1 s host-arrival window. NAT can change tuples. Actual path and transit time unknown."}),
        machine,
    );
    Ok(())
}
