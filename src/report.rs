//! Streaming, bounded-memory summaries of saved captures.
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub fn captures_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    home.join("captures")
}

pub fn latest() -> Result<PathBuf, String> {
    let dir = captures_dir();
    let mut files: Vec<_> = crate::library::list(&dir)?
        .into_iter()
        .filter_map(|p| Some((p.metadata().ok()?.modified().ok()?, p)))
        .collect();
    files.sort();
    files
        .pop()
        .map(|(_, p)| p)
        .ok_or_else(|| format!("no captures in {}", dir.display()))
}

pub fn select(file: Option<&str>) -> Result<PathBuf, String> {
    file.map_or_else(latest, |f| Ok(PathBuf::from(f)))
}

/// tshark diagnostics stay on stderr. A partial read or failing child invalidates the report.
pub fn rows(
    file: &Path,
    filter: &str,
    fields: &[&str],
    mut accept: impl FnMut(&[&str]),
) -> Result<(), String> {
    let mut cmd = Command::new("tshark");
    cmd.args(["-n", "-r"]).arg(file).args([
        "-o",
        "frame.generate_md5_hash:TRUE",
        "-T",
        "fields",
        "-E",
        "occurrence=f",
    ]);
    if !filter.is_empty() {
        cmd.args(["-Y", filter]);
    }
    for field in fields {
        cmd.args(["-e", field]);
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start tshark: {e}"))?;
    let read = (|| {
        for line in BufReader::new(child.stdout.take().unwrap()).lines() {
            let line = line?;
            let mut cells: Vec<_> = line.split('\t').collect();
            cells.resize(fields.len(), "");
            accept(&cells);
        }
        Ok::<(), std::io::Error>(())
    })();
    let status = child.wait().map_err(|e| e.to_string())?;
    read.map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "incomplete capture analysis: tshark exited with {status}"
        ))
    }
}

pub(super) fn present(v: &str) -> bool {
    !matches!(v, "" | "0" | "False" | "false")
}

const MAX_KEYS: usize = 8192;
fn add(map: &mut HashMap<String, u64>, key: String, delta: u64) {
    if map.len() < MAX_KEYS || map.contains_key(&key) {
        *map.entry(key).or_default() += delta;
    } else {
        *map.entry("(additional keys)".into()).or_default() += delta;
    }
}

fn top(map: HashMap<String, u64>, count: usize) -> Vec<(String, u64)> {
    let mut pairs: Vec<_> = map.into_iter().collect();
    pairs.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    pairs.truncate(count);
    pairs
}

struct RecentFrame {
    hash: String,
    sequence: String,
    time: f64,
    interface: Option<(u32, u32)>,
}

pub fn summary(file: &Path) -> Result<Value, String> {
    let fields = [
        "frame.number",
        "frame.time_epoch",
        "frame.len",
        "frame.protocols",
        "ip.src",
        "ipv6.src",
        "ip.dst",
        "ipv6.dst",
        "frame.interface_id",
        "frame.md5_hash",
        "frame.cap_len",
        "tcp.seq_raw",
        "tcp.analysis.retransmission",
        "tcp.analysis.fast_retransmission",
        "tcp.analysis.spurious_retransmission",
        "tcp.analysis.zero_window",
        "tcp.flags.reset",
        "dns.flags.response",
        "dns.flags.rcode",
        "dns.response_to",
        "dns.time",
        "dns.qry.name",
        "icmp.type",
        "icmp.code",
        "icmpv6.type",
        "icmpv6.code",
        "tcp.stream",
        "frame.section_number",
    ];
    let mut packets = 0u64;
    let mut bytes = 0u64;
    let (mut start, mut end) = (f64::INFINITY, f64::NEG_INFINITY);
    let mut counts = BTreeMap::<&str, u64>::new();
    let mut protocols = HashMap::new();
    let mut conversations = HashMap::new();
    let mut resets = HashMap::new();
    let mut dns_errors = HashMap::new();
    let mut slowest = Vec::<(u64, String)>::new();
    let mut latency = BTreeMap::<u64, u64>::new();
    let mut last_frames = VecDeque::<RecentFrame>::new();
    let mut unanswered = std::collections::HashSet::<u64>::new();
    let mut untracked = false;
    let mut icmp = HashMap::new();
    rows(file, "", &fields, |r| {
        packets += 1;
        let size = r[2].parse::<u64>().unwrap_or(0);
        bytes += size;
        let t = r[1].parse::<f64>().unwrap_or(0.0);
        start = start.min(t);
        end = end.max(t);
        add(
            &mut protocols,
            r[3].rsplit(':')
                .find(|p| *p != "data")
                .unwrap_or("?")
                .to_owned(),
            1,
        );
        let network = r[3].split(':').find(|p| matches!(*p, "ip" | "ipv6"));
        let (src, dst) = match network {
            Some("ip") => (r[4], r[6]),
            Some("ipv6") => (r[5], r[7]),
            _ => ("", ""),
        };
        if !src.is_empty() && !dst.is_empty() {
            let (a, b) = if src <= dst { (src, dst) } else { (dst, src) };
            add(&mut conversations, format!("{a} ↔ {b}"), size);
        }
        if !r[9].is_empty() && r[10] == r[2] {
            let interface = r[27].parse().ok().zip(r[8].parse().ok());
            let mut matching = last_frames
                .iter()
                .rev()
                .filter(|previous| {
                    previous.hash == r[9]
                        && previous.sequence == r[11]
                        && (t - previous.time).abs() <= 0.002
                })
                .peekable();
            if matching.peek().is_some() {
                let distinct = matching.any(|previous| match (interface, previous.interface) {
                    (Some((section, id)), Some((old_section, old_id))) => {
                        section == old_section && id != old_id
                    }
                    _ => false,
                });
                let key = if distinct {
                    "matching_frames_distinct_interfaces"
                } else {
                    "matching_frames_same_or_unknown_interface"
                };
                *counts.entry(key).or_default() += 1;
            }
            if last_frames.len() >= 128 {
                last_frames.pop_front();
            }
            last_frames.push_back(RecentFrame {
                hash: r[9].into(),
                sequence: r[11].into(),
                time: t,
                interface,
            });
        }
        // A control message can include a copy of the triggering packet. Its
        // TCP flags and DNS fields are not a second transport observation.
        if let Some(protocol) = r[3].split(':').find(|p| matches!(*p, "icmp" | "icmpv6")) {
            let error = match protocol {
                "icmp" if matches!(r[22], "3" | "4" | "5" | "11" | "12") => {
                    Some(format!("ICMP {}:{}", r[22], r[23]))
                }
                "icmpv6" if matches!(r[24], "1" | "2" | "3" | "4") => {
                    Some(format!("ICMPv6 {}:{}", r[24], r[25]))
                }
                _ => None,
            };
            if let Some(mut label) = error {
                let layers = r[3]
                    .split(':')
                    .take_while(|p| *p != protocol)
                    .filter(|p| matches!(*p, "ip" | "ipv6"))
                    .count();
                if layers == 1 && !src.is_empty() {
                    label.push_str(" from ");
                    label.push_str(src);
                }
                add(&mut icmp, label, 1);
                return;
            }
        }
        if !r[26].is_empty() {
            *counts.entry("tcp_packets").or_default() += 1;
        }
        if r[12..15].iter().any(|v| present(v)) {
            *counts.entry("tcp_retransmission_frames").or_default() += 1;
        }
        if present(r[15]) {
            *counts.entry("tcp_zero_window").or_default() += 1;
        }
        if present(r[16]) {
            let layers = r[3]
                .split(':')
                .take_while(|p| *p != "tcp")
                .filter(|p| matches!(*p, "ip" | "ipv6"))
                .count();
            let sender = if layers == 1 {
                src
            } else {
                "(encapsulated sender unknown)"
            };
            add(&mut resets, sender.into(), 1);
            *counts.entry("tcp_resets").or_default() += 1;
        }
        if !r[17].is_empty() {
            if present(r[17]) {
                *counts.entry("dns_answers").or_default() += 1;
                if let Ok(query) = r[19].parse::<u64>() {
                    unanswered.remove(&query);
                }
                if present(r[18]) {
                    *counts.entry("dns_failed_answers").or_default() += 1;
                    add(&mut dns_errors, format!("{} rcode {}", r[21], r[18]), 1);
                }
                if let Ok(sec) = r[20].parse::<f64>() {
                    let ms = (sec * 1000.0).round() as u64;
                    *latency.entry(ms.min(60000)).or_default() += 1;
                    slowest.push((ms, r[21].into()));
                    slowest.sort_unstable_by(|a, b| b.cmp(a));
                    slowest.truncate(3);
                }
            } else {
                *counts.entry("dns_queries").or_default() += 1;
                if unanswered.len() < MAX_KEYS {
                    if let Ok(n) = r[0].parse() {
                        unanswered.insert(n);
                    }
                } else {
                    untracked = true;
                }
            }
        }
    })?;
    let mut cumulative = 0;
    let n: u64 = latency.values().sum();
    let median = latency
        .iter()
        .find(|(_, v)| {
            cumulative += **v;
            cumulative >= n.div_ceil(2)
        })
        .map(|(k, _)| k);
    let sidecar = std::fs::read_to_string(file.with_extension("json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    Ok(
        json!({"schema_version":1, "packets":packets,"wire_bytes":bytes,"seconds":if packets==0 {0.0} else {end-start},
        "capture_point":sidecar.as_ref().and_then(|v| v.get("interface")), "capture_incomplete":sidecar.as_ref().and_then(|v| v.get("incomplete")),
        "capture_quality":sidecar.as_ref().and_then(|v|v.get("quality")), "quality_scope":sidecar.as_ref().and_then(|v|v.get("quality_scope")),
        "counts":counts, "protocols":top(protocols,10),"conversations_bytes":top(conversations,8),
        "reset_senders":top(resets,5),"icmp_errors":top(icmp,8),"dns_errors":top(dns_errors,5),
        "dns_median_ms_capped_at_60000":median,"dns_slowest_ms":slowest,
        "dns_queries_without_observed_reply":unanswered.len(),"dns_tracking_saturated":untracked}),
    )
}

pub fn run(file: Option<&str>, json_mode: bool) -> Result<(), String> {
    let file = select(file)?;
    let v = summary(&file)?;
    if json_mode {
        println!("{v}");
        return Ok(());
    }
    println!(
        "{}\nOVERVIEW  {} packets, {} wire bytes, {} s",
        file.display(),
        v["packets"],
        v["wire_bytes"],
        v["seconds"]
    );
    if let Some(point) = v["capture_point"].as_str() {
        println!("  capture point: {point}");
    }
    if v["capture_incomplete"] == true {
        println!("  incomplete capture");
    }
    if let Some(q) = v["capture_quality"].as_object() {
        let scope = v["quality_scope"].as_str().unwrap_or("scope unspecified");
        print!("  receiver ({scope}):");
        for key in [
            "accepted",
            "dropped",
            "invalid",
            "expired",
            "unfinished_datagrams",
        ] {
            if let Some(n) = q.get(key).and_then(Value::as_u64) {
                print!(" {key}={n}");
            }
        }
        println!();
    }
    let secs = v["seconds"].as_f64().unwrap_or_default();
    if secs > 0.0 {
        println!(
            "  {:.1} packets/s",
            v["packets"].as_u64().unwrap_or_default() as f64 / secs
        );
    }
    let counts = &v["counts"];
    let count = |key: &str| counts[key].as_u64().unwrap_or_default();
    for (heading, key) in [
        ("PROTOCOLS (frames)", "protocols"),
        ("TOP CONVERSATIONS (wire bytes)", "conversations_bytes"),
        ("RESET SENDERS", "reset_senders"),
        ("ICMP ERRORS", "icmp_errors"),
        ("DNS ERRORS", "dns_errors"),
    ] {
        if let Some(rows) = v[key].as_array().filter(|a| !a.is_empty()) {
            println!("\n{heading}");
            for row in rows {
                println!("  {:>10}  {}", row[1], row[0].as_str().unwrap_or("?"));
            }
        }
    }
    let tcp = count("tcp_packets");
    if tcp > 0 {
        let repeats = count("tcp_retransmission_frames");
        println!("\nTCP\n  {tcp} packets, {repeats} suspected retransmissions ({:.2}%), {} zero windows, {} resets",100.0*repeats as f64 / tcp as f64,count("tcp_zero_window"),count("tcp_resets"));
    }
    if count("dns_queries") + count("dns_answers") > 0 {
        println!(
            "\nDNS\n  {} queries, {} answers, {} failed, {} without an observed reply{}",
            count("dns_queries"),
            count("dns_answers"),
            count("dns_failed_answers"),
            v["dns_queries_without_observed_reply"],
            if v["dns_tracking_saturated"] == true {
                " (lower bound)"
            } else {
                ""
            }
        );
        if let Some(ms) = v["dns_median_ms_capped_at_60000"].as_u64() {
            println!("  median {ms} ms (capped at 60 s)");
        }
        for row in v["dns_slowest_ms"].as_array().into_iter().flatten() {
            println!("  {} ms  {}", row[0], row[1].as_str().unwrap_or("?"));
        }
    }
    let distinct = count("matching_frames_distinct_interfaces");
    let same = count("matching_frames_same_or_unknown_interface");
    if distinct + same > 0 {
        println!("\nMATCHING FULL FRAMES\n  {distinct} across interfaces, {same} on the same or unknown interface");
    }
    println!("Retransmission flags and repeated frame content are observations at the capture point. Loss location and the cause of repeats are unknown. DNS replies can fall outside the capture.");
    Ok(())
}
