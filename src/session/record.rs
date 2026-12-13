//! Receive a session's frames, feed the viewer and finalize capture files.

use super::Hooks;
use crate::{
    capture,
    cli::{Opts, View},
    config::Preset,
    geo, new_file, private_dir, report, resolve_view, spawn_viewer, view, STOP,
};
use std::collections::HashMap;
use std::fs;
use std::io::{IsTerminal, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    atomic::Ordering,
    mpsc::{sync_channel, RecvTimeoutError},
};
use std::time::{Duration, Instant};

/// Stop after this long unless -t says otherwise.
const DEFAULT_SECONDS: u64 = 600;

const TICK: Duration = Duration::from_secs(15);

fn human(bytes: u64) -> String {
    match bytes {
        0..=1023 => format!("{bytes} B"),
        1024..=1_048_575 => format!("{:.1} KiB", bytes as f64 / 1024.0),
        _ => format!("{:.1} MiB", bytes as f64 / 1_048_576.0),
    }
}

pub(super) struct Stats {
    segments: Vec<(PathBuf, u64, u64)>,
    quality: capture::Quality,
    incomplete: bool,
    packets: u64,
    bytes: u64,
    seconds: u64,
}

/// Where this capture is saved: -w, or a named file in ~/captures unless --no-save.
pub(super) fn save_path(opts: &Opts, label: &str) -> Option<PathBuf> {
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
pub(super) fn capture(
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
    let mut updated = Instant::now() - Duration::from_secs(1);
    while result.is_ok() && !STOP.load(Ordering::SeqCst) {
        if opts.monitor && updated.elapsed() >= Duration::from_millis(500) {
            let q = receiver.fragments.lock().unwrap().quality.clone();
            let _ = writeln!(
                std::io::stdout(),
                "{} {} {} {} {}",
                stats.packets,
                stored,
                q.accepted,
                q.dropped,
                started.elapsed().as_secs()
            );
            updated = Instant::now();
        }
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
    if opts.monitor {
        let _ = writeln!(
            std::io::stdout(),
            "{} {} {} {} {}",
            stats.packets,
            stored,
            stats.quality.accepted,
            stats.quality.dropped,
            started.elapsed().as_secs()
        );
    }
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
pub(super) fn finish(stats: &Stats, save: Option<&PathBuf>, note: serde_json::Value) {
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
