use crate::cli::{choose, Opts};
use crate::{config::Config, diagnostics::output, new_file, private_dir, report, token};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

pub fn list(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut found = Vec::new();
    if !dir.exists() {
        return Ok(found);
    }
    for e in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let e = e.map_err(|e| e.to_string())?;
        let path = e.path();
        let kind = e.file_type().map_err(|e| e.to_string())?;
        if kind.is_file()
            && matches!(
                path.extension().and_then(|s| s.to_str()),
                Some("pcap" | "pcapng")
            )
        {
            found.push(path);
        } else if kind.is_dir() && e.file_name().to_string_lossy().starts_with("multi-") {
            found.extend(list(&path)?);
        }
    }
    found.sort();
    Ok(found)
}

fn note(path: &Path) -> Value {
    fs::read(path.with_extension("json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}
fn tags(path: &Path) -> Vec<String> {
    fs::read(path.with_extension("tags.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn browse(opts: Opts) -> Result<(), String> {
    let dir = report::captures_dir();
    let arg = |i: usize| opts.positional.get(i).map(String::as_str);
    let all = list(&dir)?;
    match arg(1).unwrap_or("list") {
        "list" | "search" => {
            let query = arg(2).unwrap_or("").to_lowercase();
            let rows: Vec<_>=all.iter().filter_map(|p|{
                let meta=note(p);let tags=tags(p);
                let row=json!({"path":p,"device":meta["device"],"preset":meta["preset"],"tags":tags,"bytes":p.metadata().ok()?.len()});
                row.to_string().to_lowercase().contains(&query).then_some(row)
            }).collect();
            output(json!({"schema_version":1,"captures":rows}), opts.json);
        }
        "tag" | "open" | "export" => {
            let path = Path::new(arg(2).ok_or("specify a capture path")?);
            if arg(1) == Some("export") {
                let s = report::summary(path)?;
                let aggregate = json!({"schema_version":1,"packets":s["packets"],"wire_bytes":s["wire_bytes"],"seconds":s["seconds"],"counts":s["counts"],"capture_incomplete":s["capture_incomplete"]});
                match arg(3).unwrap_or("json") {
                    "json" => println!("{aggregate}"),
                    "markdown" => {
                        println!("# Capture summary\n");
                        for (k, v) in aggregate.as_object().unwrap() {
                            println!("- {k} — {v}");
                        }
                    }
                    _ => return Err("export formats: json, markdown".into()),
                }
            } else if arg(1) == Some("open") {
                Command::new("wireshark")
                    .arg("-r")
                    .arg(path)
                    .spawn()
                    .map_err(|e| e.to_string())?;
            } else {
                let target = path.canonicalize().map_err(|e| e.to_string())?;
                if !all.contains(&target) {
                    return Err("tag requires a capture in the library".into());
                }
                // The command replaces the complete list. Rename publishes all tags atomically.
                let tmp = target.with_extension(format!("tags-{}.tmp", token()?));
                let data = serde_json::to_vec(&opts.positional[3..]).map_err(|e| e.to_string())?;
                new_file(&tmp)
                    .and_then(|mut f| f.write_all(&data))
                    .and_then(|_| fs::rename(&tmp, target.with_extension("tags.json")))
                    .map_err(|e| e.to_string())?;
            }
        }
        "prune" => {
            let days: u64 = arg(2)
                .ok_or("prune <retention-days> <quota-bytes> [--apply]")?
                .parse()
                .map_err(|_| "invalid retention days")?;
            let quota: u64 = arg(3)
                .ok_or("quota bytes required")?
                .parse()
                .map_err(|_| "invalid quota bytes")?;
            let mut entries = Vec::new();
            for p in all {
                let m = p.metadata().map_err(|e| e.to_string())?;
                entries.push((m.modified().map_err(|e| e.to_string())?, m.len(), p));
            }
            entries.sort();
            let mut used: u64 = entries.iter().map(|x| x.1).sum();
            for (time, size, path) in entries {
                // Only completed mtcap captures have a sidecar. Unmanaged files count towards quota.
                let meta = note(&path);
                let capture = meta["device"].is_string()
                    && meta["preset"].is_string()
                    && meta["packets"].is_u64();
                let group = meta["schema_version"] == 1 && meta["points"].is_array();
                if !capture && !group {
                    continue;
                }
                let age = SystemTime::now()
                    .duration_since(time)
                    .unwrap_or_default()
                    .as_secs();
                if age < days.saturating_mul(86400) && used <= quota {
                    continue;
                }
                println!("{}", path.display());
                if opts.apply && !opts.dry_run {
                    fs::remove_file(&path).map_err(|e| e.to_string())?;
                    for suffix in ["json", "tags.json"] {
                        match fs::remove_file(path.with_extension(suffix)) {
                            Ok(()) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => return Err(e.to_string()),
                        }
                    }
                }
                used -= size;
            }
            if used > quota {
                return Err("quota cannot be met with completed mtcap captures".into());
            }
        }
        _ => return Err("captures: list, search, tag, export, open, prune".into()),
    }
    Ok(())
}

pub fn tui() -> Result<(), String> {
    let config = Config::load()?;
    let devices: Vec<_> = config.devices.iter().map(|d| d.name.clone()).collect();
    let actions = [
        "Capture", "Flows", "Routing", "Doctor", "L2", "Reports", "Quit",
    ]
    .map(String::from);
    eprintln!("FastTrack can hide packets from established connections.");
    eprintln!("Hardware-offloaded traffic can bypass the capture point.");
    loop {
        let action = choose("action", &actions)?;
        if action == 6 {
            return Ok(());
        }
        let mut cmd = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
        if action == 5 {
            let paths = list(&report::captures_dir())?;
            let labels: Vec<_> = paths.iter().map(|p| p.display().to_string()).collect();
            if labels.is_empty() {
                eprintln!("no saved captures");
                continue;
            }
            cmd.args(["report", &labels[choose("capture", &labels)?]]);
        } else {
            if devices.is_empty() {
                return Err("no configured devices".into());
            }
            let device = &devices[choose("device", &devices)?];
            match action {
                0 => {
                    let profiles: Vec<_> = config.presets.iter().map(|p| p.name.clone()).collect();
                    cmd.args([device, &profiles[choose("capture profile", &profiles)?]]);
                }
                1 => {
                    cmd.args(["flows", device]);
                }
                2 => {
                    cmd.args([device, "route"]);
                }
                3 => {
                    cmd.args(["doctor", device]);
                }
                _ => {
                    cmd.args(["l2", device]);
                }
            }
        }
        let status = cmd.status().map_err(|e| e.to_string())?;
        if !status.success() {
            eprintln!("command exited with {status}");
        }
        if crate::STOP.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return Ok(());
        }
    }
}

pub fn group_dir() -> Result<PathBuf, String> {
    let dir = report::captures_dir().join(format!("multi-{}", token()?));
    private_dir(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}
