//! One capture owner per process. Closing the control pipe requests normal restoration.
use super::app::*;
use crate::{cli, config};
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{atomic::Ordering, Arc, Mutex},
    thread,
};

#[derive(serde::Serialize, serde::Deserialize)]
struct Request {
    device: config::Device,
    preset: config::Preset,
    values: Vec<String>,
    path: PathBuf,
}

pub fn worker() -> Result<(), String> {
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    let req: Request = serde_json::from_str(&line).map_err(|_| "bad worker request")?;
    let cfg = config::Config::load()?;
    if cfg.device(&req.device.name) != Some(&req.device)
        || cfg.preset(&req.preset.name) != Some(&req.preset)
    {
        return Err("profile or preset changed. Reload before recording".into());
    }
    let v = &req.values;
    if v.len() != 8 {
        return Err("invalid capture plan".into());
    }
    let mut opts = cli::parse_args(vec![])?;
    opts.positional = vec![req.device.name, req.preset.name];
    let value = |i: usize| (!v[i].is_empty()).then(|| v[i].clone());
    opts.interface = value(0);
    opts.ip = value(2);
    opts.port = value(3);
    opts.proto = value(4);
    opts.seconds = Some(v[5].parse().map_err(|_| "bad duration")?);
    opts.write = Some(req.path);
    opts.view = cli::View::None;
    opts.monitor = true;
    thread::spawn(|| {
        let _ = std::io::stdin().read(&mut [0u8]);
        crate::STOP.store(true, Ordering::SeqCst);
    });
    crate::session::capture_with_config(opts, cfg)
}

pub struct Recording {
    pub id: String,
    pub stopping: bool,
    child: Child,
    metrics: Arc<Mutex<[u64; 5]>>,
    error: Arc<Mutex<String>>,
    readers: Vec<thread::JoinHandle<()>>,
}
impl Recording {
    fn start(req: Request, id: String, allow_env: bool) -> Result<Self, String> {
        let mut cmd = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
        if !allow_env {
            cmd.env_remove("MTCAP_PASSWORD");
        }
        cmd.args(["tui", "--record-worker"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| e.to_string())?;
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let metrics = Arc::new(Mutex::new([0; 5]));
        let error = Arc::new(Mutex::new(String::new()));
        let progress = metrics.clone();
        let err = error.clone();
        let metrics_reader = thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let nums: Vec<u64> = line
                    .split_whitespace()
                    .filter_map(|v| v.parse().ok())
                    .collect();
                if let Ok(arr) = nums.try_into() {
                    *progress.lock().unwrap() = arr;
                }
            }
        });
        let error_reader = thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if line.starts_with("mtcap:") || line.contains("failed") {
                    *err.lock().unwrap() = super::clean(&line).chars().take(512).collect();
                }
            }
        });
        let mut recording = Self {
            id,
            child,
            metrics,
            error,
            stopping: false,
            readers: vec![metrics_reader, error_reader],
        };
        writeln!(
            recording.child.stdin.as_mut().unwrap(),
            "{}",
            serde_json::to_string(&req).map_err(|e| e.to_string())?
        )
        .map_err(|e| e.to_string())?;
        Ok(recording)
    }
    pub fn stop(&mut self) {
        self.stopping = true;
        drop(self.child.stdin.take());
    }
}
impl Drop for Recording {
    fn drop(&mut self) {
        self.stop();
        let _ = self.child.wait();
    }
}

#[derive(Default)]
pub struct Capture {
    pub job: Option<Recording>,
    pub last: Vec<String>,
    pub stats: [u64; 5],
    pub result: String,
    pub temporary: Option<PathBuf>,
    pub series: std::collections::VecDeque<(u64, u64)>,
    pub sample: [u64; 3],
}
impl Drop for Capture {
    fn drop(&mut self) {
        drop(self.job.take());
        self.discard()
    }
}
impl Capture {
    fn discard(&mut self) {
        if let Some(p) = self.temporary.take() {
            let _ = std::fs::remove_file(&p);
            let _ = std::fs::remove_file(p.with_extension("json"));
        }
    }
    pub fn status(&self) -> String {
        let [written, bytes, received, drops, elapsed] = self.stats;
        let state = if let Some(j) = &self.job {
            if j.stopping {
                "STOPPING"
            } else if bytes == 0 {
                "STARTING"
            } else {
                "REC"
            }
        } else {
            "CLOSED"
        };
        let left = self
            .last
            .get(5)
            .and_then(|x| x.parse::<u64>().ok())
            .filter(|v| *v != 0)
            .map(|v| format!(" -{}s", v.saturating_sub(elapsed)))
            .unwrap_or_default();
        let rate = self
            .series
            .back()
            .map(|(pps, bps)| format!(" {pps} pps {:.2} Mb/s", *bps as f64 / 1e6))
            .unwrap_or_default();
        format!(
            "{state} {elapsed}s{left} | IN {received} WR {written} DROP {drops} {bytes} B{rate}"
        )
    }
    pub fn poll(&mut self) -> bool {
        let Some(job) = &mut self.job else {
            return false;
        };
        let next = *job.metrics.lock().unwrap();
        let changed = next != self.stats;
        let [packets, bytes, last] = self.sample;
        let dt = next[4].saturating_sub(last);
        if dt > 0 {
            if self.series.len() == 60 {
                self.series.pop_front();
            }
            self.series.push_back((
                next[0].saturating_sub(packets) / dt,
                next[1].saturating_sub(bytes) * 8 / dt,
            ));
            self.sample = [next[0], next[1], next[4]];
        }
        self.stats = next;
        match job.child.try_wait() {
            Ok(None) => changed,
            done => {
                if !job.readers.iter().all(|r| r.is_finished()) {
                    return changed;
                }
                self.stats = *job.metrics.lock().unwrap();
                self.result = match done {
                    Ok(Some(s)) if s.success() => "Capture closed; recovery complete".into(),
                    Ok(_) => format!("Capture failed: {}", job.error.lock().unwrap()),
                    Err(e) => e.to_string(),
                };
                self.job = None;
                true
            }
        }
    }
}
impl App {
    pub fn summary(&self, v: &[String]) -> String {
        let Some(p) = self.cfg.preset(&v[1]) else {
            return "Unknown preset".into();
        };
        let mut cap = p.router.clone();
        for (k, i) in [
            ("filter-ip-address", 2),
            ("filter-port", 3),
            ("filter-ip-protocol", 4),
            ("filter-interface", 0),
        ] {
            if !v[i].is_empty() {
                cap.insert(k.into(), v[i].clone());
            }
        }
        let headers = cap
            .iter()
            .all(|(k, v)| k == "filter-interface" || v.is_empty());
        let terms = cap
            .iter()
            .map(|(k, v)| format!("{}={}", k.trim_start_matches("filter-"), v))
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "{} {} {} {} {}",
            v[1],
            if headers { "HEADERS" } else { "FULL" },
            if v[6] == "yes" { "SAVE" } else { "TEMP FILE" },
            if cap.contains_key("filter-interface") {
                ""
            } else {
                "@all"
            },
            terms
        )
    }
    pub fn capture_form(&mut self) {
        if self.demo {
            if let Some(p) = self.spaces[0].file.clone() {
                let w = self.active();
                w.viewer = Default::default();
                w.page = Default::default();
                w.file = Some(p.clone());
                if let Err(e) = w.viewer.begin(&p, String::new(), false) {
                    self.message = e
                } else {
                    self.message = "DEMO: replay lab.pcap".into()
                }
                self.focus = Panel::Main;
            }
            return;
        }
        if self.current >= self.cfg.devices.len() {
            self.message = "Select a router first".into();
            return;
        }
        let s = self.ws();
        let mut v = s.capture.last.clone();
        if v.is_empty() {
            v = ["", "all", "", "", "", "600", "yes", "yes"]
                .map(String::from)
                .to_vec()
        }
        v[0] = s.selected.clone();
        self.dialog = Some(Dialog::form(
            Mode::Capture,
            &format!(
                "Start {}   Left/Right choose   blank IF = all",
                self.name(self.current)
            ),
            &[
                "Interface",
                "Preset",
                "IP",
                "Ports",
                "Protocol",
                "Seconds",
                "Keep PCAP",
                "Live view",
            ],
            v,
        ))
    }
    pub fn cycle_capture(&self, d: &mut Dialog, next: bool) {
        let list: Vec<String> = match d.field {
            0 => std::iter::once(String::new())
                .chain(
                    self.ws()
                        .card
                        .interfaces
                        .iter()
                        .filter_map(|r| r.get("name").cloned()),
                )
                .collect(),
            1 => self.cfg.presets.iter().map(|p| p.name.clone()).collect(),
            4 => ["", "tcp", "udp", "tcp,udp", "icmp"]
                .map(String::from)
                .to_vec(),
            6 | 7 => vec!["yes".into(), "no".into()],
            _ => return,
        };
        let len = list.len();
        if len == 0 {
            return;
        }
        let i = list.iter().position(|s| s == d.value()).unwrap_or(0);
        d.inputs[d.field] = list[(i + if next { 1 } else { len - 1 }) % len]
            .clone()
            .into();
    }
    pub fn start(&mut self, v: Vec<String>) -> Result<(), String> {
        if self.demo {
            return Err("DEMO: no network operations".into());
        }
        let d = self
            .cfg
            .devices
            .get(self.current)
            .ok_or("select a device")?;
        if self.ws().capture.job.is_some() {
            return Err("already recording".into());
        }
        if self
            .spaces
            .iter()
            .filter(|w| w.capture.job.is_some())
            .count()
            >= 4
        {
            return Err("four active recordings".into());
        }
        if v.len() != 8 {
            return Err("no previous plan; use c".into());
        }
        if v[0] == "?" || v[0].contains([',', ';']) {
            return Err("choose one interface or blank for all".into());
        }
        if v[5].parse::<u64>().is_err() || v[6..].iter().any(|s| s != "yes" && s != "no") {
            return Err("seconds: integer; switches: yes/no".into());
        }
        if v[6] == "no" && v[7] == "no" {
            return Err("choose a destination".into());
        }
        if !v[0].is_empty()
            && !self.ws().card.interfaces.is_empty()
            && !self
                .ws()
                .card
                .interfaces
                .iter()
                .any(|r| r.get("name") == Some(&v[0]))
        {
            return Err("Interface not listed. Refresh with r".into());
        }
        let preset = self.cfg.preset(&v[1]).ok_or("unknown preset")?.clone();
        let id = crate::token()?;
        let dir = if v[6] == "yes" {
            crate::report::captures_dir()
        } else {
            config::dir().join("preview")
        };
        crate::private_dir(&dir).map_err(|e| e.to_string())?;
        let path = dir.join(format!("{}-{id}.pcap", d.name));
        let req = Request {
            device: d.clone(),
            preset: preset.clone(),
            values: v.clone(),
            path: path.clone(),
        };
        let job = Recording::start(req, id, self.env_owner.as_ref() == Some(d))?;
        let s = self.active();
        s.capture = Capture::default();
        s.capture.job = Some(job);
        s.capture.temporary = (v[6] == "no").then(|| path.clone());

        s.capture.last = v.clone();
        s.selected = v[0].clone();
        s.page = Default::default();
        s.viewer = super::decoder::Viewer::default();
        if v[7] == "yes" {
            if let Err(e) = s.viewer.begin(&path, preset.display.clone(), true) {
                s.viewer.error = e
            }
        }
        s.file = Some(path);
        self.message = format!("Starting {} | VIEW {}", v[1], preset.display);
        self.focus = Panel::Main;
        Ok(())
    }
    pub fn stop(&mut self) {
        if let Some(job) = &mut self.active().capture.job {
            job.stop();
            self.message = "Stopping and restoring sniffer…".into()
        } else {
            self.message = "No active capture here".into()
        }
    }
    pub fn sessions(&mut self) {
        let mut d = Dialog::single(Mode::Sessions, "Active recordings   Enter switch", "");
        for (i, w) in self.spaces.iter().enumerate() {
            if let Some(j) = &w.capture.job {
                d.ids.push(i);
                d.list.push(format!(
                    "{} {} {}",
                    self.name(i),
                    &j.id[..8],
                    w.capture.status()
                ));
            }
        }
        if d.ids.is_empty() {
            self.message = "No active recordings".into()
        } else {
            self.dialog = Some(d)
        }
    }
    pub fn confirm_exit(&mut self) {
        if self.spaces.iter().any(|w| w.capture.job.is_some()) {
            self.dialog = Some(Dialog::single(
                Mode::Quit,
                "Stop ALL recordings and quit? Type yes",
                "",
            ))
        } else {
            self.quit = true
        }
    }
    pub fn shutdown(&mut self) {
        for s in &mut self.spaces {
            if let Some(j) = &mut s.capture.job {
                j.stop()
            }
        }
        for s in &mut self.spaces {
            if let Some(mut j) = s.capture.job.take() {
                if !j.child.wait().is_ok_and(|status| status.success()) {
                    eprintln!(
                        "Capture {}: check recovery. {}",
                        j.id,
                        j.error.lock().unwrap()
                    )
                }
            }
        }
    }
}
