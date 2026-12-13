//! A bounded reader for TShark. Backpressure stops only the file reader.
use super::clean;
use serde_json::Value;
use std::{
    collections::{HashSet, VecDeque},
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

pub const FIELDS: &[&str] = &[
    "frame.number",
    "frame.time_relative",
    "frame.time_epoch",
    "frame.time_delta",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "eth.src",
    "eth.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "_ws.col.Protocol",
    "frame.len",
    "tcp.flags",
    "vlan.id",
    "tcp.stream",
    "udp.stream",
    "tcp.flags.syn",
    "tcp.flags.fin",
    "tcp.flags.reset",
    "tcp.analysis.retransmission",
    "tcp.analysis.duplicate_ack",
    "tcp.analysis.zero_window",
    "dns.flags.rcode",
    "icmp.type",
    "icmpv6.type",
    "_ws.malformed",
    "frame.interface_name",
    "_ws.col.Info",
];
#[derive(Debug)]
pub struct Packet {
    pub no: usize,
    pub values: Vec<String>,
    pub warning: &'static str,
}
impl Packet {
    pub fn parse(line: &str) -> Option<Self> {
        let fields: Vec<_> = line.split('\t').collect();
        if fields.len() != FIELDS.len() {
            return None;
        }
        let warning = if !fields[29].is_empty() {
            "MALFORMED"
        } else if fields[22] == "1" {
            "RST"
        } else if !fields[25].is_empty() {
            "~ZeroWin"
        } else if fields[26] == "3" {
            "NXDOMAIN"
        } else if fields[27] == "3" || fields[28] == "1" {
            "Unreachable"
        } else if !fields[23].is_empty() {
            "~Retrans"
        } else if !fields[24].is_empty() {
            "~DupACK"
        } else if fields[21] == "1" {
            "FIN"
        } else if fields[20] == "1" {
            "SYN"
        } else {
            ""
        };
        let no = fields[0].parse().ok()?;
        let get = |ids: &[usize]| {
            ids.iter()
                .map(|&i| fields[i])
                .find(|s| !s.is_empty())
                .unwrap_or("-")
        };
        let values = [
            fields[0],
            fields[1],
            fields[2],
            fields[3],
            get(&[4, 6, 8]),
            get(&[10, 12]),
            get(&[5, 7, 9]),
            get(&[11, 13]),
            fields[14],
            fields[15],
            fields[16],
            fields[17],
            fields[31],
            fields[30],
            get(&[18, 19]),
            if !fields[18].is_empty() {
                "tcp"
            } else if !fields[19].is_empty() {
                "udp"
            } else {
                ""
            },
        ]
        .into_iter()
        .map(|s| clean(&s.chars().take(384).collect::<String>()))
        .collect();
        Some(Self {
            no,
            values,
            warning,
        })
    }
    pub fn address(&self, src: bool) -> String {
        let s = &self.values[if src { 4 } else { 6 }];
        let ty = match s.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(_)) => "ip",
            Ok(_) => "ipv6",
            Err(_) => "eth",
        };
        format!("{ty}.addr == {s}")
    }
    pub fn stream(&self) -> Option<(&str, &str)> {
        (!self.values[15].is_empty()).then(|| (self.values[15].as_str(), self.values[14].as_str()))
    }
}
fn tshark() -> Command {
    let mut c = Command::new("tshark");
    c.arg("-n")
        .env_remove("MTCAP_PASSWORD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}
pub struct Job {
    child: Child,
    err: Arc<std::sync::Mutex<String>>,
}
impl Job {
    pub fn spawn(cmd: &mut Command) -> Result<Self, String> {
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Cannot run {:?}: {e}", cmd.get_program()))?;
        let stderr = child.stderr.take().unwrap();
        let err = Arc::new(std::sync::Mutex::new(String::new()));
        let out = err.clone();
        thread::spawn(move || {
            for s in BufReader::new(stderr).lines().map_while(Result::ok) {
                if !s.is_empty() {
                    let mut x = out.lock().unwrap();
                    if x.len() < 512 {
                        x.push_str(&clean(&s));
                    }
                }
            }
        });
        Ok(Self { child, err })
    }
    pub fn poll(&mut self) -> Option<Result<(), String>> {
        match self.child.try_wait() {
            Ok(None) => None,
            Ok(Some(s)) if s.success() => Some(Ok(())),
            Ok(Some(s)) => Some(Err(format!("{s}: {}", self.err.lock().unwrap()))),
            Err(e) => Some(Err(e.to_string())),
        }
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
pub struct Output {
    job: Job,
    rx: Receiver<Vec<u8>>,
    started: Instant,
}
impl Output {
    pub fn start(cmd: &mut Command) -> Result<Self, String> {
        let mut job = Job::spawn(cmd)?;
        let mut out = job.child.stdout.take().unwrap().take(8 * 1024 * 1024 + 1);
        let (tx, rx) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let mut data = Vec::new();
            if out.read_to_end(&mut data).is_ok() {
                let _ = tx.send(data);
            }
        });
        Ok(Self {
            job,
            rx,
            started: Instant::now(),
        })
    }
    pub fn poll(&mut self) -> Option<Result<Vec<u8>, String>> {
        if self.started.elapsed() > Duration::from_secs(60) {
            return Some(Err("analysis timeout".into()));
        }
        if let Err(e) = self.job.poll()? {
            return Some(Err(e));
        }
        match self.rx.try_recv() {
            Ok(data) if data.len() > 8 * 1024 * 1024 => Some(Err("output exceeds 8 MiB".into())),
            Ok(data) => Some(Ok(data)),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(_) => Some(Err("output read failed".into())),
        }
    }
}
pub struct Decoder {
    job: Job,
    rx: Receiver<Packet>,
    live: Arc<AtomicBool>,
    pub filter: String,
    first: bool,
}
impl Drop for Decoder {
    fn drop(&mut self) {
        self.live.store(false, Ordering::Release)
    }
}
impl Decoder {
    fn start(path: &Path, filter: String, live: bool) -> Result<Self, String> {
        let mut cmd = tshark();
        cmd.args(["-l", "-r"]);
        if live {
            cmd.arg("-").stdin(Stdio::piped());
        } else {
            cmd.arg(path);
        }
        cmd.args(["-T", "fields", "-E", "occurrence=f", "-E", "escape=y"]);
        for field in FIELDS {
            cmd.args(["-e", field]);
        }
        if !filter.is_empty() {
            cmd.args(["-Y", &filter]);
        }
        let mut job = Job::spawn(&mut cmd)?;
        let alive = Arc::new(AtomicBool::new(live));
        if let Some(mut stdin) = job.child.stdin.take() {
            let path = path.to_owned();
            let running = alive.clone();
            thread::spawn(move || {
                let mut file = loop {
                    if let Ok(f) = File::open(&path) {
                        break f;
                    }
                    if !running.load(Ordering::Acquire) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(50));
                };
                let mut buf = [0; 65536];
                loop {
                    let active = running.load(Ordering::Acquire);
                    match file.read(&mut buf) {
                        Ok(0) if active => thread::sleep(Duration::from_millis(40)),
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stdin.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
        let reader = BufReader::new(job.child.stdout.take().unwrap());
        let (tx, rx) = mpsc::sync_channel(512);
        thread::spawn(move || {
            for line in reader.lines().map_while(Result::ok) {
                if let Some(p) = Packet::parse(&line) {
                    if tx.send(p).is_err() {
                        break;
                    }
                }
            }
        });
        Ok(Self {
            job,
            rx,
            live: alive,
            filter,
            first: true,
        })
    }
}
#[derive(Default)]
pub struct Details {
    pub number: usize,
    pub nodes: Vec<Node>,
    pub bytes: Vec<u8>,
}
pub struct Node {
    pub label: String,
    pub field: String,
    pub value: String,
    pub layer: String,
    pub span: Option<(usize, usize)>,
}
impl Details {
    fn parse(data: &[u8], number: usize) -> Result<Self, String> {
        let json: Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
        let layers = &json[0]["_source"]["layers"];
        let hex = layers["frame_raw"][0].as_str().ok_or("no raw frame")?;
        let bytes = hex
            .as_bytes()
            .chunks_exact(2)
            .filter_map(|x| u8::from_str_radix(std::str::from_utf8(x).ok()?, 16).ok())
            .collect();
        let mut d = Details {
            number,
            bytes,
            nodes: vec![],
        };
        let mut protocols: Vec<_> = layers
            .as_object()
            .ok_or("missing layers")?
            .iter()
            .filter(|(k, v)| !k.ends_with("_raw") && v.is_object())
            .collect();
        protocols.sort_by_key(|(k, _)| {
            if k.as_str() == "frame" {
                0
            } else {
                1 + layers[format!("{k}_raw")][1].as_u64().unwrap_or(999999)
            }
        });
        for (name, obj) in protocols {
            d.nodes.push(Node {
                label: name.to_uppercase(),
                field: String::new(),
                value: String::new(),
                layer: name.clone(),
                span: None,
            });
            d.fields(name, obj, 0);
        }
        Ok(d)
    }
    fn fields(&mut self, layer: &str, obj: &Value, depth: usize) {
        if depth > 12 {
            return;
        }
        for (k, v) in obj.as_object().into_iter().flatten() {
            if k.ends_with("_raw") || self.nodes.len() > 4096 {
                continue;
            }
            if v.is_object() {
                self.fields(layer, v, depth + 1);
                continue;
            }
            let Some(val) = v.as_str() else { continue };
            let raw = &obj[format!("{k}_raw")];
            let span = raw[1]
                .as_u64()
                .zip(raw[2].as_u64())
                .map(|(s, n)| (s as usize, n as usize))
                .filter(|(s, n)| *n > 0 && s.saturating_add(*n) <= self.bytes.len());
            let value = clean(&val.chars().take(512).collect::<String>());
            self.nodes.push(Node {
                label: format!("  {k}: {value}"),
                field: k.clone(),
                value,
                layer: layer.into(),
                span,
            })
        }
    }
}
#[derive(Default)]
pub struct Viewer {
    pub rows: VecDeque<Packet>,
    pub count: usize,
    pub mix: std::collections::BTreeMap<String, usize>,
    pub coalesced: usize,
    pub last_frame: usize,
    pub filter: String,
    pub error: String,
    pub paused: bool,
    pub bookmarks: HashSet<usize>,
    pub picked: HashSet<usize>,
    pub details: Details,
    pub node: usize,
    pub hex: usize,
    pub collapsed: HashSet<String>,
    pub text: Vec<String>,
    pub evicted: usize,
    pub row: usize,
    pub hscroll: usize,
    pub pending: Option<Decoder>,
    pub validation: Option<(String, Output)>,
    pub accepted: Option<String>,
    failed: Option<usize>,
    detail: Option<(usize, Output)>,
    wanted: Option<(usize, Instant)>,
    follow: Option<Output>,
    pub demo_end: Option<Instant>,
}
impl Viewer {
    pub fn packet(&self) -> Option<&Packet> {
        self.rows.get(self.row)
    }
    pub fn visible(&self) -> Vec<&Node> {
        self.details
            .nodes
            .iter()
            .filter(|n| n.field.is_empty() || !self.collapsed.contains(&n.layer))
            .collect()
    }
    pub fn begin(&mut self, path: &Path, filter: String, live: bool) -> Result<(), String> {
        self.pending = Some(Decoder::start(path, filter, live)?);
        self.error.clear();
        Ok(())
    }
    pub fn validate(&mut self, q: String) -> Result<(), String> {
        let mut cmd = tshark();
        cmd.args(["-r", "-", "-Y", &q]).stdin(Stdio::piped());
        let mut check = Output::start(&mut cmd)?;
        check
            .job
            .child
            .stdin
            .take()
            .unwrap()
            .write_all(&crate::capture::pcap_header())
            .map_err(|e| e.to_string())?;
        self.validation = Some((q, check));
        self.error.clear();
        Ok(())
    }
    pub fn follow(&mut self, path: &Path) -> Result<(), String> {
        let (proto, id) = self
            .packet()
            .and_then(Packet::stream)
            .ok_or("no TCP/UDP stream")?;
        self.follow = Some(Output::start(tshark().arg("-r").arg(path).args([
            "-q",
            "-z",
            &format!("follow,{proto},hex,{id}"),
        ]))?);
        self.paused = true;
        self.text = vec!["Loading stream…".into()];
        Ok(())
    }
    fn reset(&mut self, filter: &str) {
        self.rows.clear();
        self.row = 0;
        self.count = 0;
        self.mix.clear();
        self.coalesced = 0;
        self.last_frame = 0;
        self.evicted = 0;
        self.failed = None;
        self.details = Details::default();
        self.detail = None;
        self.wanted = None;
        self.filter = filter.into();
        self.follow = None;
        self.text.clear();
        self.node = 0;
        self.hex = 0;
    }
    pub(super) fn insert(&mut self, p: Packet, capacity: usize) {
        if self.rows.len() == capacity {
            self.rows.pop_front();
            self.evicted += 1;
            self.row = self.row.saturating_sub(1)
        }
        if let Some(proto) = p.values.get(8) {
            *self.mix.entry(proto.clone()).or_default() += 1;
        }
        self.rows.push_back(p);
        self.count += 1;
        if !self.paused {
            self.row = self.rows.len() - 1
        }
    }
    pub fn tick(
        &mut self,
        path: &Path,
        live: bool,
        capacity: usize,
        inspect: bool,
        demo: bool,
    ) -> bool {
        let mut dirty = false;
        if let Some((_, job)) = &mut self.validation {
            if let Some(out) = job.poll() {
                let (q, _) = self.validation.take().unwrap();
                match out.and_then(|_| self.begin(path, q.clone(), live)) {
                    Ok(()) => {
                        self.reset(&q);
                        self.accepted = Some(q);
                        self.paused = false;
                    }
                    Err(e) => self.error = e,
                }
                dirty = true;
            }
        }
        if let Some(mut dec) = self.pending.take() {
            if !live {
                dec.live.store(false, Ordering::Release)
            }
            let mut done = false;
            let batch = if self.paused && !dec.first {
                0
            } else if demo {
                usize::from(
                    self.demo_end
                        .is_none_or(|t| t.elapsed() >= Duration::from_millis(180)),
                )
            } else {
                2048
            };
            for _ in 0..batch {
                match dec.rx.try_recv() {
                    Ok(p) => {
                        if dec.first {
                            self.reset(&dec.filter);
                            dec.first = false
                        }
                        self.insert(p, capacity);
                        dirty = true;
                        if demo {
                            self.demo_end = Some(Instant::now())
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        if let Some(status) = dec.job.poll() {
                            match status {
                                Err(e) => self.error = e,
                                Ok(()) if dec.first => self.reset(&dec.filter),
                                _ => {}
                            }
                            dirty = true;
                            done = true;
                        }
                        break;
                    }
                }
            }
            if !done {
                self.pending = Some(dec)
            }
        }
        if let Some(out) = &mut self.follow {
            if let Some(r) = out.poll() {
                self.text = match r {
                    Ok(data) => String::from_utf8_lossy(&data).lines().map(clean).collect(),
                    Err(e) => vec![e],
                };
                self.follow = None;
                dirty = true;
            }
        }
        if let Some((n, job)) = &mut self.detail {
            if let Some(r) = job.poll() {
                let no = *n;
                if self.packet().is_some_and(|p| p.no == no) {
                    match r.and_then(|data| Details::parse(&data, no)) {
                        Ok(d) => {
                            self.failed = None;
                            self.details = d;
                            self.node = 0;
                            self.hex = 0
                        }
                        Err(e) => {
                            self.failed = Some(no);
                            self.error = e
                        }
                    }
                }
                self.detail = None;
                dirty = true;
            }
        }
        if inspect && self.text.is_empty() && (self.paused || self.pending.is_none()) {
            if let Some(n) = self.packet().map(|p| p.no) {
                if self.wanted.is_none_or(|(old, _)| old != n) {
                    self.wanted = Some((n, Instant::now()));
                    self.detail = None;
                }
                if self.failed != Some(n)
                    && self.details.number != n
                    && self.detail.is_none()
                    && self
                        .wanted
                        .is_some_and(|(_, t)| t.elapsed() >= Duration::from_millis(160))
                {
                    let result = Output::start(tshark().arg("-r").arg(path).args([
                        "-c",
                        &n.to_string(),
                        "-Y",
                        &format!("frame.number == {n}"),
                        "-T",
                        "json",
                        "-x",
                    ]));
                    match result {
                        Ok(job) => self.detail = Some((n, job)),
                        Err(e) => {
                            self.failed = Some(n);
                            self.error = e
                        }
                    }
                    self.wanted = Some((n, Instant::now()));
                    dirty = true;
                }
            }
        }
        dirty
    }
}
pub fn demo_file() -> Result<PathBuf, String> {
    let path = std::env::temp_dir().join(format!("mtcap-demo-{}.pcap", crate::token()?));
    crate::new_file(&path)
        .and_then(|mut f| f.write_all(include_bytes!("../../docs/examples/lab.pcap")))
        .map_err(|e| e.to_string())?;
    Ok(path)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn lab() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("docs/examples/lab.pcap")
    }
    fn until(v: &mut Viewer, done: impl Fn(&Viewer) -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !done(v) {
            assert!(Instant::now() < end, "timeout {}", v.error);
            v.tick(&lab(), false, 100, true, false);
            thread::sleep(Duration::from_millis(10));
        }
    }
    #[test]
    fn inspect_lab_and_filter() {
        if !crate::cli::on_path("tshark") {
            return;
        }
        let mut v = Viewer::default();
        v.begin(&lab(), String::new(), false).unwrap();
        until(&mut v, |v| v.details.number == 13);
        assert_eq!(v.count, 13);
        assert_eq!(v.rows[4].warning, "~Retrans");
        assert_eq!(v.details.bytes.len(), 110);
        v.validate("dns".into()).unwrap();
        until(&mut v, |v| v.details.number == 6);
        assert_eq!(v.count, 1);
        assert_eq!(v.details.bytes.len(), 70);
        assert!(v
            .details
            .nodes
            .iter()
            .any(|n| n.field == "ip.src" && n.span == Some((26, 4))));
        v.validate("tcp && (".into()).unwrap();
        until(&mut v, |v| !v.error.is_empty());
        assert_eq!(v.filter, "dns");
        assert_eq!(v.count, 1);
    }
    #[test]
    fn bounded_history() {
        let mut v = Viewer::default();
        for n in 0..30 {
            v.insert(
                Packet {
                    no: n,
                    values: vec![],
                    warning: "",
                },
                5,
            )
        }
        assert_eq!(v.evicted, 25);
        assert_eq!(v.packet().unwrap().no, 29);
    }
    #[test]
    fn tail_and_hold() {
        if !crate::cli::on_path("tshark") {
            return;
        }
        let mut v = Viewer::default();
        v.begin(&lab(), "dns".into(), true).unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        while v.count == 0 {
            assert!(Instant::now() < end, "{}", v.error);
            v.tick(&lab(), true, 100, true, false);
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(v.packet().unwrap().no, 6);
        v.paused = true;
        assert!(!v.tick(&lab(), true, 100, true, false));
        v.paused = false;
        until(&mut v, |v| v.pending.is_none());
    }
}
