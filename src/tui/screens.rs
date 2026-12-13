//! Read-only views. Local CLI JSON remains authoritative for flow and L2 inference.
use super::{actions::moved, app::*, clean, decoder::Output, devices::field};
use crossterm::event::KeyCode::{self, *};
use ratatui::{
    layout::Rect,
    style::{Modifier, Style},
    widgets::Paragraph,
    Frame,
};
use serde_json::Value;
use std::{
    path::PathBuf,
    process::{Command, Stdio},
};
#[derive(Default)]
pub struct Page {
    pub export: Option<PathBuf>,
    pub name: String,
    pub rows: Vec<String>,
    pub targets: Vec<String>,
    pub cursor: usize,
    pub scroll: usize,
    pub search: String,
    pub hits: Vec<usize>,
    job: Option<Output>,
}
fn short(v: &Value) -> &str {
    v.as_str().unwrap_or("-")
}
impl Page {
    fn add(&mut self, line: String, target: String) {
        self.rows.push(clean(&line));
        self.targets.push(target)
    }
    pub fn find(&mut self, text: String) {
        self.search = text;
        let q = self.search.to_lowercase();
        self.hits = self
            .rows
            .iter()
            .enumerate()
            .filter_map(|(i, s)| (q.is_empty() || s.to_lowercase().contains(&q)).then_some(i))
            .collect();
        self.cursor = 0;
    }
    pub fn poll(&mut self) -> bool {
        let Some(result) = self.job.as_mut().and_then(Output::poll) else {
            return false;
        };
        self.job = None;
        if let Some(path) = self.export.take() {
            use std::io::Write;
            let message = match result.and_then(|data| {
                crate::new_file(&path)
                    .and_then(|mut f| f.write_all(&data))
                    .map_err(|e| e.to_string())
            }) {
                Ok(()) => format!("Exported {}", path.display()),
                Err(e) => e,
            };
            self.rows.insert(0, message);
            self.targets.insert(0, String::new());
            self.find(String::new());
            return true;
        }
        let result = result
            .and_then(|data| serde_json::from_slice::<Value>(&data).map_err(|e| e.to_string()));
        match result {
            Ok(v) => self.load(&v),
            Err(e) => self.add(e, String::new()),
        }
        self.find(self.search.clone());
        true
    }
    fn load(&mut self, v: &Value) {
        match self.name.as_str() {
            "flows" => {
                for row in v["flows"].as_array().into_iter().flatten() {
                    let o = &row["observed"];
                    let val = |k: &str| short(&o[k]);
                    let endpoint = |k: &str| {
                        let addr = val(&format!("{k}-address"));
                        let port = val(&format!("{k}-port"));
                        if port == "-" {
                            addr.to_owned()
                        } else {
                            format!("{addr}:{port}")
                        }
                    };
                    self.add(format!("{}  {} > {}   reply {} > {}  {}   {} B   NAT {}/{}  mark {}   pkts {}/{}  timeout {}  tables? {}",val("protocol"),endpoint("src"),endpoint("dst"),endpoint("reply-src"),endpoint("reply-dst"),val("tcp-state"),row["bytes"],val("srcnat"),val("dstnat"),val("connection-mark"),val("orig-packets"),val("repl-packets"),val("timeout"),row["inferred_table_candidates"]),String::new())
                }
                for (dst, routes) in v["candidate_routes_by_destination"]
                    .as_object()
                    .into_iter()
                    .flatten()
                {
                    self.add(format!("candidate routes {dst}: {routes}"), String::new())
                }
            }
            "doctor" if v["observed_counts_and_frame_numbers"].is_object() => {
                for (label, data) in v["observed_counts_and_frame_numbers"].as_object().unwrap() {
                    self.add(
                        format!("{label}   count {}   frames {}", data[0], data[1]),
                        data[1][0]
                            .as_u64()
                            .map(|n| n.to_string())
                            .unwrap_or_default(),
                    )
                }
            }
            "hosts" | "routes" => {
                for (table, rows) in v.as_object().into_iter().flatten() {
                    for row in rows.as_array().into_iter().flatten() {
                        if let Some(e) = row.as_str() {
                            self.add(e.into(), String::new());
                            continue;
                        }
                        let keys: &[&str] = if self.name == "routes" {
                            &[
                                "dst-address",
                                "gateway",
                                "distance",
                                "routing-table",
                                "routing-mark",
                                "active",
                                "disabled",
                            ]
                        } else {
                            &[
                                "address",
                                "mac-address",
                                "host-name",
                                "interface",
                                "server",
                                "status",
                                "expires-after",
                            ]
                        };
                        let fields = keys
                            .iter()
                            .filter_map(|k| row[k].as_str().map(|s| format!("{k}={s}")))
                            .collect::<Vec<_>>()
                            .join("  ");
                        self.add(format!("{table}  {fields}"), short(&row["address"]).into());
                    }
                }
            }
            "captures" => {
                for row in v.as_array().into_iter().flatten() {
                    let path = short(&row["path"]);
                    self.add(
                        format!(
                            "{}  {}  @{}  {}  {} B  {} s  {}",
                            short(&row["date"]),
                            short(&row["device"]),
                            short(&row["interface"]),
                            short(&row["preset"]),
                            row["size"],
                            row["seconds"],
                            path
                        ),
                        path.into(),
                    )
                }
            }
            "report" => {
                for (k, val) in v.as_object().into_iter().flatten() {
                    self.add(format!("{k}  {val}"), String::new())
                }
            }
            _ => {
                for finding in v["inferred"].as_array().into_iter().flatten() {
                    self.add(format!("~ {finding}"), String::new())
                }
                for (menu, rows) in v["observed"].as_object().into_iter().flatten() {
                    for row in rows.as_array().into_iter().flatten() {
                        self.add(format!("{menu}  {row}"), String::new())
                    }
                }
            }
        }
        for e in v["unknown"].as_array().into_iter().flatten() {
            self.add(format!("? {e}"), String::new())
        }
        if let Some(e) = v["unknown"].as_str() {
            self.add(format!("? {e}"), String::new())
        }
    }
}

pub fn worker(args: &[String]) -> Result<(), String> {
    let name = args.first().ok_or("missing request")?;
    if name == "captures" {
        let mut files = Vec::new();
        for p in crate::library::list(&crate::report::captures_dir())?
            .into_iter()
            .rev()
            .take(5000)
        {
            let Ok(m) = p.metadata() else { continue };
            let mut note: Value = std::fs::File::open(p.with_extension("json"))
                .ok()
                .and_then(|f| serde_json::from_reader(std::io::Read::take(f, 65536)).ok())
                .filter(Value::is_object)
                .unwrap_or_else(|| serde_json::json!({}));
            let time = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .unwrap_or_default()
                .as_secs();
            let dt = unsafe {
                let mut t: libc::tm = std::mem::zeroed();
                let ts = time as libc::time_t;
                libc::gmtime_r(&ts, &mut t);
                format!(
                    "{:04}-{:02}-{:02} {:02}:{:02}Z",
                    t.tm_year + 1900,
                    t.tm_mon + 1,
                    t.tm_mday,
                    t.tm_hour,
                    t.tm_min
                )
            };
            note["date"] = dt.into();
            note["size"] = m.len().into();
            note["path"] = serde_json::json!(p);
            files.push(note)
        }
        files.sort_by(|a, b| short(&b["date"]).cmp(short(&a["date"])));
        println!("{}", serde_json::json!(files));
        return Ok(());
    }
    let cfg = crate::config::Config::load()?;
    let device = cfg
        .device(args.get(1).ok_or("select a profile")?)
        .ok_or("profile missing")?;
    if name == "card" {
        println!("{}", serde_json::json!(super::devices::read(device)?));
        return Ok(());
    }
    let mut api = super::devices::login(device)?;
    let menus: &[(&str, &str, &str)] = match name.as_str() {
        "hosts" => &[
            (
                "DHCP",
                "/ip/dhcp-server/lease/print",
                "address,mac-address,host-name,server,status,expires-after",
            ),
            (
                "ARP",
                "/ip/arp/print",
                "address,mac-address,interface,status",
            ),
            (
                "ND",
                "/ipv6/neighbor/print",
                "address,mac-address,interface,status",
            ),
        ],
        "routes" => &[
            (
                "IPv4",
                "/ip/route/print",
                "dst-address,gateway,distance,routing-table,routing-mark,active,disabled",
            ),
            (
                "IPv6",
                "/ipv6/route/print",
                "dst-address,gateway,distance,routing-table,routing-mark,active,disabled",
            ),
        ],
        _ => return Err("unsupported read-only operation".into()),
    };
    let mut map = serde_json::json!({});
    for (name, path, fields) in menus {
        map[name] = match api.run(&[path, &format!("=.proplist={fields}")]) {
            Ok(rows) => serde_json::json!(rows),
            Err(e) => serde_json::json!([e]),
        }
    }
    println!("{map}");
    Ok(())
}
impl App {
    pub fn page(&mut self, name: &str) -> Result<(), String> {
        self.focus = Panel::Main;
        self.zoom = false;
        let mut page = Page {
            name: name.into(),
            ..Default::default()
        };
        let w = self.ws();
        match name {
            "packets" => page = Page::default(),
            "stats" | "interfaces" => self.probe(false),
            "captures" if self.demo => {
                let p = self.spaces[0].file.as_ref().ok_or("no sample")?;
                page.add(
                    "DEMO  lab.pcap  13 frames".into(),
                    p.to_string_lossy().into_owned(),
                );
                page.find(String::new())
            }
            _ => {
                let mut cmd = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                if name == "captures" {
                    cmd.args(["tui", "--read", "captures"])
                        .env_remove("MTCAP_PASSWORD");
                } else if name == "report" || name == "doctor" && w.file.is_some() {
                    let p = w.file.as_ref().ok_or("no capture")?;
                    if !p.is_file() {
                        return Err("file unavailable".into());
                    }
                    cmd.arg(name)
                        .arg(p)
                        .arg("--json")
                        .env_remove("MTCAP_PASSWORD");
                } else {
                    if self.demo {
                        return Err(
                            "DEMO: device queries disabled. Try stats, doctor, interfaces.".into(),
                        );
                    }
                    let d = self
                        .cfg
                        .devices
                        .get(self.current)
                        .ok_or("select a router")?;
                    if self.env_owner.as_ref() != Some(d) {
                        cmd.env_remove("MTCAP_PASSWORD");
                    }
                    if d.name.starts_with('-') {
                        return Err("invalid CLI device name".into());
                    }
                    if matches!(name, "hosts" | "routes") {
                        cmd.args(["tui", "--read", name, &d.name]);
                    } else {
                        cmd.args([name, &d.name, "--json"]);
                    }
                }
                if self.spaces.iter().filter(|w| w.page.job.is_some()).count() >= 4 {
                    return Err("four queries in progress".into());
                }
                page.job = Some(Output::start(&mut cmd)?);
            }
        }
        self.active().page = page;
        Ok(())
    }
    pub fn page_key(&mut self, key: KeyCode, step: isize) -> Result<(), String> {
        let demo = self.demo;
        let s = self.active();
        let p = &mut s.page;
        if p.name == "interfaces" {
            p.cursor = moved(p.cursor, s.card.interfaces.len(), step);
            if matches!(key, Enter | Char('c')) {
                let r = s.card.interfaces.get(p.cursor).ok_or("no interface")?;
                s.selected = field(r, "name").to_owned();
                s.interface = p.cursor + 1;
                self.capture_form();
                return Ok(());
            }
        } else {
            p.cursor = moved(p.cursor, p.hits.len(), step)
        }
        match key {
            Left | Right => p.scroll = moved(p.scroll, 65535, if key == Left { -12 } else { 12 }),
            Char('r') => {
                let name = p.name.clone();
                if matches!(name.as_str(), "interfaces" | "stats") {
                    self.probe(true)
                } else {
                    self.page(&name)?
                }
            }
            Enter | Char('w' | 'e' | 'R') => {
                let target = p
                    .hits
                    .get(p.cursor)
                    .and_then(|&i| p.targets.get(i))
                    .filter(|s| !s.is_empty())
                    .ok_or("no related data")?
                    .clone();
                match p.name.as_str() {
                    "captures" => {
                        let path = PathBuf::from(&target);
                        if key == Char('e') {
                            if demo {
                                return Err("DEMO: export disabled".into());
                            }
                            let output = path.with_extension("report.json");
                            let mut cmd =
                                Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
                            cmd.args(["captures", "export"])
                                .arg(&path)
                                .arg("json")
                                .env_remove("MTCAP_PASSWORD")
                                .stdin(Stdio::null())
                                .stdout(Stdio::piped())
                                .stderr(Stdio::piped());
                            p.job = Some(Output::start(&mut cmd)?);
                            p.export = Some(output);
                            return Ok(());
                        }
                        self.open_file(path)?;
                        if key == Char('w') {
                            self.packet_action(10)?
                        } else if key == Char('R') {
                            self.page("report")?
                        }
                    }
                    "doctor" => {
                        let n = target.parse::<usize>().map_err(|_| "no frame")?;
                        let v = &mut s.viewer;
                        let idx = v
                            .rows
                            .iter()
                            .position(|p| p.no == n)
                            .ok_or("frame outside displayed buffer")?;
                        v.paused = true;
                        v.row = idx;
                        s.page = Page::default();
                    }
                    "hosts" => {
                        let addr = target
                            .parse::<std::net::IpAddr>()
                            .map_err(|_| "no IP address")?;
                        let proto = if addr.is_ipv4() { "ip" } else { "ipv6" };
                        self.set_filter(format!("{proto}.addr == {addr}"))?;
                        self.active().page = Page::default()
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        Ok(())
    }
}
pub fn render(f: &mut Frame, a: &mut App, r: Rect, title: Style) {
    let s = a.ws();
    let p = &s.page;
    let mut lines = Vec::new();
    let height = r.height.saturating_sub(1) as usize;
    let mut begin = 0;
    let mut heading = format!(
        "{}   {} matches   / search   r refresh   Esc packets",
        p.name.to_uppercase(),
        p.hits.len()
    );
    if p.name == "stats" {
        heading = "DASHBOARD   receiver counters / displayed protocol mix".into();
        lines.push(s.card.summary.clone());
        lines.push(format!(
            "Interfaces running: {} / {}",
            s.card
                .interfaces
                .iter()
                .filter(|r| field(r, "running") == "true")
                .count(),
            s.card.interfaces.len()
        ));
        for (i, w) in a.spaces.iter().enumerate() {
            if w.capture.job.is_some() {
                lines.push(format!("{} {}", a.name(i), w.capture.status()))
            }
        }
        lines.push(format!(
            "Decoded {}  buffered {}  evicted {}  UI updates grouped {}",
            s.viewer.count,
            s.viewer.rows.len(),
            s.viewer.evicted,
            s.viewer.coalesced
        ));
        if !s.capture.series.is_empty() {
            let max = s
                .capture
                .series
                .iter()
                .map(|x| x.1)
                .max()
                .unwrap_or(1)
                .max(1);
            let graph: String = s
                .capture
                .series
                .iter()
                .map(|x| b" .:-=+*#@"[(x.1 * 8 / max) as usize] as char)
                .collect();
            lines.push(format!("PCAP bit/s  {graph}  peak {max}"));
        }
        for (k, n) in &s.viewer.mix {
            lines.push(format!(
                "{k:12} {n:7}  {}",
                "#".repeat(n * 35 / s.viewer.count.max(1))
            ))
        }
    } else if p.name == "interfaces" {
        heading="Name              Type    Run Disabled MAC               MTU   RX/TX bytes  packets  errors  drops".into();
        begin = super::render::window(p.cursor, height, s.card.interfaces.len());
        for row in s.card.interfaces.iter().skip(begin).take(height) {
            let v = |k| field(row, k);
            lines.push(format!(
                "{:17} {:7} {:3} {:8} {:17} {:5} {}/{}  {}/{}  {}/{}  {}/{}",
                v("name"),
                v("type"),
                v("running"),
                v("disabled"),
                v("mac-address"),
                v("mtu"),
                v("rx-byte"),
                v("tx-byte"),
                v("rx-packet"),
                v("tx-packet"),
                v("rx-error"),
                v("tx-error"),
                v("rx-drop"),
                v("tx-drop")
            ))
        }
    } else {
        begin = super::render::window(p.cursor, height, p.hits.len());
        for &idx in p.hits.iter().skip(begin).take(height) {
            lines.push(p.rows[idx].clone())
        }
    }
    if p.job.is_some() {
        heading.push_str("  Loading…")
    }
    if lines.is_empty() && p.job.is_none() {
        lines.push("No rows. Check device status, permissions and search.".into())
    }
    let cursor = p.cursor;
    for (i, line) in std::iter::once(heading)
        .chain(lines)
        .take(r.height as usize)
        .enumerate()
    {
        let st = if i == 0 {
            title
        } else if i - 1 + begin == cursor {
            title.add_modifier(Modifier::REVERSED)
        } else {
            Style::new()
        };
        f.render_widget(
            Paragraph::new(clean(&line))
                .style(st)
                .scroll((0, p.scroll as u16)),
            Rect::new(r.x, r.y + i as u16, r.width, 1),
        );
    }
    a.offsets[2] = begin;
}
