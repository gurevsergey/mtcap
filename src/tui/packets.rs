use super::{
    actions::moved,
    app::*,
    clean,
    decoder::{Packet, Viewer},
    settings::Settings,
};
use crossterm::event::KeyCode::{self, *};
use ratatui::{
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::Paragraph,
    Frame,
};
use std::{
    io::Write,
    process::{Command, Stdio},
};
use unicode_width::UnicodeWidthChar;

const COLS: [(&str, usize, u16); 16] = [
    ("No", 0, 6),
    ("Time", 1, 10),
    ("Epoch", 2, 0),
    ("Delta", 3, 0),
    ("Source", 4, 16),
    ("SPort", 5, 0),
    ("Destination", 6, 16),
    ("DPort", 7, 0),
    ("Proto", 8, 7),
    ("Len", 9, 5),
    ("Flags", 10, 0),
    ("VLAN", 11, 0),
    ("Router", 16, 0),
    ("Point", 13, 0),
    ("Dir", 17, 0),
    ("Info", 12, 120),
];
pub fn valid_column(key: &str) -> bool {
    COLS.iter().any(|(k, _, _)| *k == key)
}
pub const ACTIONS: &[&str] = &[
    "Filter source",
    "Exclude source",
    "Filter destination",
    "Filter port",
    "Conversation",
    "Follow stream",
    "Copy source",
    "Copy destination",
    "Copy summary",
    "Bookmark",
    "Wireshark",
    "Copy filter",
    "AND source",
    "OR source",
    "Copy source port",
    "Copy destination port",
];
pub fn fit(text: &str, width: usize) -> String {
    let mut s = String::new();
    let mut used = 0;
    for c in text.chars() {
        let n = c.width().unwrap_or(0);
        if n + used > width {
            break;
        }
        used += n;
        s.push(c)
    }
    s.extend(std::iter::repeat_n(' ', width - used));
    s
}
fn columns(opts: &Settings, p: Option<&Packet>, router: &str, width: u16) -> String {
    let mut line = String::new();
    for (label, i, size) in COLS {
        let default = match i {
            1 if width < 85 => 0,
            5 | 7 | 10 if width >= 126 => 7,
            3 if width >= 150 => 10,
            11 if width >= 166 => 5,
            16 if width >= 166 => 12,
            _ => size,
        };
        let len = opts.columns.get(label).copied().unwrap_or(default).min(512) as usize;
        if len == 0 {
            continue;
        }
        let field = match p {
            None => label,
            Some(_) if i == 16 => router,
            Some(_) if i == 17 => "?",
            Some(row) => &row.values[i],
        };
        let value = if field.is_empty() { "-" } else { field };
        if i == 12 && p.is_some() {
            if let Some(row) = p.filter(|row| !row.warning.is_empty()) {
                line.push_str(row.warning);
                line.push(' ');
            }
            line.extend(value.chars().take(len))
        } else {
            line.push_str(&fit(value, len));
            line.push(' ')
        }
    }
    line
}
fn packet_style(opts: &Settings, p: &Packet) -> Style {
    if opts.theme == "mono" || std::env::var_os("NO_COLOR").is_some() {
        return Style::default();
    }
    let key = if p.warning.is_empty() {
        &p.values[8]
    } else {
        p.warning
    };
    let light = opts.theme == "light";
    let col = match key {
        "MALFORMED" => {
            return Style::new()
                .bg(Color::Red)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD)
        }
        "NXDOMAIN" | "RST" | "~ZeroWin" | "Unreachable" => Color::Red,
        "~Retrans" | "ARP" => Color::Indexed(208),
        "FIN" | "~DupACK" | "DHCP" => {
            if light {
                Color::Magenta
            } else {
                Color::Yellow
            }
        }
        "SYN" | "TLS" | "TLSv1.2" | "TLSv1.3" | "SSL" => Color::Green,
        "HTTP" | "HTTP2" => Color::LightGreen,
        "UDP" | "VLAN" => Color::Cyan,
        "ICMP" | "ICMPv6" => Color::LightMagenta,
        "DNS" | "BGP" => Color::Magenta,
        "OSPF" => Color::Blue,
        "TCP" => Color::LightBlue,
        _ => Color::Reset,
    };
    let fg = opts.colors.get(key).and_then(|s| s.parse().ok()).unwrap_or(
        if opts.theme == "contrast" && p.warning.is_empty() {
            Color::Reset
        } else if light && p.warning.is_empty() {
            Color::Blue
        } else {
            col
        },
    );
    Style::new().fg(fg)
}
fn line(f: &mut Frame, r: Rect, row: usize, text: &str, style: Style, scroll: usize) {
    if row < r.height as usize {
        f.render_widget(
            Paragraph::new(clean(text))
                .style(style)
                .scroll((0, scroll.min(u16::MAX as usize) as u16)),
            Rect::new(r.x, r.y + row as u16, r.width, 1),
        )
    }
}
pub fn render(f: &mut Frame, a: &mut App, r: Rect, i: usize, title: Style) {
    let s = a.ws();
    let v = &s.viewer;
    let rev = title.add_modifier(Modifier::REVERSED);
    let pos = match i {
        2 => {
            let scroll = v.hscroll;
            line(
                f,
                r,
                0,
                &format!("  {}", columns(&a.opts, None, "", r.width)),
                title,
                scroll,
            );
            if s.file.is_none() {
                for (j, msg) in [
                    "Select a router with Ctrl+P or press r to connect.",
                    "c  Start capture      :captures  Open PCAP",
                    "f  Display filter     :help      Shortcuts",
                ]
                .iter()
                .enumerate()
                {
                    line(f, r, 2 + j, msg, Style::default(), 0)
                }
            }
            let h = r.height.saturating_sub(1) as usize;
            let start = super::render::window(v.row, h, v.rows.len());
            for (j, p) in v.rows.iter().enumerate().skip(start).take(h) {
                let mut st = packet_style(&a.opts, p);
                if j == v.row {
                    st = st.add_modifier(Modifier::REVERSED | Modifier::BOLD)
                }
                let mark = if v.bookmarks.contains(&p.no) {
                    "*"
                } else if v.picked.contains(&p.no) {
                    "+"
                } else {
                    " "
                };
                let body = columns(
                    &a.opts,
                    Some(p),
                    if a.current < a.cfg.devices.len() {
                        a.name(a.current)
                    } else {
                        "?"
                    },
                    r.width,
                );
                line(f, r, j - start + 1, &format!("{mark} {body}"), st, scroll)
            }
            start
        }
        3 => {
            let current = v.packet().is_some_and(|p| p.no == v.details.number);
            let nodes = v.visible();
            let n = if v.text.is_empty() {
                nodes.len()
            } else {
                v.text.len()
            };
            let from = super::render::window(v.node, r.height as usize, n);
            if !current && v.text.is_empty() {
                line(f, r, 0, "Enter to inspect a packet", title, 0);
                return;
            }
            for j in from..(from + r.height as usize).min(n) {
                let label = if v.text.is_empty() {
                    let Some(node) = nodes.get(j) else { break };
                    if node.field.is_empty() {
                        format!(
                            "{} {}",
                            if v.collapsed.contains(&node.layer) {
                                "+"
                            } else {
                                "-"
                            },
                            node.label
                        )
                    } else {
                        node.label.clone()
                    }
                } else {
                    v.text[j].clone()
                };
                line(
                    f,
                    r,
                    j - from,
                    &label,
                    if j == v.node { rev } else { Style::new() },
                    0,
                );
            }
            from
        }
        _ => {
            if v.packet().is_none_or(|p| p.no != v.details.number) {
                return;
            }
            let n = if r.width >= 74 {
                16
            } else if r.width >= 40 {
                8
            } else {
                4
            };
            let highlight = v.visible().get(v.node).and_then(|x| x.span);
            let first = v.hex / n;
            for (j, chunk) in v
                .details
                .bytes
                .chunks(n)
                .enumerate()
                .skip(first)
                .take(r.height as usize)
            {
                let mut parts = vec![Span::styled(format!("{:04x} ", j * n), title)];
                for (k, b) in chunk.iter().enumerate() {
                    let idx = j * n + k;
                    let st = if highlight.is_some_and(|(a, l)| idx >= a && idx < a + l) {
                        rev
                    } else {
                        Style::new()
                    };
                    parts.push(Span::styled(format!("{b:02x} "), st))
                }
                parts.push(Span::raw(" ".repeat(3 * (n - chunk.len()) + 1)));
                parts.push(Span::raw(
                    chunk
                        .iter()
                        .map(|&b| if b.is_ascii_graphic() { b as char } else { '.' })
                        .collect::<String>(),
                ));
                f.render_widget(
                    Paragraph::new(Line::from(parts)),
                    Rect::new(r.x, r.y + (j - first) as u16, r.width, 1),
                )
            }
            first
        }
    };
    a.offsets[i] = pos;
}
fn copy(value: &str) -> Result<(), String> {
    let (bin, args) = if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        ("wl-copy", vec![])
    } else if std::env::var_os("DISPLAY").is_some() {
        ("xclip", vec!["-selection", "clipboard"])
    } else {
        return Err("No local clipboard".into());
    };
    let mut c = Command::new(bin)
        .args(args)
        .env_remove("MTCAP_PASSWORD")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut input = c.stdin.take().unwrap();
    let data = value.to_owned();
    std::thread::spawn(move || {
        let _ = input.write_all(data.as_bytes());
        drop(input);
        let _ = c.wait();
    });
    Ok(())
}
impl App {
    pub fn set_filter(&mut self, filter: String) -> Result<(), String> {
        let w = self.active();
        if w.file.is_none() {
            return Err("open a capture first".into());
        }
        if filter.trim().is_empty() {
            w.viewer.validation = None;
            w.viewer.paused = false;
            w.viewer.begin(
                w.file.as_ref().unwrap(),
                String::new(),
                w.capture.job.is_some(),
            )?;
        } else {
            w.viewer.validate(filter)?
        }
        self.message = "Checking display filter with TShark…".into();
        Ok(())
    }
    pub fn open_file(&mut self, file: std::path::PathBuf) -> Result<(), String> {
        let mut viewer = Viewer::default();
        viewer.begin(&file, String::new(), false)?;
        let i = self.cfg.devices.len();
        self.previous = self.current;
        self.current = i;
        if !self.tabs.contains(&i) {
            self.tabs.push(i)
        }
        self.active().page = Default::default();
        self.active().file = Some(file);
        self.active().viewer = viewer;
        self.focus = Panel::Main;
        Ok(())
    }
    pub fn packet_action(&mut self, idx: usize) -> Result<(), String> {
        if self.demo && idx == 10 {
            return Err("DEMO: external viewer disabled".into());
        }
        let w = self.active();
        let path = w.file.clone().ok_or("no file")?;
        if idx == 10 {
            if w.capture.job.is_some() {
                return Err("Finish the capture before opening in Wireshark".into());
            }
            let mut c = Command::new("wireshark")
                .arg("-r")
                .arg(path)
                .env_remove("MTCAP_PASSWORD")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| e.to_string())?;
            std::thread::spawn(move || {
                let _ = c.wait();
            });
            return Ok(());
        }
        let v = &mut w.viewer;
        if idx == 11 {
            let text = v.filter.clone();
            self.copy_text(text);
            return Ok(());
        }
        if idx == 5 {
            v.follow(&path)?;
            v.node = 0;
            self.focus = Panel::Details;
            return Ok(());
        }
        let p = v.packet().ok_or("no packet selected")?;
        let no = p.no;
        let src = p.address(true);
        let q = match idx {
            0 => src,
            1 => format!("!({src})"),
            2 => p.address(false),
            3 => {
                let (proto, _) = p.stream().ok_or("no port")?;
                format!("{proto}.port == {}", p.values[7])
            }
            4 => {
                let (proto, id) = p.stream().ok_or("no conversation")?;
                format!("{proto}.stream == {id}")
            }
            6 | 7 | 8 | 14 | 15 => {
                let text = match idx {
                    6 => p.values[4].clone(),
                    7 => p.values[6].clone(),

                    14 => p.values[5].clone(),
                    15 => p.values[7].clone(),
                    _ => p.values[..13].join(" "),
                };
                self.copy_text(text);
                return Ok(());
            }
            9 | 16 => {
                let set = if idx == 9 {
                    &mut v.bookmarks
                } else {
                    &mut v.picked
                };
                if !set.remove(&no) {
                    set.insert(no);
                }
                return Ok(());
            }
            12 | 13 if !v.filter.is_empty() => format!(
                "({}) {} ({src})",
                v.filter,
                if idx == 12 { "&&" } else { "||" }
            ),
            _ => src,
        };
        self.set_filter(q)
    }
    fn copy_text(&mut self, text: String) {
        if copy(&text).is_ok() {
            self.message = "Sent to clipboard".into()
        } else {
            let mut d = Dialog::single(
                Mode::Help,
                "Clipboard unavailable. Select text manually",
                "",
            );
            d.list = vec![text];
            self.dialog = Some(d)
        }
    }
    pub fn packet_key(&mut self, code: KeyCode, step: isize) -> Result<(), String> {
        let focus = self.focus;
        let w = self.active();
        let v = &mut w.viewer;
        if focus == Panel::Details {
            let nodes = v.visible();
            let node = nodes.get(v.node);
            if !v.text.is_empty() {
                v.node = moved(v.node, v.text.len(), step);
                return Ok(());
            }
            if v.packet().is_none_or(|p| p.no != v.details.number) {
                return Ok(());
            }
            match code {
                Enter => {
                    if let Some(n) = node {
                        let layer = n.layer.clone();
                        let first = nodes.iter().position(|x| x.layer == layer).unwrap_or(0);
                        if !v.collapsed.remove(&layer) {
                            v.collapsed.insert(layer);
                        }
                        v.node = first
                    }
                }
                Char('y') => {
                    if let Some(n) = node {
                        let value = n.value.clone();
                        self.copy_text(value)
                    }
                }
                Char('F' | 'x') => {
                    if let Some(n) = node {
                        if n.field.is_empty() {
                            return Ok(());
                        }
                        let val = if n.value.parse::<f64>().is_ok()
                            || n.value.parse::<std::net::IpAddr>().is_ok()
                            || n.field.starts_with("eth.")
                            || n.value.starts_with("0x")
                        {
                            n.value.clone()
                        } else {
                            serde_json::to_string(&n.value).unwrap()
                        };
                        let q = format!("{} == {val}", n.field);
                        self.set_filter(if code == Char('x') {
                            format!("!({q})")
                        } else {
                            q
                        })?
                    }
                }
                _ => {
                    let next = moved(v.node, nodes.len(), step);
                    let span = nodes.get(next).and_then(|n| n.span);
                    v.node = next;
                    if let Some((s, _)) = span {
                        v.hex = s
                    }
                }
            }
            return Ok(());
        }
        if focus == Panel::Hex {
            v.hex = moved(v.hex, v.details.bytes.len(), step.saturating_mul(8));
            return Ok(());
        }
        match code {
            Up | Down | PageUp | PageDown | Home | End => {
                v.row = moved(v.row, v.rows.len(), step);
                v.paused = code != End;
                v.text.clear()
            }
            Left | Right => v.hscroll = moved(v.hscroll, 4096, if code == Left { -8 } else { 8 }),
            Enter => {
                v.paused = true;
                v.text.clear();
                v.node = 0;
                self.focus = Panel::Details
            }
            Char(' ') => {
                v.paused = !v.paused;
                if !v.paused {
                    v.row = v.rows.len().saturating_sub(1)
                }
            }
            Char('F') => self.packet_action(0)?,
            Char('x') => self.packet_action(1)?,
            Char('t') => self.packet_action(5)?,
            Char('m') => self.packet_action(9)?,
            Char('y') => self.packet_action(8)?,
            Char('w') => self.packet_action(10)?,
            Char('M') => self.packet_action(16)?,
            Char('a') => {
                let mut d = Dialog::single(Mode::Packet, "Packet actions", "");
                d.list = ACTIONS.iter().map(|s| s.to_string()).collect();
                self.dialog = Some(d)
            }
            Char('#') => {
                self.dialog = Some(Dialog::single(Mode::Goto, "Go to visible frame number", ""))
            }
            _ => {}
        }
        Ok(())
    }
}
