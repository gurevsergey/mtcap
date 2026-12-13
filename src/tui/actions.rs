use super::{app::*, settings::remember};
use crossterm::event::{
    Event, KeyCode::*, KeyEvent, KeyModifiers as Mod, MouseEvent, MouseEventKind,
};
use tui_input::{backend::crossterm::EventHandler, Input};

pub const COMMANDS: &str =
    "previous close history flows hosts routes l2 doctor stats captures report filter clear save-filter column sessions capture stop routers use interfaces if packets theme settings help quit";
pub const HELP: &str = "Ctrl+P / Ctrl+T   Find router   Enter open    Ctrl+O previous
[ ] tabs   Alt+1..9 select   Ctrl+W close   :sessions list
1..5 focus   Tab / BackTab   arrows or h j k l   g/G first/last
z zoom    b sidebar    +/- width   { } lower panel    v layout
Routers: Enter select / fold   * favorite   R sort   r reconnect
a add   e edit   D duplicate   d delete    / search
c capture   C repeat   s stop   Space hold   End live
Packets: Enter details   a actions   # frame   y copy   w Wireshark
f display filter   Ctrl+U clear input   Tab complete   :clear reset
F include   x exclude   m bookmark   M select   t follow
:flows  :hosts  :routes  :if  :l2  :doctor  :stats  :captures
: commands   Tab complete   Ctrl+R history   Esc back   q quit";
pub fn moved(at: usize, len: usize, step: isize) -> usize {
    at.saturating_add_signed(step).min(len.saturating_sub(1))
}
impl App {
    pub fn palette(&mut self) {
        let mut d = Dialog::single(Mode::Switch, "Switch router   Enter open   Ctrl+T tab", "");
        self.suggest(&mut d);
        self.dialog = Some(d)
    }
    pub fn suggest(&self, d: &mut Dialog) {
        d.choice = 0;
        let q = d.value().to_owned();
        match d.mode {
            Mode::Filter => {
                d.list = self
                    .opts
                    .saved
                    .iter()
                    .chain(&self.opts.filters)
                    .map(String::as_str)
                    .chain(super::decoder::FIELDS.iter().copied())
                    .chain([
                        "dns",
                        "tcp",
                        "tcp.port == 443",
                        "dns.flags.rcode != 0",
                        "udp.port == 53",
                        "icmp || icmpv6",
                        "vlan.id == 100",
                    ])
                    .filter(|s| s.contains(&q))
                    .map(String::from)
                    .collect()
            }
            Mode::Switch => {
                d.ids = self.rank(&q);
                d.list = d
                    .ids
                    .iter()
                    .map(|&i| {
                        let dev = &self.cfg.devices[i];
                        format!(
                            "{} {} {}  {}  {}  {}",
                            self.spaces[i].state(),
                            if self.opts.favorites.contains(&dev.name) {
                                "★"
                            } else {
                                " "
                            },
                            dev.name,
                            dev.host,
                            self.group(i),
                            self.opts.tags.get(&dev.name).map_or("", String::as_str)
                        )
                    })
                    .collect()
            }
            Mode::Command => {
                d.list = if let Some(query) = q.strip_prefix("use ") {
                    self.rank(query)
                        .iter()
                        .map(|&i| format!("use {}", self.name(i)))
                        .collect()
                } else {
                    COMMANDS
                        .split_whitespace()
                        .filter(|s| s.contains(&q))
                        .map(String::from)
                        .collect()
                }
            }
            _ => {}
        }
    }
    pub fn command(&mut self, line: &str) -> Result<(), String> {
        let (cmd, arg) = line.split_once(' ').unwrap_or((line, ""));
        match cmd {
            "previous" => self.activate(self.previous),
            "close" => self.key(KeyEvent::new(Char('w'), Mod::CONTROL)),
            "history" => {
                let mut d = Dialog::single(Mode::Command, "History   Tab recall", "");
                d.list = self.opts.commands.clone();
                self.dialog = Some(d)
            }
            "routers" => self.focus = Panel::Routers,
            "use" => {
                let i = self
                    .cfg
                    .devices
                    .iter()
                    .position(|d| d.name == arg)
                    .ok_or("unknown profile")?;
                self.activate(i)
            }
            "if" => self.page("interfaces")?,
            "interfaces" | "flows" | "hosts" | "routes" | "l2" | "doctor" | "stats"
            | "captures" | "report" | "packets" => self.page(cmd)?,
            "theme" => {
                self.opts.theme = match arg {
                    "" => match self.opts.theme.as_str() {
                        "dark" => "light",
                        "light" => "contrast",
                        "contrast" => "mono",
                        _ => "dark",
                    },
                    "dark" | "light" | "contrast" | "mono" => arg,
                    _ => return Err("theme dark | light | contrast | mono".into()),
                }
                .into()
            }
            "settings" => {
                self.message = format!(
                    "Theme {} | {} fps | {} rows | ~/.config/mtcap/tui.toml",
                    self.opts.theme, self.opts.fps, self.opts.buffer
                )
            }
            "help" => {
                let mut d = Dialog::single(Mode::Help, "Keyboard   Esc close", "");
                d.list = HELP.lines().map(String::from).collect();
                self.dialog = Some(d)
            }
            "filter" => self.set_filter(arg.into())?,
            "clear" => self.set_filter(String::new())?,
            "save-filter" => {
                let s = self.ws().viewer.filter.clone();
                if !self.opts.filters.contains(&s) {
                    return Err("only simple non-sensitive filters can be saved".into());
                }
                remember(&mut self.opts.saved, &s)
            }
            "column" => {
                let (key, width) = arg.split_once(' ').ok_or("column Name width (0 hides)")?;
                if !super::packets::valid_column(key) {
                    return Err("Unknown column. See :help or tui-keybindings.ru.md".into());
                }
                self.opts.columns.insert(
                    key.into(),
                    width.parse::<u16>().map_err(|_| "invalid width")?.min(512),
                );
            }
            "capture" => self.capture_form(),
            "stop" => self.stop(),
            "sessions" => self.sessions(),
            "quit" => self.confirm_exit(),
            _ => return Err("Unknown command. Try :help".into()),
        }
        if arg.is_empty() {
            remember(&mut self.opts.commands, cmd)
        }
        Ok(())
    }
    fn submit(&mut self, d: &Dialog) -> Result<(), String> {
        let v: Vec<String> = d.inputs.iter().map(|x| x.value().to_string()).collect();
        match d.mode {
            Mode::Switch => self.activate(*d.ids.get(d.choice).ok_or("No matching router")?),
            Mode::Command => self.command(v[0].trim())?,
            Mode::Device(i) => self.update_profile(i, &v)?,
            Mode::Delete(i) => self.delete(i, &v[0])?,
            Mode::Capture => self.start(v)?,
            Mode::Sessions => self.activate(d.ids[d.choice]),
            Mode::Quit => {
                if d.value() == "yes" {
                    self.quit = true
                } else {
                    return Err("type yes or Esc".into());
                }
            }
            Mode::Close => {
                match d.value() {
                    "stop" => self.stop(),
                    "keep" => {}
                    _ => return Err("type stop / keep or Esc".into()),
                }
                self.close_tab()
            }
            Mode::Filter => self.set_filter(v[0].clone())?,
            Mode::Packet => self.packet_action(d.choice)?,
            Mode::Goto => {
                let n = d
                    .value()
                    .parse::<usize>()
                    .map_err(|_| "expected frame number")?;
                let v = &mut self.active().viewer;
                v.row = v
                    .rows
                    .iter()
                    .position(|p| p.no == n)
                    .ok_or("not in the displayed buffer")?;
                v.paused = true;
            }
            Mode::Search => self.active().page.find(v[0].clone()),
            Mode::Help => {}
        }
        Ok(())
    }
    fn input(&mut self, mut d: Dialog, k: KeyEvent) {
        let ctrl = k.modifiers.contains(Mod::CONTROL);
        match k.code {
            Esc => return,
            Char('r') if ctrl && d.mode == Mode::Command => {
                d.list = self.opts.commands.clone();
                d.choice = 0
            }

            Left | Right if d.mode == Mode::Capture && matches!(d.field, 0 | 1 | 4 | 6 | 7) => {
                self.cycle_capture(&mut d, k.code == Right)
            }
            Enter | Char('t') if k.code == Enter || (ctrl && d.mode == Mode::Switch) => {
                if let Err(e) = self.submit(&d) {
                    d.error = e
                } else {
                    return;
                }
            }
            Up | Down | PageUp | PageDown if d.inputs.len() == 1 => {
                if d.mode == Mode::Command && d.list.is_empty() {
                    d.list = self.opts.commands.clone()
                }
                d.choice = moved(
                    d.choice,
                    d.list.len(),
                    match k.code {
                        Up => -1,
                        Down => 1,
                        PageUp => -10,
                        _ => 10,
                    },
                );
            }
            Tab if matches!(d.mode, Mode::Command | Mode::Filter) => {
                if let Some(s) = d.list.get(d.choice) {
                    d.inputs[0] = Input::new(s.clone());
                    self.suggest(&mut d)
                }
            }
            Tab | Down => d.field = (d.field + 1) % d.inputs.len(),
            BackTab | Up => d.field = (d.field + d.inputs.len() - 1) % d.inputs.len(),
            Char('u') if ctrl => {
                d.inputs[d.field] = Input::default();
                self.suggest(&mut d)
            }
            _ => {
                if d.value().len() < 2048 || !matches!(k.code, Char(_)) {
                    d.inputs[d.field].handle_event(&Event::Key(k));
                    d.error.clear();
                    self.suggest(&mut d)
                }
            }
        }
        self.dialog = Some(d)
    }
    pub fn close_tab(&mut self) {
        let i = self.current;
        self.tabs.retain(|t| *t != i);
        let next = self.tabs.last().copied().unwrap_or(self.cfg.devices.len());
        if self.tabs.is_empty() {
            self.tabs.push(next)
        }
        self.current = next;
        self.sidebar()
    }
    pub fn key(&mut self, mut k: KeyEvent) {
        let ctrl = k.modifiers.contains(Mod::CONTROL);
        if k.code == Char('c') && ctrl {
            self.quit = true;
            return;
        }
        if let Some(d) = self.dialog.take() {
            self.input(d, k);
            return;
        }
        if let Char(c) = k.code {
            if let Some(s) = self
                .opts
                .keys
                .get(&c.to_string())
                .filter(|_| !ctrl && !k.modifiers.contains(Mod::ALT))
                .cloned()
            {
                if let Err(e) = self.command(&s) {
                    self.message = e
                }
                return;
            }
        }
        if ctrl {
            match k.code {
                Char('p' | 't') => self.palette(),
                Char('o') => self.activate(self.previous),
                Char('w') => {
                    if self.ws().capture.job.is_some() {
                        self.dialog = Some(Dialog::single(
                            Mode::Close,
                            "Close tab: keep (background), stop, or Esc",
                            "",
                        ))
                    } else {
                        self.close_tab()
                    }
                }
                _ => {}
            }
            return;
        }
        if k.modifiers.contains(Mod::ALT) {
            if let Char(n @ '1'..='9') = k.code {
                if let Some(&i) = self.tabs.get((n as u8 - b'1') as usize) {
                    self.activate(i)
                }
            }
            return;
        }
        k.code = match k.code {
            Char('j') => Down,
            Char('k') => Up,
            Char('h') => Left,
            Char('l') => Right,
            Char('g') => Home,
            Char('G') => End,
            x => x,
        };
        let pos = self.focus as usize;
        let i = self.current;
        let step = match k.code {
            Down => 1,
            Up => -1,
            PageDown => 12,
            PageUp => -12,
            Home => isize::MIN,
            End => isize::MAX,
            _ => 0,
        };
        let target = match self.side.get(self.router) {
            Some(Entry::Device(i)) => Some(*i),
            _ => None,
        };
        match k.code {
            Char('q') => self.confirm_exit(),
            Char('c' | 'C' | 's') if pos == 0 && target != Some(i) => {
                self.message = "Open the highlighted profile with Enter first".into()
            }
            Char('c') if self.ws().page.name == "interfaces" && pos == 2 => {
                if let Err(e) = self.page_key(k.code, step) {
                    self.message = e
                }
            }
            Char('c') if pos == 1 => {
                let s = self.active();
                s.selected = s
                    .interface
                    .checked_sub(1)
                    .and_then(|i| s.card.interfaces.get(i))
                    .and_then(|r| r.get("name"))
                    .cloned()
                    .unwrap_or_default();
                self.capture_form()
            }
            Char('c') => self.capture_form(),
            Char('C') => {
                if let Err(e) = self.start(self.ws().capture.last.clone()) {
                    self.message = e
                }
            }
            Char('s') => self.stop(),
            Char(':') => {
                let mut d =
                    Dialog::single(Mode::Command, "Command   Tab complete   Ctrl+R history", "");
                self.suggest(&mut d);
                self.dialog = Some(d)
            }
            Char('?') => {
                let _ = self.command("help");
            }
            Char('/') if pos == 2 && !self.ws().page.name.is_empty() => {
                self.dialog = Some(Dialog::single(
                    Mode::Search,
                    "Search rows",
                    &self.ws().page.search,
                ))
            }
            Char('/') if pos == 2 && self.ws().file.is_some() => {
                self.dialog = Some(Dialog::single(
                    Mode::Filter,
                    "Display filter",
                    &self.ws().viewer.filter,
                ))
            }
            Char('/' | 'p') => self.palette(),
            Char('[' | ']') => {
                let len = self.tabs.len();
                let idx = self.tabs.iter().position(|v| *v == i).unwrap_or(0);
                self.activate(
                    self.tabs[(idx + if k.code == Char(']') { 1 } else { len - 1 }) % len],
                )
            }
            Char('f') => {
                let mut d = Dialog::single(
                    Mode::Filter,
                    "Display filter   Tab complete   Ctrl+U clear",
                    &self.ws().viewer.filter,
                );
                self.suggest(&mut d);
                self.dialog = Some(d)
            }
            Esc if !self.ws().page.name.is_empty() => self.active().page = Default::default(),
            _ if pos == 2
                && !self.ws().page.name.is_empty()
                && matches!(
                    k.code,
                    Char('r' | 'R' | 'e' | 'w')
                        | Enter
                        | Up
                        | Down
                        | Left
                        | Right
                        | PageDown
                        | PageUp
                        | Home
                        | End
                ) =>
            {
                if let Err(e) = self.page_key(k.code, step) {
                    self.message = e
                }
            }
            Char('r') if pos == 0 && target.is_some() => {
                let j = target.unwrap_or(self.current);
                self.spaces[j].card.checked = None;
                self.activate(j)
            }
            Char('r') => self.probe(true),
            Char('z') => self.zoom = !self.zoom,
            Char('b') => {
                self.opts.sidebar = !self.opts.sidebar;
                if !self.opts.sidebar {
                    self.focus = Panel::Main
                }
            }
            Char('v') => self.opts.layout = (self.opts.layout + 1) % 3,
            Char(n @ '1'..='5') => self.focus = PANELS[(n as u8 - b'1') as usize],
            Tab => self.focus = PANELS[(pos + 1) % 5],
            BackTab => self.focus = PANELS[(pos + 4) % 5],
            Char('+') => self.opts.width = (self.opts.width + 2).min(60),
            Char('-') => self.opts.width = self.opts.width.saturating_sub(2).max(16),
            Char('}') => self.opts.lower = (self.opts.lower + 5).min(75),
            Char('{') => self.opts.lower = self.opts.lower.saturating_sub(5).max(15),
            Esc => {
                self.zoom = false;
                self.focus = Panel::Main
            }
            _ if pos == 0 => match k.code {
                Enter => {
                    if let Some(j) = target {
                        self.activate(j)
                    } else if let Some(Entry::Group(g)) = self.side.get(self.router) {
                        let g = g.clone();
                        let old = self.router;
                        if !self.folded.remove(&g) {
                            self.folded.insert(g);
                        }
                        self.sidebar();
                        self.router = old
                    }
                }
                Char('*') => {
                    if let Some(j) = target {
                        let n = self.name(j).to_owned();
                        if self.opts.favorites.contains(&n) {
                            self.opts.favorites.retain(|x| *x != n)
                        } else {
                            self.opts.favorites.push(n)
                        }
                        self.sidebar()
                    }
                }
                Char('R') => {
                    self.by_recent = !self.by_recent;
                    self.sidebar()
                }
                Char('a') => self.edit(None, false),
                Char('e' | 'D') if target.is_some() => self.edit(target, k.code == Char('D')),
                Char('d') => {
                    if let Some(j) = target {
                        self.dialog = Some(Dialog::single(
                            Mode::Delete(j),
                            &format!("Delete profile: type {}", self.name(j)),
                            "",
                        ))
                    }
                }
                _ => self.router = moved(self.router, self.side.len(), step),
            },
            _ if pos == 1 => {
                let s = self.active();
                s.interface = moved(s.interface, s.card.interfaces.len() + 1, step);
                if k.code == Enter {
                    s.selected = s
                        .interface
                        .checked_sub(1)
                        .and_then(|i| s.card.interfaces.get(i))
                        .and_then(|r| r.get("name"))
                        .cloned()
                        .unwrap_or_default();
                    self.focus = Panel::Main
                }
            }
            _ => {
                if let Err(e) = self.packet_key(k.code, step) {
                    self.message = e
                }
            }
        }
    }
    pub fn mouse(&mut self, m: MouseEvent) {
        if self.dialog.is_some() {
            return;
        }
        if let Some(i) = self
            .areas
            .iter()
            .position(|a| a.contains((m.column, m.row).into()))
        {
            let row = self.offsets[i] + m.row.saturating_sub(self.areas[i].y + 1) as usize;
            match m.kind {
                MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                    self.focus = PANELS[i];
                    self.key(KeyEvent::new(
                        if m.kind == MouseEventKind::ScrollUp {
                            Up
                        } else {
                            Down
                        },
                        Mod::NONE,
                    ))
                }
                MouseEventKind::Down(_) => {
                    self.focus = PANELS[i];
                    match i {
                        0 => self.router = row.min(self.side.len().saturating_sub(1)),
                        1 => self.active().interface = row.min(self.ws().card.interfaces.len()),
                        2 if !self.ws().page.name.is_empty() => {
                            let s = self.active();
                            let len = if s.page.name == "interfaces" {
                                s.card.interfaces.len()
                            } else {
                                s.page.hits.len()
                            };
                            s.page.cursor = row.saturating_sub(1).min(len.saturating_sub(1));
                        }
                        2 => {
                            let v = &mut self.active().viewer;
                            v.row = row.saturating_sub(1).min(v.rows.len().saturating_sub(1));
                            v.paused = true
                        }
                        3 => self.active().viewer.node = row,
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    }
}
