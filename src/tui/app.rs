use super::{
    devices::{self, Card},
    settings::Settings,
};
use crate::config::Config;
use ratatui::layout::Rect;
use std::{collections::HashSet, path::PathBuf};
use tui_input::Input;

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Panel {
    Routers,
    Interfaces,
    #[default]
    Main,
    Details,
    Hex,
}
pub const PANELS: [Panel; 5] = [
    Panel::Routers,
    Panel::Interfaces,
    Panel::Main,
    Panel::Details,
    Panel::Hex,
];
pub enum Entry {
    Group(String),
    Device(usize),
}
#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    Switch,
    Search,
    Filter,
    Packet,
    Goto,
    Capture,
    Quit,
    Sessions,
    Close,
    Device(Option<usize>),
    Delete(usize),
    Command,
    Help,
}
pub struct Dialog {
    pub mode: Mode,
    pub title: String,
    pub labels: Vec<String>,
    pub inputs: Vec<Input>,
    pub field: usize,
    pub choice: usize,
    pub list: Vec<String>,
    pub ids: Vec<usize>,
    pub error: String,
}
impl Dialog {
    pub fn form(mode: Mode, title: &str, labels: &[&str], values: Vec<String>) -> Self {
        Self {
            mode,
            title: title.into(),
            labels: labels.iter().map(|s| s.to_string()).collect(),
            inputs: values.into_iter().map(Input::new).collect(),
            field: 0,
            choice: 0,
            list: vec![],
            ids: vec![],
            error: String::new(),
        }
    }
    pub fn single(mode: Mode, title: &str, value: &str) -> Self {
        Self::form(mode, title, &[">"], vec![value.into()])
    }
    pub fn value(&self) -> &str {
        self.inputs[self.field].value()
    }
}
#[derive(Default)]
pub struct Workspace {
    pub page: super::screens::Page,
    pub capture: super::sessions::Capture,
    pub card: Card,
    pub probe: Option<super::decoder::Output>,
    pub interface: usize,
    pub selected: String,
    pub file: Option<PathBuf>,
    pub viewer: super::decoder::Viewer,
}
impl Workspace {
    pub fn state(&self) -> &str {
        if self.capture.job.is_some() {
            return "◆ REC";
        }
        if self.probe.is_some() {
            "◌ WAIT"
        } else {
            self.card.state()
        }
    }
}
pub struct App {
    pub env_owner: Option<crate::config::Device>,
    pub opts: Settings,
    pub demo: bool,
    pub focus: Panel,
    pub zoom: bool,
    pub quit: bool,
    pub message: String,
    pub areas: [Rect; 5],
    pub offsets: [usize; 5],
    pub cfg: Config,
    pub spaces: Vec<Workspace>,
    pub current: usize,
    pub previous: usize,
    pub tabs: Vec<usize>,
    pub dialog: Option<Dialog>,
    pub side: Vec<Entry>,
    pub router: usize,
    pub by_recent: bool,
    pub folded: HashSet<String>,
}
impl App {
    pub fn new(demo: bool, file: Option<PathBuf>, name: Option<&str>) -> Result<Self, String> {
        let mut opts = if demo {
            Settings::default()
        } else {
            Settings::load()?
        };
        let cfg = if demo {
            devices::demo()
        } else {
            Config::load()?
        };
        if demo {
            for (i, d) in cfg.devices.iter().enumerate() {
                opts.groups
                    .insert(d.name.clone(), if i < 3 { "HQ" } else { "West" }.into());
            }
            opts.favorites.push("Office".into())
        }
        let n = cfg.devices.len();
        let id = cfg
            .devices
            .iter()
            .position(|d| d.name == name.unwrap_or(&opts.last));
        if name.is_some() && id.is_none() {
            return Err("unknown device".into());
        }
        let current = if file.is_some() || n == 0 {
            n
        } else {
            id.unwrap_or(0)
        };
        let mut spaces: Vec<_> = (0..=n).map(|_| Workspace::default()).collect();
        if demo {
            for (i, w) in spaces.iter_mut().take(4).enumerate() {
                w.card = devices::sample(i)
            }
        }
        let file = if demo {
            let p = super::decoder::demo_file()?;
            spaces[current].capture.temporary = Some(p.clone());
            Some(p)
        } else {
            file
        };
        if let Some(p) = file.as_ref() {
            spaces[current].viewer.begin(p, String::new(), false)?;
        }
        spaces[current].file = file;
        let mut a = Self {
            env_owner: if name.is_some() || n == 1 {
                cfg.devices.get(current).cloned()
            } else {
                None
            },
            opts,
            demo,
            cfg,
            spaces,
            current,
            previous: current,
            tabs: vec![current],
            dialog: None,
            side: vec![],
            router: 0,
            by_recent: false,
            folded: HashSet::new(),
            focus: Panel::Main,
            zoom: false,
            quit: false,
            message: "Ctrl+P routers    ? keys".into(),
            areas: [Rect::default(); 5],
            offsets: [0; 5],
        };
        a.sidebar();
        if name.is_some() {
            a.activate(current)
        }
        Ok(a)
    }
    pub fn name(&self, i: usize) -> &str {
        self.cfg.devices.get(i).map_or("Offline", |d| &d.name)
    }
    pub fn ws(&self) -> &Workspace {
        &self.spaces[self.current]
    }
    pub fn active(&mut self) -> &mut Workspace {
        &mut self.spaces[self.current]
    }
    pub fn save(&self) -> Result<(), String> {
        if self.demo {
            Ok(())
        } else {
            self.opts.save()
        }
    }
    pub fn tick(&mut self) -> bool {
        let mut dirty = false;
        for (i, s) in self.spaces.iter_mut().enumerate() {
            dirty |= s.page.poll();
            if let Some(path) = &s.file {
                let inspect = i == self.current
                    && (self.opts.layout > 0
                        || self.focus == Panel::Details
                        || self.focus == Panel::Hex);
                dirty |= s.viewer.tick(
                    path,
                    s.capture.job.is_some(),
                    self.opts.buffer,
                    inspect,
                    self.demo,
                )
            }
            if let Some(q) = s.viewer.accepted.take() {
                if super::settings::remember_filter(&q) {
                    super::settings::remember(&mut self.opts.filters, &q);
                }
                if self.current == i {
                    self.message = "Display filter accepted. File unchanged.".into()
                }
            }
            if s.capture.poll() {
                dirty = true;
                if s.capture.job.is_none() {
                    self.message = format!("{} {}", self.cfg.devices[i].name, s.capture.result);
                }
            }
            if let Some(result) = s.probe.as_mut().and_then(super::decoder::Output::poll) {
                let result = result
                    .and_then(|b| {
                        serde_json::from_slice::<Card>(&b)
                            .map_err(|_| "invalid API worker response".to_string())
                    })
                    .map(|mut card| {
                        card.checked = Some(std::time::Instant::now());
                        card
                    });
                s.probe = None;
                s.card = result.unwrap_or_else(|e| Card {
                    summary: e,
                    error: true,
                    ..Card::default()
                });
                s.interface = s.interface.min(s.card.interfaces.len());
                if self.current == i && s.capture.result.is_empty() {
                    self.message = s.card.summary.clone()
                }
                dirty = true;
            }
        }
        dirty
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode::*, KeyEvent, KeyModifiers as M};
    #[test]
    fn tabs_and_search() {
        let mut a = App::new(true, None, None).unwrap();
        assert_eq!(a.rank("Ofc")[0], 0);
        assert_eq!(a.rank("192.0.2.2")[0], 1);
        a.active().selected = "ether2".into();
        a.key(KeyEvent::new(Char('p'), M::CONTROL));
        for c in "home".chars() {
            a.key(KeyEvent::new(Char(c), M::NONE))
        }
        a.key(KeyEvent::new(Enter, M::NONE));
        assert_eq!(a.current, 1);
        assert!(a.ws().selected.is_empty());
        a.key(KeyEvent::new(Char('o'), M::CONTROL));
        assert_eq!(a.ws().selected, "ether2");
        a.key(KeyEvent::new(Tab, M::NONE));
        assert_eq!(a.focus, Panel::Details);
    }
}
