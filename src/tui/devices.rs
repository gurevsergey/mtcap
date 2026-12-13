use super::{app::*, settings::remember};
use crate::{
    api::{Api, Row},
    config::{self, Device},
};
use nucleo_matcher::{
    pattern::{CaseMatching, Normalization, Pattern},
    Matcher, Utf32Str,
};
use std::time::Instant;

#[derive(Default, serde::Deserialize, serde::Serialize)]
pub struct Card {
    pub summary: String,
    pub interfaces: Vec<Row>,
    #[serde(skip)]
    pub checked: Option<Instant>,
    pub error: bool,
}
impl Card {
    pub fn state(&self) -> &str {
        if self.error {
            "× ERR"
        } else if self.checked.is_some_and(|t| t.elapsed().as_secs() < 60) {
            "● OK"
        } else if self.checked.is_some() {
            "○ STALE"
        } else {
            "○ OFF"
        }
    }
}
pub fn field<'a>(row: &'a Row, key: &str) -> &'a str {
    row.get(key).map(String::as_str).unwrap_or("-")
}
pub fn login(d: &Device) -> Result<Api, String> {
    let pass = std::env::var("MTCAP_PASSWORD")
        .ok()
        .or_else(|| crate::secret::lookup(&d.name))
        .ok_or("No credential. Use the CLI in a terminal to remember the password.")?;
    crate::connect(d, &pass)
}
pub fn read(d: &Device) -> Result<Card, String> {
    let mut api = login(d)?;
    let start = Instant::now();
    let r = api
        .run(&[
            "/system/resource/print",
            "=.proplist=version,board-name,cpu-load,free-memory,total-memory,uptime",
        ])?
        .pop()
        .ok_or("no resource data")?;
    let ms = start.elapsed().as_millis();
    let get = |k| field(&r, k);
    let mem = match (
        get("free-memory").parse::<u64>(),
        get("total-memory").parse::<u64>(),
    ) {
        (Ok(f), Ok(t)) if t > 0 && f <= t => format!("{:.0}%", 100.0 * (t - f) as f64 / t as f64),
        _ => "-".into(),
    };
    let summary = format!(
        "{} ROS {}  CPU {}% RAM {}  {}ms  up {}",
        get("board-name"),
        get("version"),
        get("cpu-load"),
        mem,
        ms,
        get("uptime")
    );
    let interfaces=api.run(&["/interface/print","=.proplist=name,type,running,disabled,mac-address,mtu,rx-byte,tx-byte,rx-packet,tx-packet,rx-error,tx-error,rx-drop,tx-drop"])?.into_iter().filter(|r|r.get("name").is_some_and(|n|!n.trim().is_empty())).collect();
    Ok(Card {
        summary,
        interfaces,
        checked: Some(Instant::now()),
        error: false,
    })
}
pub fn demo() -> config::Config {
    let mut c = config::Config {
        presets: config::builtin(),
        ..Default::default()
    };
    for (i, n) in [
        "Office",
        "Home",
        "Core",
        "Branch-01",
        "Branch-02",
        "Лаборатория",
    ]
    .iter()
    .enumerate()
    {
        c.devices.push(Device {
            name: n.to_string(),
            host: format!("192.0.2.{}", i + 1),
            port: 8729,
            user: "demo".into(),
            allow_plain_api: false,
            ca_file: None,
            stream_to: None,
            source: None,
        })
    }
    c
}
pub fn sample(i: usize) -> Card {
    if i == 3 {
        return Card {
            summary: "Simulated timeout".into(),
            error: true,
            ..Card::default()
        };
    }
    let interfaces = ["ether1", "ether2", "bridge", "vlan10", "ether5"]
        .iter()
        .enumerate()
        .map(|(j, n)| {
            Row::from([
                ("name".into(), n.to_string()),
                ("running".into(), (j != 4).to_string()),
                (
                    "type".into(),
                    if j < 2 { "ether" } else { "virtual" }.into(),
                ),
                ("mtu".into(), "1500".into()),
                ("rx-byte".into(), (15670 * (1 + j)).to_string()),
            ])
        })
        .collect();
    Card {
        interfaces,
        summary: format!(
            "RB5009  ROS 7.x  CPU {}% RAM 34%  {}ms  up 8d",
            12 + i,
            3 + i
        ),
        checked: Some(Instant::now()),
        error: false,
    }
}

impl App {
    pub fn rank(&self, q: &str) -> Vec<usize> {
        let mut matcher = Matcher::default();
        let mut buf = vec![];
        let pattern = Pattern::parse(q, CaseMatching::Ignore, Normalization::Smart);
        let mut hits = Vec::new();
        for (i, d) in self.cfg.devices.iter().enumerate() {
            let n = &d.name;
            let g = self.group(i);
            let s = format!(
                "{} {} {} {}",
                n,
                d.host,
                g,
                self.opts.tags.get(n).map_or("", String::as_str)
            );
            if let Some(score) = pattern.score(Utf32Str::new(&s, &mut buf), &mut matcher) {
                let recent = self.opts.recent.iter().position(|v| v == n).unwrap_or(100);
                hits.push((
                    std::cmp::Reverse(n.eq_ignore_ascii_case(q) || d.host == q),
                    std::cmp::Reverse(score),
                    !self.opts.favorites.contains(n),
                    recent,
                    n,
                    i,
                ))
            }
        }
        hits.sort_unstable();
        hits.into_iter().map(|x| x.5).collect()
    }
    pub fn group(&self, i: usize) -> &str {
        self.opts
            .groups
            .get(&self.cfg.devices[i].name)
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("Routers")
    }
    pub fn sidebar(&mut self) {
        let mut ids: Vec<_> = (0..self.cfg.devices.len()).collect();
        ids.sort_by_key(|&i| {
            let n = &self.cfg.devices[i].name;
            (
                self.group(i).to_string(),
                !self.opts.favorites.contains(n),
                if self.by_recent {
                    self.opts.recent.iter().position(|v| v == n).unwrap_or(100)
                } else {
                    100
                },
                n.clone(),
            )
        });
        self.side.clear();
        let mut group = String::new();
        for i in ids {
            let g = self.group(i).to_owned();
            if group != g {
                self.side.push(Entry::Group(g.clone()));
                group = g
            }
            if !self.folded.contains(&group) {
                self.side.push(Entry::Device(i))
            }
        }
        self.router = self
            .side
            .iter()
            .position(|x| matches!(x,Entry::Device(i) if *i==self.current))
            .unwrap_or(0);
    }
    pub fn activate(&mut self, i: usize) {
        if i >= self.spaces.len() {
            return;
        }
        if i == self.cfg.devices.len() {
            self.previous = self.current;
            self.current = i;
            if !self.tabs.contains(&i) {
                self.tabs.push(i)
            }
            self.focus = Panel::Main;
            return;
        }
        if self.current != i {
            self.previous = self.current;
            self.current = i
        }
        if !self.tabs.contains(&i) {
            self.tabs.push(i)
        }
        self.opts.last = self.cfg.devices[i].name.clone();
        remember(&mut self.opts.recent, &self.opts.last);
        self.focus = Panel::Main;
        self.zoom = false;
        self.sidebar();
        self.probe(false);
    }
    pub fn probe(&mut self, force: bool) {
        let i = self.current;
        let Some(d) = self.cfg.devices.get(i).cloned() else {
            return;
        };
        if self.demo {
            self.spaces[i].card = sample(i);
            return;
        }
        if !force
            && self.spaces[i]
                .card
                .checked
                .is_some_and(|t| t.elapsed().as_secs() < 30)
        {
            return;
        }
        if self.spaces[i].probe.is_some() {
            return;
        }
        if self.spaces.iter().filter(|s| s.probe.is_some()).count() >= 4 {
            self.message = "4 API requests in progress. Retry with r".into();
            return;
        }
        let Ok(bin) = std::env::current_exe() else {
            return;
        };
        let mut cmd = std::process::Command::new(bin);
        if self.env_owner.as_ref() != Some(&d) {
            cmd.env_remove("MTCAP_PASSWORD");
        }
        cmd.args(["tui", "--read", "card", &d.name])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        match super::decoder::Output::start(&mut cmd) {
            Ok(job) => self.spaces[i].probe = Some(job),
            Err(e) => self.message = e,
        }
    }
    pub fn edit(&mut self, i: Option<usize>, copy: bool) {
        let d = i.and_then(|i| self.cfg.devices.get(i));
        let name = d.map_or("", |v| &v.name);
        let values = [
            if copy {
                format!("{name}-copy")
            } else {
                name.into()
            },
            d.map_or_else(String::new, |x| x.host.clone()),
            d.map_or_else(String::new, |x| x.user.clone()),
            d.map_or(8729, |x| x.port).to_string(),
            self.opts.groups.get(name).cloned().unwrap_or_default(),
            self.opts.tags.get(name).cloned().unwrap_or_default(),
        ];
        self.dialog = Some(Dialog::form(
            Mode::Device(if copy { None } else { i }),
            if copy {
                "Duplicate   TLS defaults, no credentials"
            } else if i.is_some() {
                "Edit   existing credentials remain bound to this name"
            } else {
                "Add profile  |  TLS required"
            },
            &["Name", "Host", "User", "Port", "Group", "Tags"],
            values.to_vec(),
        ))
    }
    pub fn update_profile(&mut self, idx: Option<usize>, v: &[String]) -> Result<(), String> {
        if self.demo {
            return Err("DEMO: profiles are read-only".into());
        }
        let n = &v[0];
        config::validate_device_name(n)?;
        let port = v[3]
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or("invalid port")?;
        if v[1].trim().is_empty() || v[2].trim().is_empty() {
            return Err("host and user required".into());
        }
        if let Some(i) = idx {
            if self.spaces[i].capture.job.is_some() {
                return Err("capture active".into());
            }
            let old = &self.cfg.devices[i];
            if n != &old.name {
                return Err("Name identifies credentials. Duplicate instead.".into());
            }
            let mut new = old.clone();
            new.host = v[1].clone();
            new.user = v[2].clone();
            new.port = port;
            config::edit_device(old, Some(&new))?;
            self.cfg.devices[i] = new;
            self.spaces[i].card = Card::default();
            self.spaces[i].probe = None;
        } else {
            config::add_device(n, &v[1], &v[2], port)?;
            self.cfg.devices.push(Device {
                name: n.clone(),
                host: v[1].clone(),
                user: v[2].clone(),
                port,
                ca_file: None,
                allow_plain_api: false,
                source: None,
                stream_to: None,
            });
            let j = self.cfg.devices.len() - 1;
            self.spaces.insert(j, Workspace::default());
            if self.previous == j {
                self.previous += 1
            }
            if self.current == j {
                self.current += 1
            }
            for t in &mut self.tabs {
                if *t == j {
                    *t += 1
                }
            }
        }
        self.opts.groups.insert(n.clone(), v[4].clone());
        self.opts.tags.insert(n.clone(), v[5].clone());
        self.sidebar();
        self.message = "Profile saved".into();
        Ok(())
    }
    pub fn delete(&mut self, i: usize, name: &str) -> Result<(), String> {
        if self.demo {
            return Err("DEMO: profiles are read-only".into());
        }
        let d = &self.cfg.devices[i];
        if name != d.name {
            return Err("type the exact profile name".into());
        }
        if self.spaces[i].capture.job.is_some() {
            return Err("capture active".into());
        }
        config::edit_device(d, None)?;
        self.cfg.devices.remove(i);
        self.spaces.remove(i);
        if self.previous > i {
            self.previous -= 1
        }
        self.tabs.retain(|v| *v != i);
        for t in &mut self.tabs {
            if *t > i {
                *t -= 1
            }
        }
        self.current = self.tabs.first().copied().unwrap_or(self.cfg.devices.len());
        self.previous = self.current;
        self.opts.favorites.retain(|n| n != name);
        self.opts.recent.retain(|n| n != name);
        self.opts.groups.remove(name);
        self.opts.tags.remove(name);
        self.sidebar();
        self.message = "Profile removed. Stored credentials unchanged; use mtcap forget".into();
        Ok(())
    }
}
