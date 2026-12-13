use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io::Write};
#[derive(Deserialize, Serialize, Clone)]
#[serde(default)]
pub struct Settings {
    pub theme: String,
    pub mouse: bool,
    pub sidebar: bool,
    pub width: u16,
    pub lower: u16,
    pub layout: u8,
    pub fps: u16,
    pub buffer: usize,
    pub last: String,
    pub favorites: Vec<String>,
    pub recent: Vec<String>,
    pub commands: Vec<String>,
    pub filters: Vec<String>,
    pub saved: Vec<String>,
    pub keys: BTreeMap<String, String>,
    pub colors: BTreeMap<String, String>,
    pub columns: BTreeMap<String, u16>,
    pub groups: BTreeMap<String, String>,
    pub tags: BTreeMap<String, String>,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: "dark".into(),
            mouse: true,
            sidebar: true,
            width: 26,
            lower: 36,
            layout: 1,
            fps: 20,
            buffer: 50000,
            ..Self::empty()
        }
    }
}
impl Settings {
    fn empty() -> Self {
        Self {
            theme: String::new(),
            mouse: false,
            sidebar: false,
            width: 0,
            lower: 0,
            layout: 0,
            fps: 0,
            buffer: 0,
            last: String::new(),
            favorites: vec![],
            recent: vec![],
            commands: vec![],
            filters: vec![],
            saved: vec![],
            keys: BTreeMap::new(),
            colors: BTreeMap::new(),
            columns: BTreeMap::new(),
            groups: BTreeMap::new(),
            tags: BTreeMap::new(),
        }
    }
    pub fn load() -> Result<Self, String> {
        let mut s: Self = match fs::read_to_string(crate::config::dir().join("tui.toml")) {
            Ok(data) => toml::from_str(&data).map_err(|e| format!("tui.toml: {e}"))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(e) => return Err(e.to_string()),
        };
        s.width = s.width.clamp(16, 60);
        s.lower = s.lower.clamp(15, 75);
        s.layout = s.layout.min(2);
        s.fps = s.fps.clamp(1, 60);
        s.buffer = s.buffer.clamp(100, 100000);
        Ok(s)
    }
    pub fn save(&self) -> Result<(), String> {
        let dir = crate::config::dir();
        let data = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = dir.join(format!(".ui-{}", crate::token()?));
        let mut f = crate::new_file(&tmp).map_err(|e| e.to_string())?;
        f.write_all(data.as_bytes())
            .and_then(|_| f.sync_all())
            .and_then(|_| fs::rename(tmp, dir.join("tui.toml")))
            .map_err(|e| e.to_string())
    }
}
// Only persist protocol names, numeric comparisons and addresses. Arbitrary
// display expressions (in particular string and payload matches) stay in RAM.
pub fn remember_filter(q: &str) -> bool {
    q.split(|c: char| c.is_whitespace() || "()!<>=&|".contains(c))
        .filter(|s| !s.is_empty())
        .all(|s| {
            matches!(
                s,
                "dns"
                    | "dhcp"
                    | "tcp"
                    | "udp"
                    | "tls"
                    | "http"
                    | "arp"
                    | "vlan"
                    | "ip"
                    | "ipv6"
                    | "icmp"
                    | "icmpv6"
                    | "ospf"
                    | "bgp"
                    | "eth.addr"
                    | "ip.addr"
                    | "ipv6.addr"
                    | "udp.port"
                    | "tcp.port"
                    | "true"
                    | "false"
            ) || super::decoder::FIELDS.contains(&s)
                || s.parse::<u64>().is_ok()
                || s.parse::<std::net::IpAddr>().is_ok()
                || (s.len() == 17
                    && s.split(':').count() == 6
                    && s.split(':')
                        .all(|x| x.len() == 2 && u8::from_str_radix(x, 16).is_ok()))
        })
}
pub fn remember(v: &mut Vec<String>, value: &str) {
    if value.is_empty() {
        return;
    }
    v.retain(|x| x != value);
    v.insert(0, value.into());
    v.truncate(50)
}
