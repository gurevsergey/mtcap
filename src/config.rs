//! Devices and filter presets: ~/.config/mtcap/config.toml.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Default)]
pub struct Config {
    #[serde(default, rename = "device")]
    pub devices: Vec<Device>,
    #[serde(default, rename = "preset")]
    pub presets: Vec<Preset>,
    /// Names shown instead of addresses in the terminal view, on top of the router's DHCP leases.
    #[serde(default)]
    pub hosts: BTreeMap<String, String>,
}

#[derive(Deserialize, serde::Serialize, Clone, PartialEq)]
pub struct Device {
    pub name: String,
    pub host: String,
    pub user: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Use the legacy unencrypted API only when explicitly selected for this device.
    #[serde(default)]
    pub allow_plain_api: bool,
    pub ca_file: Option<PathBuf>,
    /// Where the router should send the stream; defaults to our address on the API connection.
    pub stream_to: Option<String>,
    /// Source address of the stream, when it differs from `host`.
    pub source: Option<String>,
}

#[derive(Deserialize, serde::Serialize, Clone, PartialEq)]
pub struct Preset {
    pub name: String,
    #[serde(default)]
    pub about: String,
    /// Wireshark display filter.
    #[serde(default)]
    pub display: String,
    /// What the router should send: `/tool sniffer` properties, e.g. filter-port = "53,80".
    /// A list means "any of"; different properties narrow each other.
    #[serde(default)]
    pub router: BTreeMap<String, String>,
}

pub fn default_port() -> u16 {
    8729
}

const TEMPLATE: &str = r#"# mtcap: devices and filter presets.
#
# [[device]]
# name = "home"
# host = "192.168.88.1"
# user = "admin"
# port = 8729                  # optional, the verified API-SSL port
# ca_file = "/path/to/router-ca.pem"  # optional, for a private CA
# stream_to = "192.168.88.10"  # optional: this computer's address as the router reaches it
# source = "192.168.88.1"      # optional: the address the stream comes from, if not `host`
#
# Your own presets go next to the built-in ones (`mtcap presets`); the same name replaces a built-in.
#
# [[preset]]
# name = "printer"
# about = "everything to and from the printer"
# display = "ip.addr == 192.168.88.50"
# router = { filter-ip-address = "192.168.88.50/32" }

# Names shown instead of addresses in the terminal view. DHCP leases are read from the
# router; this is for hosts with static addresses.
#
# [hosts]
# "192.168.88.2" = "nas"
"#;

/// The built-in presets capture a little more than their name says: the DNS lookup before a web
/// request, the ICMP error behind a stalled TCP connection. That is where the cause usually is.
/// RouterOS can only widen a filter within one property, which decides what can ride along.
pub(crate) fn builtin() -> Vec<Preset> {
    let preset = |name: &str, about: &str, display: &str, router: &[(&str, &str)]| Preset {
        name: name.into(),
        about: about.into(),
        display: display.into(),
        router: router
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    };
    let unreachable = "icmp.type == 3 || icmp.type == 11";
    vec![
        preset("all", "everything the router forwards", "", &[]),
        preset("dns", "DNS queries and answers", "dns", &[("filter-port", "53")]),
        preset("dns-errors", "failed DNS lookups", "dns.flags.rcode != 0", &[("filter-port", "53")]),
        preset("dhcp", "DHCP leases", "dhcp", &[("filter-port", "67,68")]),
        preset("arp", "ARP", "arp", &[("filter-mac-protocol", "arp")]),
        preset("icmp", "ping and ICMP errors", "icmp || icmpv6", &[("filter-ip-protocol", "icmp,icmpv6")]),
        preset("web", "HTTP requests, TLS handshakes and the DNS before them",
               "http.request || tls.handshake.type == 1 || tls.alert_message || dns || tcp.flags.reset == 1",
               &[("filter-port", "80,443,8080,53")]),
        preset("tcp-problems", "retransmissions, resets, zero windows and ICMP errors",
               &format!("tcp.analysis.retransmission || tcp.analysis.fast_retransmission || tcp.analysis.zero_window || tcp.flags.reset == 1 || {unreachable}"),
               &[("filter-ip-protocol", "tcp,icmp")]),
        preset("syn", "new TCP connections and refusals",
               &format!("(tcp.flags.syn == 1 && tcp.flags.ack == 0) || tcp.flags.reset == 1 || {unreachable}"),
               &[("filter-ip-protocol", "tcp,icmp")]),
        preset("tcp", "all TCP", "tcp", &[("filter-ip-protocol", "tcp")]),
        preset("udp", "all UDP", "udp", &[("filter-ip-protocol", "udp")]),
        preset("bgp", "BGP sessions", "bgp || tcp.flags.reset == 1", &[("filter-port", "179")]),
        preset("ospf", "OSPF", "ospf", &[("filter-ip-protocol", "ospf")]),
        preset("tunnels", "WireGuard and IPsec key exchange", "wg || isakmp || udpencap",
               &[("filter-port", "500,4500,51820,13231")]),
        preset("gre-esp", "GRE and IPsec ESP", "gre || esp", &[("filter-ip-protocol", "gre,ipsec-esp")]),
        preset("broadcast", "broadcast and multicast noise", "eth.dst.ig == 1", &[]),
    ]
}

pub fn dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    home.join(".config").join("mtcap")
}

pub fn path() -> PathBuf {
    dir().join("config.toml")
}

pub fn validate_device_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\'])
        || name.chars().any(char::is_control)
    {
        return Err(
            "invalid device name: use a single filename without separators or control characters"
                .into(),
        );
    }
    Ok(())
}

struct ConfigWriter {
    target: PathBuf,
    directory: fs::File,
}

impl ConfigWriter {
    fn lock(path: &Path) -> io::Result<Self> {
        let parent = path.parent().expect("config path has a parent");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        // Follow an existing config symlink before choosing the rename target and lock.
        let target = match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_symlink() => fs::canonicalize(path)?,
            Ok(_) => path.to_owned(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => path.to_owned(),
            Err(e) => return Err(e),
        };
        // The directory inode remains stable as config.toml is replaced.
        let parent = target
            .parent()
            .ok_or_else(|| io::Error::other("expected a config file"))?;
        let directory = fs::File::open(parent)?;
        crate::lock_exclusive(&directory, false)?;
        Ok(Self { target, directory })
    }

    fn read(&self, for_update: bool) -> io::Result<Option<String>> {
        match fs::OpenOptions::new()
            .read(true)
            .write(for_update)
            .open(&self.target)
        {
            Ok(file) => io::read_to_string(file).map(Some),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn write(&self, text: &str) -> io::Result<()> {
        let suffix = crate::token().map_err(io::Error::other)?;
        let temp = self.target.with_file_name(format!(".mtcap-{suffix}.tmp"));
        let mut file = crate::new_file(&temp)?;
        let result = file
            .write_all(text.as_bytes())
            .and_then(|_| file.sync_all())
            .and_then(|_| fs::rename(&temp, &self.target));
        if let Err(error) = result {
            let _ = fs::remove_file(temp);
            return Err(error);
        }
        self.directory.sync_all()
    }
}

impl Config {
    /// Loads the config, creating a commented template on first run. Built-in presets are merged in.
    pub fn load() -> Result<Config, String> {
        let path = path();
        let text = match fs::read_to_string(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Self::initialize(&path),
            result => result,
        }
        .map_err(|e| format!("cannot load {}: {e}", path.display()))?;
        let mut config = Self::parse(&text, &path)?;
        let mut presets = builtin();
        for own in std::mem::take(&mut config.presets) {
            match presets.iter_mut().find(|p| p.name == own.name) {
                Some(slot) => *slot = own,
                None => presets.push(own),
            }
        }
        config.presets = presets;
        Ok(config)
    }

    fn initialize(path: &Path) -> io::Result<String> {
        let writer = ConfigWriter::lock(path)?;
        if let Some(existing) = writer.read(false)? {
            return Ok(existing);
        }
        writer.write(TEMPLATE)?;
        Ok(TEMPLATE.to_owned())
    }

    fn parse(text: &str, path: &Path) -> Result<Self, String> {
        let config: Self = toml::from_str(text).map_err(|e| format!("{}: {e}", path.display()))?;
        for device in &config.devices {
            validate_device_name(&device.name).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        Ok(config)
    }

    pub fn device(&self, name: &str) -> Option<&Device> {
        self.devices.iter().find(|d| d.name == name)
    }

    pub fn preset(&self, name: &str) -> Option<&Preset> {
        self.presets.iter().find(|p| p.name == name)
    }
}

/// Appends a device to the config file.
pub fn add_device(name: &str, host: &str, user: &str, port: u16) -> Result<(), String> {
    validate_device_name(name)?;
    let path = path();
    let failure = |e: io::Error| format!("cannot update {}: {e}", path.display());
    let writer = ConfigWriter::lock(&path).map_err(failure)?;
    let mut text = writer
        .read(true)
        .map_err(failure)?
        .unwrap_or_else(|| TEMPLATE.to_owned());
    if Config::parse(&text, &path)?.device(name).is_some() {
        return Err(format!(
            "device {name} already exists in {}",
            path.display()
        ));
    }
    let quoted = |s: &str| toml::Value::String(s.to_string()).to_string();
    let mut block = format!(
        "\n[[device]]\nname = {}\nhost = {}\nuser = {}\n",
        quoted(name),
        quoted(host),
        quoted(user)
    );
    if port != default_port() {
        block.push_str(&format!("port = {port}\n"));
    }
    text.push_str(&block);
    writer.write(&text).map_err(failure)
}

/// Edit just the chosen table under the same lock used by add_device.
pub fn edit_device(old: &Device, replacement: Option<&Device>) -> Result<(), String> {
    let _lease = crate::session::device_lock(&old.name)?;
    if crate::session::state_file(&old.name)
        .try_exists()
        .map_err(|e| e.to_string())?
    {
        return Err("pending capture recovery".into());
    }
    let path = path();
    let w = ConfigWriter::lock(&path).map_err(|e| e.to_string())?;
    let text = w
        .read(true)
        .map_err(|e| e.to_string())?
        .ok_or("config missing")?;
    let cfg = Config::parse(&text, &path)?;
    let idx = cfg
        .devices
        .iter()
        .position(|d| d == old)
        .ok_or("profile changed; reload first")?;
    let mut doc = text
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| e.to_string())?;
    let tables = doc
        .get_mut("device")
        .and_then(|v| v.as_array_of_tables_mut())
        .ok_or("edit requires [[device]] tables")?;
    if let Some(d) = replacement {
        let t = tables.get_mut(idx).ok_or("missing profile")?;
        for (k, v) in [
            ("host", toml_edit::value(&d.host)),
            ("user", toml_edit::value(&d.user)),
            ("port", toml_edit::value(d.port as i64)),
        ] {
            let mut v = v;
            if let (Some(prev), Some(new)) = (t.get(k).and_then(|x| x.as_value()), v.as_value_mut())
            {
                *new.decor_mut() = prev.decor().clone()
            }
            t[k] = v;
        }
    } else {
        tables.remove(idx)
    }
    let data = doc.to_string();
    Config::parse(&data, &path)?;
    w.write(&data).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_is_valid_and_empty() {
        let config: Config = toml::from_str(TEMPLATE).unwrap();
        assert!(config.devices.is_empty() && config.presets.is_empty());
    }

    #[test]
    fn parses_devices_and_presets() {
        let text = r#"
            [[device]]
            name = "home"
            host = "192.0.2.1"
            user = "admin"
            [[device]]
            name = "lab"
            host = "lab.example.net"
            user = "capture"
            port = 18728
            source = "192.0.2.9"
            [[preset]]
            name = "printer"
            display = "ip.addr == 192.0.2.50"
            router = { filter-ip-address = "192.0.2.50/32" }
        "#;
        let config: Config = toml::from_str(text).unwrap();
        assert_eq!(config.devices[0].port, 8729);
        assert_eq!(config.devices[1].port, 18728);
        assert_eq!(
            config.presets[0].router["filter-ip-address"],
            "192.0.2.50/32"
        );
    }

    #[test]
    fn builtin_names_are_unique() {
        let mut names: Vec<String> = builtin().into_iter().map(|p| p.name).collect();
        let total = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), total);
    }
}
