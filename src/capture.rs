//! Receiving the stream: dumpcap on the local interface -> outer Ethernet/IPv4/UDP -> TZSP -> inner frames.
//!
//! dumpcap sees packets before the host firewall does, so no firewall rule is needed, and it
//! works for members of the `wireshark` group without root. The price is doing IP reassembly
//! here: full-size frames wrapped in TZSP do not fit the MTU and arrive fragmented.

use std::collections::HashMap;
use std::io::{BufReader, Read, Write};
use std::net::Ipv4Addr;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const TZSP_PORT: u16 = 37008;

pub struct Frame {
    pub sec: u32,
    pub usec: u32,
    pub data: Vec<u8>,
    /// Length on the wire; larger than `data` when the router sends headers only.
    pub orig: u32,
}

impl Frame {
    pub fn new(sec: u32, usec: u32, data: Vec<u8>) -> Frame {
        let orig = wire_len(&data);
        Frame {
            sec,
            usec,
            data,
            orig,
        }
    }
}

/// The length the frame had on the wire, from its IP header; headers-only captures cut the rest off.
pub fn wire_len(frame: &[u8]) -> u32 {
    let captured = frame.len();
    let full = (|| {
        let mut at = 12;
        while matches!(be16(frame, at)?, 0x8100 | 0x88A8) {
            at += 4;
        }
        match be16(frame, at)? {
            0x0800 => Some(at + 2 + be16(frame, at + 4)?),
            0x86DD => Some(at + 2 + 40 + be16(frame, at + 6)?),
            _ => None,
        }
    })();
    full.filter(|n| *n > captured).unwrap_or(captured) as u32
}

struct Pieces {
    parts: Vec<(usize, Vec<u8>)>,
    bytes: usize,
    total: Option<usize>,
    born: Instant,
}

type FragmentKey = (u32, u32, u8, u16);
const MAX_DATAGRAMS: usize = 64;
const MAX_PARTS: usize = 128;
const MAX_FRAGMENT_BYTES: usize = 1024 * 1024;
const MAX_RECORD: usize = 262_144;
const TTL: Duration = Duration::from_secs(5);

#[derive(Default, Debug, Clone, serde::Serialize)]
pub struct Quality {
    pub accepted: u64,
    pub dropped: u64,
    pub invalid: u64,
    pub expired: u64,
    pub unfinished_datagrams: u64,
}

#[derive(Default)]
pub struct Reassembler {
    pending: HashMap<FragmentKey, Pieces>,
    pub quality: Quality,
    pub rate_exceeded: bool,
}

impl Reassembler {
    pub fn finish(&mut self, consumed: u64) -> Quality {
        self.expire();
        let mut quality = self.quality.clone();
        quality.unfinished_datagrams = self.pending.len() as u64;
        quality.dropped += quality.accepted.saturating_sub(consumed);
        quality
    }

    pub fn expire(&mut self) {
        let before = self.pending.len();
        self.pending.retain(|_, p| p.born.elapsed() < TTL);
        self.quality.expired += (before - self.pending.len()) as u64;
    }

    fn invalid(&mut self) -> Option<Vec<u8>> {
        self.quality.invalid += 1;
        None
    }

    fn add(&mut self, key: FragmentKey, offset: usize, more: bool, data: &[u8]) -> Option<Vec<u8>> {
        self.expire();
        let end = offset + data.len();
        if data.is_empty() || end > 65_515 || (more && data.len() % 8 != 0) {
            self.pending.remove(&key);
            return self.invalid();
        }
        if self.pending.len() >= MAX_DATAGRAMS && !self.pending.contains_key(&key) {
            self.quality.dropped += 1;
            return None;
        }
        let buffered: usize = self.pending.values().map(|p| p.bytes).sum();
        if buffered + data.len() > MAX_FRAGMENT_BYTES {
            self.pending.remove(&key);
            self.quality.dropped += 1;
            return None;
        }
        let entry = self.pending.entry(key).or_insert_with(|| Pieces {
            parts: Vec::new(),
            bytes: 0,
            total: None,
            born: Instant::now(),
        });
        if entry.total.is_some_and(|last| end > last || !more)
            || entry.parts.iter().any(|(start, bytes)| {
                let previous_end = start + bytes.len();
                (offset < previous_end && *start < end) || (!more && previous_end > end)
            })
        {
            self.pending.remove(&key);
            return self.invalid();
        }
        if entry.parts.len() >= MAX_PARTS {
            self.pending.remove(&key);
            self.quality.dropped += 1;
            return None;
        }
        entry.bytes += data.len();
        entry.parts.push((offset, data.to_vec()));
        if !more {
            entry.total = Some(end);
        }
        let total = entry.total?;
        if entry.bytes != total {
            return None;
        }
        let mut pieces = self.pending.remove(&key)?;
        pieces.parts.sort_by_key(|(start, _)| *start);
        Some(
            pieces
                .parts
                .into_iter()
                .flat_map(|(_, data)| data)
                .collect(),
        )
    }
}

fn be16(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes([
        *b.get(at)?,
        *b.get(at + 1)?,
    ])))
}

/// The UDP payload addressed to the TZSP port, if this Ethernet frame completes one.
pub fn outer_payload(frame: &[u8], reassembler: &mut Reassembler) -> Option<Vec<u8>> {
    let mut at = 12;
    loop {
        match be16(frame, at) {
            Some(0x8100 | 0x88A8) => at += 4,
            Some(0x0800) => break,
            Some(_) => return None,
            None => return reassembler.invalid(),
        }
    }
    let ip = &frame[at + 2..];
    if ip.len() < 20 {
        return reassembler.invalid();
    }
    let header = usize::from(ip[0] & 0x0F) * 4;
    let total = be16(ip, 2)?;
    if ip[0] >> 4 != 4 || header < 20 || total < header {
        return reassembler.invalid();
    }
    if ip[9] != 17 {
        return None;
    }
    if total > ip.len() {
        return reassembler.invalid();
    }
    let payload = ip.get(header..total)?;
    let id = be16(ip, 4)? as u16;
    let flags = be16(ip, 6)?;
    let (more, offset) = (flags & 0x2000 != 0, (flags & 0x1FFF) * 8);
    let source = u32::from_be_bytes(ip.get(12..16)?.try_into().ok()?);
    let datagram = if more || offset > 0 {
        reassembler.add(
            (
                source,
                u32::from_be_bytes(ip[16..20].try_into().ok()?),
                ip[9],
                id,
            ),
            offset,
            more,
            payload,
        )?
    } else {
        payload.to_vec()
    };
    if datagram.len() < 8 {
        return reassembler.invalid();
    }
    if be16(&datagram, 2)? != usize::from(TZSP_PORT) {
        return None;
    }
    let len = be16(&datagram, 4)?;
    if len != datagram.len() || len < 8 {
        return reassembler.invalid();
    }
    Some(datagram[8..len].to_vec())
}

/// The Ethernet frame inside a TZSP packet.
pub fn tzsp_inner(packet: &[u8]) -> Option<&[u8]> {
    if *packet.first()? != 1 || *packet.get(1)? != 0 || be16(packet, 2)? != 1 {
        return None; // not TZSP v1 carrying Ethernet
    }
    let mut at = 4;
    loop {
        match *packet.get(at)? {
            0 => at += 1,                                                       // padding
            1 => return packet.get(at + 1..).filter(|inner| !inner.is_empty()), // end of tagged fields
            _ => at += 2 + usize::from(*packet.get(at + 1)?),
        }
    }
}

/// The interface the router's packets arrive on.
pub fn interface_for(router: Ipv4Addr) -> Result<String, String> {
    let out = Command::new("ip")
        .args(["-o", "route", "get", &router.to_string()])
        .output()
        .map_err(|e| format!("cannot run ip: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut words = text.split_whitespace();
    words.find(|w| *w == "dev");
    words
        .next()
        .map(String::from)
        .ok_or_else(|| format!("no route to {router}"))
}

pub struct Receiver {
    pub child: Child,
    pub fragments: Arc<Mutex<Reassembler>>,
    pub worker: std::thread::JoinHandle<()>,
    /// What dumpcap said on stderr, for error reports.
    pub log: Arc<Mutex<String>>,
}

/// Starts dumpcap and a thread that turns its output into inner frames on `tx`.
pub fn spawn(
    interface: &str,
    source: Ipv4Addr,
    tx: SyncSender<Frame>,
    max_rate: u64,
) -> Result<Receiver, String> {
    // the first fragment has the UDP header; the following ones match by their fragment offset
    let filter =
        format!("src host {source} and (udp dst port {TZSP_PORT} or (ip[6:2] & 0x1fff != 0))");
    let mut child = Command::new("dumpcap")
        .args(["-q", "-P", "-i", interface, "-f", &filter, "-w", "-"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run dumpcap: {e} (install wireshark-cli)"))?;
    let log = Arc::new(Mutex::new(String::new()));
    if let Some(mut stderr) = child.stderr.take() {
        let log = log.clone();
        std::thread::spawn(move || {
            let mut prefix = Vec::new();
            let _ = stderr.by_ref().take(16384).read_to_end(&mut prefix);
            *log.lock().unwrap() = String::from_utf8_lossy(&prefix).into_owned();
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        });
    }
    let stdout = child.stdout.take().ok_or("dumpcap has no stdout")?;
    let fragments = Arc::new(Mutex::new(Reassembler::default()));
    let shared = fragments.clone();
    let worker = std::thread::spawn(move || {
        pump(BufReader::new(stdout), &tx, &shared, max_rate);
    });
    Ok(Receiver {
        child,
        log,
        fragments,
        worker,
    })
}

/// Reads a classic pcap stream of the outer packets; sends the inner frames.
fn pump(mut input: impl Read, tx: &SyncSender<Frame>, state: &Mutex<Reassembler>, max_rate: u64) {
    let bad = || {
        state.lock().unwrap().quality.invalid += 1;
    };
    let mut header = [0u8; 24];
    if input.read_exact(&mut header).is_err() {
        bad();
        return;
    }
    let field = |buf: &[u8], i: usize| u32::from_le_bytes(buf[i..i + 4].try_into().unwrap());
    let nanos = match field(&header, 0) {
        0xa1b2_c3d4 => false,
        0xa1b2_3c4d => true,
        _ => {
            bad();
            return;
        }
    };
    let snap = field(&header, 16) as usize;
    if field(&header, 20) != 1 || snap == 0 {
        bad();
        return;
    }
    let mut window = Instant::now();
    let mut received = 0u64;
    loop {
        let mut record = [0u8; 16];
        match input.read(&mut record[..1]) {
            Ok(0) => return,
            Ok(_) => {}
            Err(_) => {
                bad();
                return;
            }
        }
        if input.read_exact(&mut record[1..]).is_err() {
            bad();
            return;
        }
        let len = field(&record, 8) as usize;
        if len > snap.min(MAX_RECORD) || len > field(&record, 12) as usize {
            bad();
            return;
        }
        if window.elapsed() >= Duration::from_secs(1) {
            window = Instant::now();
            received = 0;
        }
        received += u64::from(field(&record, 12));
        if received > max_rate {
            let mut r = state.lock().unwrap();
            r.rate_exceeded = true;
            r.quality.dropped += 1;
            return;
        }
        let mut packet = vec![0; len];
        if input.read_exact(&mut packet).is_err() {
            bad();
            return;
        }
        let mut state = state.lock().unwrap();
        let subsec = field(&record, 4);
        if subsec >= if nanos { 1_000_000_000 } else { 1_000_000 } {
            state.quality.invalid += 1;
            continue;
        }
        let Some(payload) = outer_payload(&packet, &mut state) else {
            continue;
        };
        let Some(inner) = tzsp_inner(&payload) else {
            state.quality.invalid += 1;
            continue;
        };
        let frame = Frame::new(
            field(&record, 0),
            if nanos { subsec / 1000 } else { subsec },
            inner.to_vec(),
        );
        match tx.try_send(frame) {
            Ok(()) => state.quality.accepted += 1,
            Err(TrySendError::Full(_)) => state.quality.dropped += 1,
            Err(TrySendError::Disconnected(_)) => return,
        }
    }
}

pub fn pcap_header() -> Vec<u8> {
    let mut h = Vec::with_capacity(24);
    h.extend(0xa1b2_c3d4u32.to_le_bytes());
    h.extend(2u16.to_le_bytes());
    h.extend(4u16.to_le_bytes());
    h.extend([0u8; 8]);
    h.extend(262_144u32.to_le_bytes());
    h.extend(1u32.to_le_bytes()); // Ethernet
    h
}

pub fn write_frame(out: &mut impl Write, frame: &Frame) -> std::io::Result<()> {
    let mut record = Vec::with_capacity(16 + frame.data.len());
    for field in [frame.sec, frame.usec, frame.data.len() as u32, frame.orig] {
        record.extend(field.to_le_bytes());
    }
    record.extend(&frame.data);
    out.write_all(&record)?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::sync_channel;

    /// Ethernet + IPv4 header in front of `payload`.
    fn ip_packet(id: u16, flags_offset: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 12];
        p.extend([0x08, 0x00]);
        let total = (20 + payload.len()) as u16;
        p.extend([0x45, 0]);
        p.extend(total.to_be_bytes());
        p.extend(id.to_be_bytes());
        p.extend(flags_offset.to_be_bytes());
        p.extend([64, 17, 0, 0]);
        p.extend([192, 0, 2, 1]);
        p.extend([192, 0, 2, 2]);
        p.extend(payload);
        p
    }

    fn udp_tzsp(inner: &[u8]) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend(40000u16.to_be_bytes());
        d.extend(TZSP_PORT.to_be_bytes());
        d.extend(((8 + 5 + inner.len()) as u16).to_be_bytes());
        d.extend([0, 0]);
        d.extend([1, 0, 0, 1, 1]); // TZSP v1, received packet, Ethernet, end tag
        d.extend(inner);
        d
    }

    #[test]
    fn unwraps_a_whole_datagram() {
        let inner = b"inner ethernet frame";
        let payload = outer_payload(
            &ip_packet(7, 0, &udp_tzsp(inner)),
            &mut Reassembler::default(),
        )
        .unwrap();
        assert_eq!(tzsp_inner(&payload).unwrap(), inner);
    }

    #[test]
    fn skips_tagged_fields_and_padding() {
        let packet = [1, 0, 0, 1, 0, 10, 2, 0xAA, 0xBB, 0, 1, b'x', b'y'];
        assert_eq!(tzsp_inner(&packet).unwrap(), b"xy");
        assert!(tzsp_inner(&[2, 0, 0, 1, 1]).is_none());
        assert!(tzsp_inner(&[1, 0, 0, 1]).is_none());
    }

    #[test]
    fn reassembles_fragments_in_any_order() {
        let inner: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
        let datagram = udp_tzsp(&inner);
        let (a, rest) = datagram.split_at(1480);
        let (b, c) = rest.split_at(1480);
        let mut reassembler = Reassembler::default();
        // last, first, middle
        assert!(outer_payload(&ip_packet(9, (2960 / 8) as u16, c), &mut reassembler).is_none());
        assert!(outer_payload(&ip_packet(9, 0x2000, a), &mut reassembler).is_none());
        let payload = outer_payload(
            &ip_packet(9, 0x2000 | (1480 / 8) as u16, b),
            &mut reassembler,
        )
        .unwrap();
        assert_eq!(tzsp_inner(&payload).unwrap(), &inner[..]);
        assert!(reassembler.pending.is_empty());
    }

    #[test]
    fn wire_length_of_cut_frames() {
        let whole = ip_packet(1, 0, &[0u8; 100]);
        assert_eq!(wire_len(&whole), whole.len() as u32);
        assert_eq!(wire_len(&whole[..42]), whole.len() as u32); // headers only
        assert_eq!(wire_len(&[0u8; 10]), 10);
        let mut padded = ip_packet(1, 0, &[0u8; 8]);
        padded.extend([0u8; 18]); // Ethernet padding is not an underestimate
        assert_eq!(wire_len(&padded), padded.len() as u32);
    }

    #[test]
    fn ignores_other_traffic() {
        let mut other = udp_tzsp(b"x");
        other[2..4].copy_from_slice(&53u16.to_be_bytes());
        assert!(outer_payload(&ip_packet(1, 0, &other), &mut Reassembler::default()).is_none());
        assert!(outer_payload(&[0u8; 10], &mut Reassembler::default()).is_none());
    }

    #[test]
    fn rejects_overlap_and_limits_fragment_memory() {
        let mut r = Reassembler::default();
        for id in 0..1000 {
            r.add((1, 2, 17, id), 0, true, &[0; 8]);
        }
        assert_eq!(r.pending.len(), MAX_DATAGRAMS);
        assert!(r.quality.dropped > 0);
        r.add((1, 2, 17, 0), 0, true, &[0; 8]);
        assert_eq!(r.quality.invalid, 1);
        for p in r.pending.values_mut() {
            p.born -= TTL;
        }
        r.expire();
        assert_eq!(r.quality.expired, 63);
    }

    #[test]
    fn byte_budget_is_reusable_after_completion_and_expiry() {
        let mut r = Reassembler::default();
        let fragment = vec![0; 32768];
        let count = (MAX_FRAGMENT_BYTES / fragment.len()) as u16;
        for id in 0..count {
            assert!(r.add((1, 2, 17, id), 0, true, &fragment).is_none());
        }
        let extra = (1, 3, 17, 0);
        r.add(extra, 0, true, &[0; 8]);
        assert_eq!(r.quality.dropped, 1);
        assert!(!r.pending.contains_key(&extra));
        r.pending.get_mut(&(1, 2, 17, 0)).unwrap().born -= TTL;
        r.add(extra, 0, true, &[0; 8]);
        assert_eq!(r.add(extra, 8, false, &[1; 8]).unwrap().len(), 16);
        let snapshot = r.finish(0);
        assert_eq!(snapshot.expired, 1);
        assert_eq!(snapshot.unfinished_datagrams, u64::from(count - 1));
        assert_eq!(snapshot.dropped, 1);
    }

    #[test]
    fn final_quality_accounts_for_queued_frames_and_truncation() {
        let mut stream = pcap_header();
        let packet = ip_packet(1, 0, &udp_tzsp(b"frame"));
        for _ in 0..3 {
            write_frame(&mut stream, &Frame::new(1, 0, packet.clone())).unwrap();
        }
        let (tx, _rx) = sync_channel(2);
        let state = Mutex::new(Reassembler::default());
        pump(&stream[..], &tx, &state, u64::MAX);
        let q = state.lock().unwrap().finish(1);
        assert_eq!((q.accepted, q.dropped, q.invalid), (2, 2, 0));
        let mut r = Reassembler::default();
        assert!(outer_payload(&[0; 10], &mut r).is_none());
        assert!(outer_payload(&ip_packet(1, 0, &[0; 4]), &mut r).is_none());
        assert_eq!(r.quality.invalid, 2);
    }

    #[test]
    fn pumps_a_pcap_stream() {
        let mut stream = pcap_header();
        let packet = ip_packet(3, 0, &udp_tzsp(b"hello"));
        write_frame(&mut stream, &Frame::new(100, 5, packet)).unwrap();
        let (tx, rx) = sync_channel(2);
        pump(
            &stream[..],
            &tx,
            &Mutex::new(Reassembler::default()),
            u64::MAX,
        );
        let frame = rx.try_recv().unwrap();
        assert_eq!(
            (frame.sec, frame.usec, frame.data.as_slice()),
            (100, 5, &b"hello"[..])
        );
    }
}
