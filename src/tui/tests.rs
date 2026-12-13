use super::{
    app::*,
    decoder::{Packet, Viewer, FIELDS},
    render,
    settings::Settings,
};
use crossterm::event::{KeyCode::*, KeyEvent, KeyModifiers as M};
use ratatui::{backend::TestBackend, Terminal};
use std::{
    io::Write,
    time::{Duration, Instant},
};

fn key(a: &mut App, c: char) {
    a.key(KeyEvent::new(Char(c), M::NONE))
}
fn fixture() -> App {
    let mut a = App::new(true, None, None).unwrap();
    a.active().viewer = Viewer::default();
    a
}
fn text(a: &mut App, w: u16, h: u16) -> Vec<String> {
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    t.draw(|f| render::draw(f, a)).unwrap();
    let b = t.backend().buffer();
    (0..h)
        .map(|y| {
            (0..w)
                .map(|x| b[(x, y)].symbol())
                .collect::<String>()
                .trim_end()
                .to_owned()
        })
        .collect()
}
#[test]
fn snapshots() {
    let mut a = fixture();
    let screens = text(&mut a, 120, 40);
    assert_eq!(
        screens[0],
        " MTCAP DEMO Office  192.0.2.1  ● OK  RB5009  ROS 7.x  CPU 12% RAM 34%  3ms  up 8d"
    );
    assert_eq!(screens[1], " [1 Office]");
    assert_eq!(screens[3], " VIEW FILE  0 rows   all");
    assert!(screens.iter().any(|s| s.contains("Лаборатория")));
    a.command("stats").unwrap();
    let s = text(&mut a, 80, 24);
    assert!(s[5].contains("DASHBOARD"));
    assert!(s[7].contains("Interfaces running: 4 / 5"));
    a.palette();
    assert!(text(&mut a, 80, 24)
        .iter()
        .any(|s| s.contains("Switch router")));
}
#[test]
fn typing_does_not_trigger_shortcuts() {
    let mut a = fixture();
    key(&mut a, 'f');
    for c in "qc:sf".chars() {
        key(&mut a, c)
    }
    assert!(!a.quit);
    assert_eq!(a.dialog.as_ref().unwrap().value(), "qc:sf");
    a.key(KeyEvent::new(Esc, M::NONE));
    assert!(a.dialog.is_none());
    a.activate(3);
    assert!(a.ws().card.error);
    a.activate(1);
    assert!(!a.ws().card.error);
    a.command("use Branch-02").unwrap();
    a.key(KeyEvent::new(Char('w'), M::CONTROL));
    assert_eq!(a.current, 1);
}
#[test]
fn independent_viewports_and_pause() {
    let mut a = fixture();
    let w = a.active();
    w.viewer.filter = "dns".into();
    w.viewer.paused = true;
    w.viewer.bookmarks.insert(9);
    w.selected = "bridge".into();
    a.activate(2);
    assert!(!a.ws().viewer.paused);
    a.active().viewer.filter = "tcp".into();
    a.activate(0);
    assert!(a.ws().viewer.paused);
    assert_eq!(a.ws().viewer.filter, "dns");
    assert_eq!(a.ws().selected, "bridge");
    assert!(a.ws().viewer.bookmarks.contains(&9));
}
#[test]
fn settings_roundtrip_and_unicode() {
    let s = Settings::default();
    let text = toml::to_string(&s).unwrap();
    let restored: Settings = toml::from_str(&text).unwrap();
    assert_eq!(restored.width, s.width);
    assert_eq!(super::packets::fit("界йя", 3), "界й");
    assert_eq!(super::clean("Hi\x1b[2J\r\n"), "Hi [2J  ");
}
#[test]
fn queue_backpressure() {
    let path = super::decoder::demo_file().unwrap();
    let data = include_bytes!("../../docs/examples/lab.pcap");
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    for _ in 0..99 {
        f.write_all(&data[24..]).unwrap();
    }
    drop(f);
    let mut v = Viewer::default();
    v.begin(&path, String::new(), false).unwrap();
    let start = Instant::now();
    while v.rows.is_empty() {
        v.tick(&path, false, 100, false, false);
        std::thread::sleep(Duration::from_millis(5));
        assert!(start.elapsed() < Duration::from_secs(10))
    }
    v.paused = true;
    let old = v.count;
    std::thread::sleep(Duration::from_millis(150));
    v.tick(&path, false, 100, false, false);
    assert_eq!(old, v.count);
    v.paused = false;
    while v.pending.is_some() {
        v.tick(&path, false, 100, false, false);
        std::thread::sleep(Duration::from_millis(5));
        assert!(start.elapsed() < Duration::from_secs(10))
    }
    assert_eq!((v.count, v.rows.len(), v.evicted), (1300, 100, 1200));
    std::fs::remove_file(path).unwrap();
}
#[test]
fn filter_history_only_keeps_metadata() {
    assert!(super::settings::remember_filter("dns || tcp.port == 443"));
    assert!(!super::settings::remember_filter(
        "http.cookie contains \"abc\""
    ));
    assert!(!super::settings::remember_filter("tcp.payload == ab:01:02"));
}
fn make_line() -> String {
    let mut fields = vec![""; FIELDS.len()];
    for (i, s) in [
        (0, "1"),
        (1, "1.234"),
        (4, "192.0.2.1"),
        (5, "198.51.100.1"),
        (10, "50230"),
        (11, "443"),
        (14, "TCP"),
        (15, "64"),
        (16, "0x12"),
        (31, "SYN ACK"),
    ] {
        fields[i] = s
    }
    fields.join("\t")
}
#[test]
#[ignore = "manual throughput measurement; run with --release --ignored --nocapture"]
fn scale() {
    let mut a = fixture();
    for n in 6..1000 {
        let mut d = a.cfg.devices[0].clone();
        d.name = format!("branch-{n:04}");
        a.cfg.devices.push(d);
        a.spaces.push(Workspace::default())
    }
    a.sidebar();
    let st = Instant::now();
    for _ in 0..100 {
        assert_eq!(a.rank("br0999")[0], 999)
    }
    println!("100 searches / 1000 profiles: {:?}", st.elapsed());
    let line = make_line();
    let mut t = Terminal::new(TestBackend::new(160, 50)).unwrap();
    for limit in [10000, 100000] {
        let v = &mut a.active().viewer;
        *v = Viewer::default();
        let start = Instant::now();
        for n in 1..=limit {
            let mut p = Packet::parse(&line).unwrap();
            p.no = n;
            v.insert(p, limit)
        }
        let fill = start.elapsed();
        let st = Instant::now();
        for i in 0..100 {
            a.active().viewer.row = i * limit / 100;
            t.draw(|f| render::draw(f, &mut a)).unwrap();
        }
        println!(
            "{limit} rows fill {fill:?}, 100 TestBackend draws {:?}",
            st.elapsed()
        );
    }
    for pps in [1000, 10000] {
        let start = Instant::now();
        let mut delays = Vec::new();
        for i in 0..40 {
            for _ in 0..pps / 20 {
                a.active()
                    .viewer
                    .insert(Packet::parse(&line).unwrap(), 100000)
            }
            t.draw(|f| render::draw(f, &mut a)).unwrap();
            let deadline = start + Duration::from_millis((i + 1) * 50);
            delays.push(Instant::now().saturating_duration_since(deadline));
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
        }
        println!(
            "{pps} summaries/s: 40 x 50ms, worst overrun {:?}",
            delays.iter().max()
        );
    }
    let path = std::env::temp_dir().join(format!("mtcap-bench-{}.pcap", crate::token().unwrap()));
    let mut f = crate::new_file(&path).unwrap();
    let data = include_bytes!("../../docs/examples/lab.pcap");
    f.write_all(&data[..24]).unwrap();
    for _ in 0..10000 {
        f.write_all(&data[24..]).unwrap()
    }
    drop(f);
    let mut v = Viewer::default();
    let start = Instant::now();
    v.begin(&path, String::new(), false).unwrap();
    while v.pending.is_some() {
        v.tick(&path, false, 10000, false, false);
        std::thread::sleep(Duration::from_millis(2));
        assert!(start.elapsed() < Duration::from_secs(90))
    }
    std::fs::remove_file(path).unwrap();
    assert_eq!(v.count, 130000, "{}", v.error);
    assert_eq!(v.rows.len(), 10000);
    println!("TShark 130k, buffer 10k: {:?}", start.elapsed());
}
#[test]
fn reports_use_real_cli_schema() {
    let mut a = fixture();
    a.command("captures").unwrap();
    assert_eq!(a.ws().page.rows.len(), 1);
    assert!(a.command("routes").is_err());
    assert!(a.start(vec![]).is_err());
    assert!(a.command("use unknown").is_err());
    assert!(a.command("$(touch file)").is_err());
}
