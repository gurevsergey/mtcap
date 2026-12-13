mod actions;
mod app;
mod decoder;
mod devices;
mod packets;
mod render;
mod screens;
mod sessions;
mod settings;
mod terminal;

use app::App;
use std::path::PathBuf;

pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}') {
                ' '
            } else {
                c
            }
        })
        .collect()
}

pub fn run(args: &[String]) -> Result<(), String> {
    if args.first().is_some_and(|a| a == "--read") {
        return screens::worker(&args[1..]);
    }
    if args == ["--record-worker"] {
        return sessions::worker();
    }
    let (demo, file, name) = match args {
        [] => (false, None, None),
        [a] if a == "--legacy" => return crate::library::tui(),
        [a] if a == "--demo" => (true, None, None),
        [a] if !a.starts_with('-') => (false, None, Some(a.as_str())),
        [a, path] if a == "--pcap" && std::path::Path::new(path).is_file() => {
            (false, Some(PathBuf::from(path)), None)
        }
        _ => return Err("usage: mtcap tui [device | --pcap FILE | --demo | --legacy]".into()),
    };
    let mut app = App::new(demo, file, name)?;
    let result = terminal::run(&mut app);
    app.shutdown();
    result.map_err(|e| e.to_string())?;
    app.save()
}
#[cfg(test)]
mod tests;
