use super::{app::App, render};
use crossterm::{
    cursor::Show,
    event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyEventKind},
    execute,
    terminal::*,
};
use ratatui::{backend::CrosstermBackend, Terminal};
use std::{
    io::{self, IsTerminal},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
struct Restore;
impl Drop for Restore {
    fn drop(&mut self) {
        reset()
    }
}
fn reset() {
    let _ = execute!(
        io::stdout(),
        DisableMouseCapture,
        LeaveAlternateScreen,
        Show
    );
    let _ = disable_raw_mode();
}
pub fn run(app: &mut App) -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::other("tui needs a terminal (SSH: use -t)"));
    }
    let old = std::panic::take_hook();
    let main = std::thread::current().id();
    std::panic::set_hook(Box::new(move |info| {
        if std::thread::current().id() == main {
            reset();
            old(info)
        }
    }));
    enable_raw_mode()?;
    let _restore = Restore;
    execute!(io::stdout(), EnterAlternateScreen)?;
    if app.opts.mouse {
        execute!(io::stdout(), EnableMouseCapture)?
    }
    let mut term = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    let frame = Duration::from_millis(1000 / app.opts.fps as u64);
    let mut last = Instant::now() - frame;
    let mut dirty = true;
    while !app.quit && !crate::STOP.load(Ordering::SeqCst) {
        dirty |= app.tick();
        if dirty && last.elapsed() >= frame {
            term.draw(|f| render::draw(f, app))?;
            let v = &mut app.active().viewer;
            v.coalesced += v.count.saturating_sub(v.last_frame).saturating_sub(1);
            v.last_frame = v.count;
            last = Instant::now();
            dirty = false
        }
        let timeout = if dirty {
            frame.saturating_sub(last.elapsed())
        } else {
            Duration::from_millis(40)
        };
        if event::poll(timeout)? {
            match event::read()? {
                Event::Key(k) if k.kind != KeyEventKind::Release => app.key(k),
                Event::Mouse(m) if app.opts.mouse && m.kind != event::MouseEventKind::Moved => {
                    app.mouse(m)
                }
                Event::Resize(..) => {}
                _ => continue,
            }
            dirty = true
        }
    }
    Ok(())
}
