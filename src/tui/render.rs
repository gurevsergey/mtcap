use super::{app::*, clean};
use ratatui::{
    layout::{Constraint::*, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, Paragraph},
    Frame,
};
pub fn draw(f: &mut Frame, a: &mut App) {
    let area = f.area();
    a.areas = [Rect::default(); 5];
    if area.width < 30 || area.height < 10 {
        f.render_widget(Paragraph::new("Resize terminal"), area);
        return;
    }
    let [head, tabs, cap, view, body, status, hint] = Layout::vertical([
        Length(1),
        Length(1),
        Length(1),
        Length(1),
        Min(4),
        Length(1),
        Length(1),
    ])
    .areas(area);
    let accent = if std::env::var_os("NO_COLOR").is_some() {
        Color::Reset
    } else {
        match a.opts.theme.as_str() {
            "light" => Color::Blue,
            "contrast" => Color::Yellow,
            "mono" => Color::Reset,
            _ => Color::Cyan,
        }
    };
    let title = Style::new().fg(accent).add_modifier(Modifier::BOLD);
    let w = a.ws();
    let host = a.cfg.devices.get(a.current).map_or("", |d| d.host.as_str());
    f.render_widget(
        Paragraph::new(clean(&format!(
            " MTCAP {} {}  {}  {}  {}",
            if a.demo { "DEMO" } else { "" },
            a.name(a.current),
            host,
            w.state(),
            w.card.summary
        )))
        .style(title),
        head,
    );
    use std::fmt::Write;
    let mut labels = String::new();
    let count = a.spaces.iter().filter(|s| s.capture.job.is_some()).count();
    if count > 0 {
        let _ = write!(labels, " REC {count} |");
    }
    let active = a.tabs.iter().position(|&t| t == a.current).unwrap_or(0);
    for (i, &j) in a
        .tabs
        .iter()
        .enumerate()
        .skip(active.saturating_sub((area.width as usize / 45).min(3)))
    {
        let sel = a.current == j;
        let _ = write!(
            labels,
            " {}{} {}{}{}",
            if sel { "[" } else { " " },
            i + 1,
            a.name(j).chars().take(16).collect::<String>(),
            if a.spaces[j].capture.job.is_some() {
                " REC"
            } else {
                ""
            },
            if sel { "]" } else { " " }
        );
    }
    f.render_widget(Paragraph::new(clean(&labels)), tabs);
    let v = &w.viewer;
    let capture = if w.capture.last.is_empty() {
        if let Some(p) = &w.file {
            if a.demo {
                "REPLAY  lab.pcap   Synthetic sample".into()
            } else {
                format!("FILE {}", p.display())
            }
        } else {
            format!(
                "READY @{}",
                if w.selected.is_empty() {
                    "all"
                } else {
                    &w.selected
                }
            )
        }
    } else {
        a.summary(&w.capture.last)
    };
    f.render_widget(Paragraph::new(clean(&format!(" CAP  {capture}"))), cap);
    let filter = if !v.error.is_empty() {
        format!("ERROR {} | active {}", v.error, v.filter)
    } else {
        format!(
            "{} {}",
            if v.validation.is_some() {
                "checking"
            } else if v.pending.is_some() {
                "..."
            } else {
                ""
            },
            if v.filter.is_empty() {
                "all"
            } else {
                &v.filter
            }
        )
    };
    f.render_widget(
        Paragraph::new(clean(&format!(
            " VIEW {}  {} rows  {}",
            if v.paused {
                "HOLD"
            } else if w.capture.job.is_some() {
                "LIVE"
            } else {
                "FILE"
            },
            v.count,
            filter
        )))
        .style(title),
        view,
    );
    if a.zoom || area.width < 100 {
        a.areas[a.focus as usize] = body
    } else {
        let [side, work] = Layout::horizontal([
            Length(if a.opts.sidebar || (a.focus as usize) < 2 {
                a.opts.width
            } else {
                0
            }),
            Min(1),
        ])
        .areas(body);
        [a.areas[0], a.areas[1]] = Layout::vertical([Percentage(56), Min(1)]).areas(side);
        let mut layout = a.opts.layout.max(if a.focus == Panel::Hex {
            2
        } else {
            u8::from(a.focus == Panel::Details)
        });
        if !a.ws().page.name.is_empty() && a.focus == Panel::Main {
            layout = 0;
        }
        let [main, low] = Layout::vertical([
            Min(3),
            Percentage(if layout == 0 { 0 } else { a.opts.lower }),
        ])
        .areas(work);
        a.areas[2] = main;
        [a.areas[3], a.areas[4]] =
            Layout::horizontal([Min(1), Percentage(if layout == 2 { 48 } else { 0 })]).areas(low);
    }
    let page_name = a.ws().page.name.clone();
    for (i, name) in [
        "Routers",
        "Interfaces",
        if a.ws().page.name.is_empty() {
            "Packets"
        } else {
            page_name.as_str()
        },
        "Packet details",
        "HEX / ASCII",
    ]
    .iter()
    .enumerate()
    {
        let rect = a.areas[i];
        if rect.is_empty() {
            continue;
        }
        let active = i == a.focus as usize;
        let b = Block::default()
            .borders(Borders::ALL)
            .title(format!(
                " {} {} {} ",
                i + 1,
                name,
                if active { "*" } else { "" }
            ))
            .border_style(if active { title } else { Style::default() });
        let inner = b.inner(rect);
        f.render_widget(b, rect);
        panel(f, a, inner, i, title);
    }
    f.render_widget(
        Paragraph::new(clean(&if a.ws().capture.job.is_some() {
            a.ws().capture.status()
        } else if a.ws().capture.result.starts_with("Capture failed") {
            a.ws().capture.result.clone()
        } else {
            a.message.clone()
        }))
        .style(title),
        status,
    );
    f.render_widget(
        Paragraph::new(match a.focus {
            Panel::Routers => {
                " / Search  Enter Open/fold  * Star  a Add  e Edit  D Copy  d Delete  R Sort"
            }
            Panel::Interfaces => " Enter Select   r Refresh   Tab Next   z Zoom",
            Panel::Details => {
                " Enter Expand/collapse  F Include  x Exclude  y Copy  5 HEX  z Zoom  Esc Packets"
            }
            Panel::Hex => " j/k Scroll  4 Fields  z Zoom  Esc Packets",
            Panel::Main if a.ws().page.name == "captures" => {
                " / Search  Enter Open  R Report  w Wireshark  e Export JSON  Esc Back"
            }
            Panel::Main if !a.ws().page.name.is_empty() => {
                " j/k Rows  h/l Scroll  r Refresh   : Commands   Esc Packets"
            }
            _ => " ^P Routers  c Capture  s Stop  f Filter  Space Hold  a Actions  v HEX  : Cmd  ?",
        }),
        hint,
    );
    if let Some(d) = a.dialog.as_ref() {
        popup(f, d, title, a)
    }
}
pub fn window(pos: usize, h: usize, len: usize) -> usize {
    pos.saturating_sub(h / 2).min(len.saturating_sub(h))
}
pub fn panel(f: &mut Frame, a: &mut App, r: Rect, i: usize, title: Style) {
    if i == 2 && !a.ws().page.name.is_empty() {
        return super::screens::render(f, a, r, title);
    }
    if i >= 2 {
        return super::packets::render(f, a, r, i, title);
    }
    let w = a.ws();
    let (pos, len) = match i {
        0 => (a.router, a.side.len()),
        1 => (w.interface, w.card.interfaces.len() + 1),
        _ => (0, 0),
    };
    let begin = window(pos, r.height as usize, len);
    a.offsets[i] = begin;
    for (y, j) in (begin..len).take(r.height as usize).enumerate() {
        let line = if i == 0 {
            match &a.side[j] {
                Entry::Group(g) => format!("{} {g}", if a.folded.contains(g) { "+" } else { "-" }),
                Entry::Device(n) => format!(
                    "{}{} {} {}",
                    if a.current == *n { ">" } else { " " },
                    if a.opts.favorites.iter().any(|v| v == a.name(*n)) {
                        "★"
                    } else {
                        " "
                    },
                    a.spaces[*n].state(),
                    a.name(*n)
                ),
            }
        } else if j == 0 {
            "* All interfaces".into()
        } else {
            let row = &a.ws().card.interfaces[j - 1];
            let n = super::devices::field(row, "name");
            format!(
                "{} {} {}",
                if n == a.ws().selected { ">" } else { " " },
                if super::devices::field(row, "running") == "true" {
                    "up"
                } else {
                    "--"
                },
                n
            )
        };
        let tone = if i == 0 && title.fg != Some(Color::Reset) {
            if line.contains("◆ REC") {
                Color::Cyan
            } else if line.contains("× ERR") {
                Color::Red
            } else if line.contains("WAIT") || line.contains('★') {
                Color::Yellow
            } else if line.contains("● OK") {
                Color::Green
            } else {
                Color::Gray
            }
        } else {
            Color::Reset
        };
        let style = if j == pos {
            title.add_modifier(Modifier::REVERSED)
        } else {
            Style::new().fg(tone)
        };
        f.render_widget(
            Paragraph::new(clean(&line)).style(style),
            Rect::new(r.x, r.y + y as u16, r.width, 1),
        )
    }
}
fn popup(f: &mut Frame, d: &Dialog, title: Style, app: &App) {
    use ratatui::widgets::Clear;
    let a = f.area();
    let w = a.width.saturating_sub(4).min(90);
    let h = (d.inputs.len() + d.list.len().min(12) + 4).min(a.height as usize) as u16;
    let area = Rect::new((a.width - w) / 2, (a.height - h) / 2, w, h);
    f.render_widget(Clear, area);
    let block = Block::bordered().title(clean(&d.title)).border_style(title);
    let r = block.inner(area);
    f.render_widget(block, area);
    let line = |y: usize| Rect::new(r.x, r.y + y as u16, r.width, 1);
    let limit = r.height.saturating_sub(1) as usize;
    for (i, v) in d.inputs.iter().take(limit).enumerate() {
        let prefix = format!(" {:<10} ", d.labels[i]);
        let width = (r.width as usize).saturating_sub(prefix.len() + 1);
        let scroll = v.visual_scroll(width);
        f.render_widget(
            Paragraph::new(prefix.clone()).style(if i == d.field {
                title
            } else {
                Style::default()
            }),
            line(i),
        );
        if width > 0 {
            let mut cell = line(i);
            cell.x += prefix.len() as u16;
            cell.width = width as u16;
            f.render_widget(
                Paragraph::new(clean(v.value())).scroll((0, scroll as u16)),
                cell,
            );
            if i == d.field && d.mode != Mode::Help {
                f.set_cursor_position((
                    cell.x + v.visual_cursor().saturating_sub(scroll).min(width) as u16,
                    cell.y,
                ))
            }
        }
    }
    let count = limit.saturating_sub(d.inputs.len());
    let from = window(d.choice, count, d.list.len());
    for (j, s) in d.list.iter().enumerate().skip(from).take(count) {
        let st = if j == d.choice {
            title.add_modifier(Modifier::REVERSED)
        } else {
            Style::default()
        };
        let line_text = if d.mode == Mode::Switch && !d.value().is_empty() {
            use nucleo_matcher::{
                pattern::{CaseMatching, Normalization, Pattern},
                Matcher, Utf32Str,
            };
            use ratatui::text::{Line, Span};
            let mut idx = Vec::new();
            let mut buf = vec![];
            Pattern::parse(d.value(), CaseMatching::Ignore, Normalization::Smart).indices(
                Utf32Str::new(s, &mut buf),
                &mut Matcher::default(),
                &mut idx,
            );
            Line::from(
                clean(s)
                    .chars()
                    .enumerate()
                    .map(|(i, c)| {
                        Span::styled(
                            c.to_string(),
                            if idx.contains(&(i as u32)) {
                                title.add_modifier(Modifier::UNDERLINED)
                            } else {
                                Style::default()
                            },
                        )
                    })
                    .collect::<Vec<_>>(),
            )
        } else {
            ratatui::text::Line::from(clean(s))
        };
        f.render_widget(
            Paragraph::new(line_text).style(st),
            line(d.inputs.len() + j - from),
        )
    }
    if r.height > 0 {
        f.render_widget(
            Paragraph::new(if d.error.is_empty() {
                match d.mode {
                    Mode::Capture => {
                        let vals = d
                            .inputs
                            .iter()
                            .map(|v| v.value().to_owned())
                            .collect::<Vec<_>>();
                        clean(&format!(" Enter START   {}", app.summary(&vals)))
                    }
                    Mode::Help => " Esc close".into(),
                    Mode::Switch | Mode::Sessions | Mode::Packet => {
                        " Up/Down select    Enter open    Esc cancel".into()
                    }
                    _ => " Esc cancel   Tab next   Enter confirm".into(),
                }
            } else {
                clean(&d.error)
            })
            .style(title),
            line(limit),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layouts() {
        let mut a = App::new(true, None, None).unwrap();
        for (w, h) in [(80, 24), (120, 40), (160, 50), (200, 60), (16, 7)] {
            let mut t = ratatui::Terminal::new(ratatui::backend::TestBackend::new(w, h)).unwrap();
            t.draw(|f| draw(f, &mut a)).unwrap();
            assert!(a.areas.iter().all(|r| r.right() <= w && r.bottom() <= h));
        }
    }
}
