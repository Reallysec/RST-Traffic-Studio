//! Shared ratatui panel for `ot --tui`: polls the live [`super::OtSnapshot`] a
//! serving endpoint publishes each tick and shows every point/register's
//! current value, the tick count, and a recent-drift sparkline. Reused by all
//! four OT protocols — the endpoint only has to publish snapshots.
//!
//! Runs on a `spawn_blocking` thread (crossterm raw mode); returns when the
//! user presses `q`/Esc, which the caller uses to stop the endpoint.

use super::Shared;
use anyhow::Result;
use std::collections::{HashMap, VecDeque};
use std::time::Duration;

const SPARK: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
const HIST: usize = 48;

pub fn run(shared: Shared, title: &str, endpoint: &str) -> Result<()> {
    use crossterm::execute;
    use crossterm::terminal::{
        disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
    };
    use ratatui::prelude::*;
    use ratatui::widgets::{Block, Borders, Paragraph};
    use std::io::stdout;

    // Per-channel recent-value history, keyed by name (for the sparkline).
    let mut hist: HashMap<String, VecDeque<f64>> = HashMap::new();

    enable_raw_mode()?;
    let mut out = stdout();
    execute!(out, EnterAlternateScreen)?;
    let mut term = Terminal::new(CrosstermBackend::new(out))?;

    // Draw loop isolated so we always restore the terminal below.
    let res = (|| -> Result<()> {
        use crossterm::event::{self, Event, KeyCode, KeyEventKind};
        loop {
            let snap = shared.lock().unwrap().clone();
            for (name, val) in &snap.rows {
                let h = hist.entry(name.clone()).or_default();
                h.push_back(*val);
                if h.len() > HIST {
                    h.pop_front();
                }
            }

            let name_w = snap.rows.iter().map(|(n, _)| n.len()).max().unwrap_or(4).max(4);
            let mut body = String::new();
            for (name, val) in &snap.rows {
                let spark = hist.get(name).map(|h| sparkline(h)).unwrap_or_default();
                body.push_str(&format!("{name:<name_w$}  {val:>12.2}   {spark}\n"));
            }

            term.draw(|f| {
                let area = f.area();
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([
                        Constraint::Length(3),
                        Constraint::Min(3),
                        Constraint::Length(3),
                    ])
                    .split(area);

                let header = Paragraph::new(format!(
                    " RST Traffic Studio — OT {title}   {endpoint}   tick: {}",
                    snap.tick
                ))
                .block(Block::default().borders(Borders::ALL))
                .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
                f.render_widget(header, chunks[0]);

                let table = Paragraph::new(body.clone()).block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" live process state — value + recent drift "),
                );
                f.render_widget(table, chunks[1]);

                let footer = Paragraph::new(" press q to quit — dev/lab-only")
                    .block(Block::default().borders(Borders::ALL))
                    .style(Style::default().fg(Color::Gray));
                f.render_widget(footer, chunks[2]);
            })?;

            if event::poll(Duration::from_millis(200))? {
                if let Event::Key(k) = event::read()? {
                    // Windows reports Press and Release; act on Press only, or toggles fire twice.
                    if k.kind != KeyEventKind::Press {
                        continue;
                    }
                    if matches!(k.code, KeyCode::Char('q') | KeyCode::Esc) {
                        break;
                    }
                }
            }
        }
        Ok(())
    })();

    disable_raw_mode()?;
    execute!(term.backend_mut(), LeaveAlternateScreen)?;
    term.show_cursor()?;
    res
}

/// Map a value history to a min/max-normalised unicode sparkline.
fn sparkline(h: &VecDeque<f64>) -> String {
    let (mut lo, mut hi) = (f64::INFINITY, f64::NEG_INFINITY);
    for &v in h {
        lo = lo.min(v);
        hi = hi.max(v);
    }
    if !lo.is_finite() {
        return String::new();
    }
    let span = (hi - lo).max(1e-9);
    h.iter()
        .map(|&v| {
            let idx = (((v - lo) / span) * 7.0).round() as usize;
            SPARK[idx.min(7)]
        })
        .collect()
}
