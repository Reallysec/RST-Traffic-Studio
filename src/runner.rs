//! Two front-ends over the same `engine::run`: a plain colored-stderr runner
//! (default, script-friendly, used for --dry-run) and a ratatui TUI that shows
//! stage progress + MITRE tags live (`--tui`).

use crate::emit::Emitter;
use crate::engine::{self, Progress, RunOpts};
use crate::model::Scenario;
use crate::render::FormatPack;
use anyhow::Result;
use std::sync::mpsc;

// ── plain runner ────────────────────────────────────────────────────────────

const DIM: &str = "\x1b[2m";
const BOLD: &str = "\x1b[1m";
const CYAN: &str = "\x1b[36m";
const YELLOW: &str = "\x1b[33m";
const GREEN: &str = "\x1b[32m";
const RESET: &str = "\x1b[0m";

pub fn run_plain(
    sc: &Scenario,
    emitter: &mut dyn Emitter,
    pack: &dyn FormatPack,
    opts: &RunOpts,
) -> Result<u64> {
    let mode = if opts.dry_run { "DRY-RUN (nothing sent)" } else { "LIVE" };
    eprintln!("{BOLD}scenario:{RESET} {} — {mode}", sc.name);
    engine::run(sc, emitter, pack, opts, |p| match p {
        Progress::Stage {
            id, name, mitre, note, idx, total, ..
        } => {
            let tags = if mitre.is_empty() {
                String::new()
            } else {
                format!(" {YELLOW}[{}]{RESET}", mitre.join(", "))
            };
            eprintln!(
                "\n{CYAN}{BOLD}▶ stage {id} ({}/{}) {name}{RESET}{tags}",
                idx + 1,
                total
            );
            if !note.is_empty() {
                eprintln!("  {DIM}{}{RESET}", note.trim());
            }
        }
        Progress::Event { preview, emitted, .. } => {
            if opts.dry_run {
                println!("{preview}");
            } else {
                eprint!("\r  {GREEN}{emitted}{RESET} events sent");
            }
        }
    })
    .inspect(|n| {
        if !opts.dry_run {
            eprintln!("\r  {GREEN}{BOLD}{n} events sent{RESET}          ");
        }
    })
}

// ── TUI runner ────────────────────────────────────────────────────────────

enum Msg {
    Stage { idx: usize, note: String },
    Event { preview: String, emitted: u64 },
    Done { total: u64, err: Option<String> },
}

struct StageInfo {
    id: u32,
    name: String,
    mitre: Vec<String>,
}

pub fn run_tui(
    sc: &Scenario,
    emitter: &mut dyn Emitter,
    pack: &dyn FormatPack,
    opts: &RunOpts,
) -> Result<u64> {
    use crossterm::event::{self, Event, KeyCode, KeyEventKind};
    use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
    use crossterm::execute;
    use ratatui::prelude::*;
    use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
    use std::io::stdout;
    use std::time::Duration;

    let stages: Vec<StageInfo> = sc
        .stages
        .iter()
        .filter(|s| opts.stage.map_or(true, |w| s.id == w))
        .map(|s| StageInfo {
            id: s.id,
            name: s.name.clone(),
            mitre: s.mitre.clone(),
        })
        .collect();

    let (tx, rx) = mpsc::channel::<Msg>();
    let total_est = crate::scenario::estimate_events(sc);
    let title = sc.name.clone();

    enable_raw_mode()?;
    let mut out = stdout();
    execute!(out, EnterAlternateScreen)?;
    let mut term = Terminal::new(CrosstermBackend::new(out))?;

    let mut cur_idx = 0usize;
    let mut cur_note = String::new();
    let mut emitted = 0u64;
    let mut log: Vec<String> = Vec::new();
    let mut done: Option<Option<String>> = None;
    let mut final_total = 0u64;

    // Engine runs in a scoped thread; UI stays on the main thread.
    let result = std::thread::scope(|scope| -> Result<u64> {
        let tx2 = tx.clone();
        let engine_handle = scope.spawn(move || {
            let r = engine::run(sc, emitter, pack, opts, |p| match p {
                Progress::Stage { note, idx, .. } => {
                    let _ = tx2.send(Msg::Stage {
                        idx,
                        note: note.to_string(),
                    });
                }
                Progress::Event { preview, emitted, .. } => {
                    let _ = tx2.send(Msg::Event { preview, emitted });
                }
            });
            let (total, err) = match r {
                Ok(n) => (n, None),
                Err(e) => (0, Some(e.to_string())),
            };
            let _ = tx2.send(Msg::Done { total, err });
        });

        loop {
            // Drain engine messages.
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    Msg::Stage { idx, note, .. } => {
                        cur_idx = idx;
                        cur_note = note;
                    }
                    Msg::Event { preview, emitted: e } => {
                        emitted = e;
                        if !preview.is_empty() {
                            log.push(preview);
                            let len = log.len();
                            if len > 200 {
                                log.drain(0..len - 200);
                            }
                        }
                    }
                    Msg::Done { total, err } => {
                        final_total = total;
                        done = Some(err);
                    }
                }
            }

            term.draw(|f| {
                let area = f.area();
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Length(3), Constraint::Min(5), Constraint::Length(3)])
                    .split(area);

                let mode = if opts.dry_run { "DRY-RUN" } else { "LIVE" };
                let header = Paragraph::new(format!(
                    " RST Traffic Studio — {title}  [{mode}]  events: {emitted}/~{total_est}"
                ))
                .block(Block::default().borders(Borders::ALL))
                .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
                f.render_widget(header, chunks[0]);

                let body = Layout::default()
                    .direction(Direction::Horizontal)
                    .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
                    .split(chunks[1]);

                let items: Vec<ListItem> = stages
                    .iter()
                    .enumerate()
                    .map(|(i, s)| {
                        let marker = if done.is_some() {
                            "✓"
                        } else if i < cur_idx {
                            "✓"
                        } else if i == cur_idx {
                            "▶"
                        } else {
                            " "
                        };
                        let tags = if s.mitre.is_empty() {
                            String::new()
                        } else {
                            format!("  [{}]", s.mitre.join(", "))
                        };
                        let line = format!("{marker} {}. {}{}", s.id, s.name, tags);
                        let style = if i == cur_idx && done.is_none() {
                            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
                        } else if i < cur_idx || done.is_some() {
                            Style::default().fg(Color::Green)
                        } else {
                            Style::default().fg(Color::DarkGray)
                        };
                        ListItem::new(line).style(style)
                    })
                    .collect();
                let stage_list = List::new(items)
                    .block(Block::default().borders(Borders::ALL).title(" stages / MITRE "));
                f.render_widget(stage_list, body[0]);

                let visible = body[1].height.saturating_sub(2) as usize;
                let start = log.len().saturating_sub(visible);
                let tail = log[start..].join("\n");
                let logp = Paragraph::new(tail)
                    .block(Block::default().borders(Borders::ALL).title(" event stream "))
                    .wrap(Wrap { trim: false });
                f.render_widget(logp, body[1]);

                let footer_text = match &done {
                    Some(Some(err)) => format!(" ERROR: {err}   —   press q to quit"),
                    Some(None) => format!(" done — {final_total} events   —   press q to quit"),
                    None => format!(" {cur_note}   —   press q to abort"),
                };
                let footer = Paragraph::new(footer_text)
                    .block(Block::default().borders(Borders::ALL))
                    .style(Style::default().fg(Color::Gray));
                f.render_widget(footer, chunks[2]);
            })?;

            if event::poll(Duration::from_millis(80))? {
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
            // Auto-idle once done: keep drawing until the user quits.
            if engine_handle.is_finished() && done.is_some() && rx.try_recv().is_err() {
                // stay in loop so the final frame + footer remain until 'q'
            }
        }

        // Ensure the engine thread is joined (scope joins automatically at end).
        Ok(if done.is_some() { final_total } else { emitted })
    });

    disable_raw_mode()?;
    execute!(term.backend_mut(), LeaveAlternateScreen)?;
    term.show_cursor()?;
    result
}
