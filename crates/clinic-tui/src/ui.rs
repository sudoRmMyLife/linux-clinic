//! Rendering: header with penguin + score, findings list, detail pane,
//! fix-preview modal. One accent color (teal), generous spacing.

use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Clear, Gauge, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

use clinic_core::{sys, Finding, Safety, Severity};

use crate::app::{App, Mode, Row};

const PENGUIN: &str = "\
    .--.\n\
   |o_o |\n\
   |:_/ |\n\
  //   \\ \\\n\
 (|     | )\n\
/'\\_   _/`\\\n\
\\___)=(___/";

struct Palette {
    accent: Style,
    accent_bold: Style,
    dim: Style,
    bold: Style,
    header: Style,
    selected: Style,
}

impl Palette {
    fn new(color: bool) -> Palette {
        if color {
            let teal = Color::Rgb(45, 212, 191);
            Palette {
                accent: Style::default().fg(teal),
                accent_bold: Style::default().fg(teal).add_modifier(Modifier::BOLD),
                dim: Style::default().fg(Color::DarkGray),
                bold: Style::default().add_modifier(Modifier::BOLD),
                header: Style::default().fg(teal).add_modifier(Modifier::BOLD),
                selected: Style::default()
                    .bg(Color::Rgb(19, 78, 74))
                    .add_modifier(Modifier::BOLD),
            }
        } else {
            Palette {
                accent: Style::default(),
                accent_bold: Style::default().add_modifier(Modifier::BOLD),
                dim: Style::default().add_modifier(Modifier::DIM),
                bold: Style::default().add_modifier(Modifier::BOLD),
                header: Style::default().add_modifier(Modifier::BOLD),
                selected: Style::default().add_modifier(Modifier::REVERSED),
            }
        }
    }

    fn severity(&self, sev: Severity, color: bool) -> Style {
        if !color {
            return Style::default().add_modifier(Modifier::BOLD);
        }
        match sev {
            Severity::Info => Style::default().fg(Color::DarkGray),
            Severity::Low => Style::default().fg(Color::Cyan),
            Severity::Medium => Style::default().fg(Color::Yellow),
            Severity::High => Style::default().fg(Color::LightRed),
            Severity::Critical => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        }
    }
}

pub fn draw(frame: &mut Frame, app: &App) {
    let pal = Palette::new(app.color);
    let area = frame.area();
    let header_h = if area.height >= 24 { 9 } else { 4 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(header_h),
            Constraint::Min(5),
            Constraint::Length(2),
        ])
        .split(area);

    draw_header(frame, chunks[0], app, &pal);
    draw_body(frame, chunks[1], app, &pal);
    draw_footer(frame, chunks[2], app, &pal);

    match app.mode {
        Mode::Preview => draw_preview(frame, area, app, &pal),
        Mode::Help => draw_help(frame, area, &pal),
        Mode::Normal => {}
    }
}

fn draw_header(frame: &mut Frame, area: Rect, app: &App, pal: &Palette) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(pal.accent)
        .title(Span::styled(" Linux Clinic ", pal.accent_bold));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if area.height < 9 {
        // Compact header for short terminals.
        let line = Line::from(vec![
            Span::styled(
                format!(
                    "Score {}/100 · {}  ",
                    app.report.score.total,
                    app.report.score.mood.label()
                ),
                pal.accent_bold,
            ),
            Span::styled(
                format!(
                    "{} findings · {} reclaimable",
                    app.report.findings.len(),
                    sys::human_bytes(app.report.reclaimable_bytes())
                ),
                pal.dim,
            ),
        ]);
        frame.render_widget(Paragraph::new(line), inner);
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(16), Constraint::Min(20)])
        .split(inner);

    frame.render_widget(Paragraph::new(PENGUIN).style(pal.accent), cols[0]);

    let score = &app.report.score;
    let title = Line::from(vec![
        Span::styled("Take your penguin to the vet.  ", pal.bold),
        Span::styled(
            format!(
                "{} · {} findings · {} reclaimable · {} of boot flagged",
                app.report.distro.name,
                app.report.findings.len(),
                sys::human_bytes(app.report.reclaimable_bytes()),
                sys::human_seconds(app.report.flagged_seconds())
            ),
            pal.dim,
        ),
    ]);
    let score_line = Line::from(vec![
        Span::styled(format!("Health score {}/100", score.total), pal.accent_bold),
        Span::styled(
            format!("  ·  {} — {}", score.mood.label(), score.mood.blurb()),
            pal.dim,
        ),
    ]);
    let text = Text::from(vec![title, Line::from(""), score_line]);
    frame.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }), cols[1]);

    // Gauge under the score line.
    let gauge_area = Rect {
        x: cols[1].x,
        y: cols[1].y + 4,
        width: cols[1].width.min(48),
        height: 1,
    };
    if gauge_area.y < cols[1].y + cols[1].height {
        let gauge = Gauge::default()
            .ratio(score.total as f64 / 100.0)
            .label(format!("{}/100", score.total))
            .gauge_style(pal.accent);
        frame.render_widget(gauge, gauge_area);
    }

    // Category mini-breakdown under the gauge.
    let cat_area = Rect {
        x: cols[1].x,
        y: cols[1].y + 5,
        width: cols[1].width,
        height: 1,
    };
    if cat_area.y < cols[1].y + cols[1].height {
        let parts: Vec<String> = score
            .categories
            .iter()
            .filter(|c| c.deducted > 0.0)
            .map(|c| format!("{} -{:.0}", c.category.label(), c.deducted))
            .collect();
        let text = if parts.is_empty() {
            "No deductions. Perfect health.".to_string()
        } else {
            parts.join(" · ")
        };
        frame.render_widget(
            Paragraph::new(Span::styled(text, pal.dim)).wrap(Wrap { trim: true }),
            cat_area,
        );
    }
}

fn draw_body(frame: &mut Frame, area: Rect, app: &App, pal: &Palette) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(area);
    draw_list(frame, cols[0], app, pal);
    draw_detail(frame, cols[1], app, pal);
}

fn draw_list(frame: &mut Frame, area: Rect, app: &App, pal: &Palette) {
    let items: Vec<ListItem> = app
        .rows
        .iter()
        .map(|row| match row {
            Row::Header(family, count) => ListItem::new(Line::from(Span::styled(
                format!("{} ({})", family.label().to_uppercase(), count),
                pal.header,
            ))),
            Row::Finding(i) => {
                let f = &app.report.findings[*i];
                let marker = Span::styled("● ", pal.severity(f.severity, app.color));
                let mut spans = vec![marker, Span::raw(truncate(&f.title, 52))];
                if let Some(b) = f.impact.bytes {
                    spans.push(Span::styled(format!("  {}", sys::human_bytes(b)), pal.dim));
                } else if let Some(s) = f.impact.seconds {
                    spans.push(Span::styled(
                        format!("  {}", sys::human_seconds(s)),
                        pal.dim,
                    ));
                }
                ListItem::new(Line::from(spans))
            }
        })
        .collect();

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(Span::styled(" Findings ", pal.accent_bold)),
        )
        .highlight_style(pal.selected)
        .highlight_symbol("▸ ");
    let mut state = ListState::default();
    state.select(Some(app.selected));
    frame.render_stateful_widget(list, area, &mut state);
}

fn draw_detail(frame: &mut Frame, area: Rect, app: &App, pal: &Palette) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(Span::styled(" Diagnosis ", pal.accent_bold));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let finding = match app.selected_finding() {
        Some(f) => f,
        None => {
            let text = if app.report.findings.is_empty() {
                "No findings. Your penguin is in perfect health.\n\nPress r to rescan, q to quit."
            } else {
                "Select a finding."
            };
            frame.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }), inner);
            return;
        }
    };

    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(Span::styled(finding.title.clone(), pal.bold)));
    lines.push(Line::from(""));

    let mut meta = format!(
        "{} · severity {}",
        finding.family.label(),
        finding.severity.label()
    );
    if let Some(b) = finding.impact.bytes {
        meta.push_str(&format!(" · {}", sys::human_bytes(b)));
    }
    if let Some(s) = finding.impact.seconds {
        meta.push_str(&format!(" · {}", sys::human_seconds(s)));
    }
    lines.push(Line::from(Span::styled(meta, pal.dim)));
    lines.push(Line::from(""));

    for para in finding.explanation.split('\n') {
        lines.push(Line::from(para.to_string()));
    }
    lines.push(Line::from(""));

    if let Some(d) = &finding.deduction {
        lines.push(Line::from(vec![
            Span::styled("Score: ", pal.accent_bold),
            Span::raw(format!(
                "-{:.1} pts ({}) — {}",
                d.points,
                d.category.label(),
                d.reason
            )),
        ]));
        lines.push(Line::from(""));
    }

    match &finding.fix {
        Some(fix) => {
            lines.push(Line::from(vec![
                Span::styled("Treatment: ", pal.accent_bold),
                Span::raw(fix.title.clone()),
                Span::styled(
                    match fix.safety {
                        Safety::Safe => "  [safe]",
                        Safety::Confirm => "  [asks first]",
                    },
                    pal.dim,
                ),
            ]));
            for cmd in fix.preview() {
                lines.push(Line::from(Span::styled(format!("  $ {}", cmd), pal.accent)));
            }
            if let Some(w) = &fix.warning {
                lines.push(Line::from(Span::styled(
                    format!("  ! {}", w),
                    pal.severity(Severity::Medium, app.color),
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Press Enter to preview and apply.",
                pal.dim,
            )));
        }
        None => {
            lines.push(Line::from(Span::styled(
                "No automatic treatment; the diagnosis above says what to do.",
                pal.dim,
            )));
        }
    }

    frame.render_widget(
        Paragraph::new(Text::from(lines)).wrap(Wrap { trim: true }),
        inner,
    );
}

fn draw_footer(frame: &mut Frame, area: Rect, app: &App, pal: &Palette) {
    let hints = "↑↓/jk move · Enter fix · u undo · r rescan · ? help · q quit";
    let lines = vec![
        Line::from(Span::styled(hints, pal.dim)),
        Line::from(Span::styled(truncate(&app.status, 200), pal.accent)),
    ];
    frame.render_widget(Paragraph::new(Text::from(lines)), area);
}

fn draw_preview(frame: &mut Frame, area: Rect, app: &App, pal: &Palette) {
    let finding: &Finding = match app.selected_finding() {
        Some(f) => f,
        None => return,
    };
    let fix = match &finding.fix {
        Some(f) => f,
        None => return,
    };
    let modal = centered(area, 70, 60);
    frame.render_widget(Clear, modal);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(pal.accent)
        .title(Span::styled(
            format!(" Fix preview: {} ", fix.title),
            pal.accent_bold,
        ));
    let inner = block.inner(modal);
    frame.render_widget(block, modal);

    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from("Exactly these commands will run:"));
    lines.push(Line::from(""));
    for step in &fix.steps {
        lines.push(Line::from(Span::styled(
            format!("• {}", step.description()),
            pal.dim,
        )));
        for cmd in step.preview() {
            lines.push(Line::from(Span::styled(format!("  $ {}", cmd), pal.accent)));
        }
    }
    lines.push(Line::from(""));
    if fix.is_irreversible() {
        lines.push(Line::from(Span::styled(
            "Note: part of this fix cannot be undone (it is recorded in the undo log).",
            pal.severity(Severity::Medium, app.color),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Fully reversible with `clinic undo` (u).",
            pal.dim,
        )));
    }
    if let Some(w) = &fix.warning {
        lines.push(Line::from(Span::styled(
            format!("! {}", w),
            pal.severity(Severity::Medium, app.color),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("Enter / y", pal.accent_bold),
        Span::raw(" apply    "),
        Span::styled("Esc / n", pal.accent_bold),
        Span::raw(" cancel"),
    ]));
    frame.render_widget(
        Paragraph::new(Text::from(lines)).wrap(Wrap { trim: true }),
        inner,
    );
}

fn draw_help(frame: &mut Frame, area: Rect, pal: &Palette) {
    let modal = centered(area, 60, 60);
    frame.render_widget(Clear, modal);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(pal.accent)
        .title(Span::styled(" Help ", pal.accent_bold));
    let inner = block.inner(modal);
    frame.render_widget(block, modal);
    let lines = vec![
        Line::from(Span::styled("Keys", pal.accent_bold)),
        Line::from("  ↑ / k, ↓ / j    move between findings"),
        Line::from("  g / G           first / last finding"),
        Line::from("  Enter           preview the selected fix"),
        Line::from("  Enter / y       apply (in preview)"),
        Line::from("  Esc / n         cancel (in preview)"),
        Line::from("  u               undo the last applied fix"),
        Line::from("  r               rescan"),
        Line::from("  ?               this help"),
        Line::from("  q / Ctrl-C      quit"),
        Line::from(""),
        Line::from(Span::styled("Safety", pal.accent_bold)),
        Line::from("  Nothing runs without a preview. Deletions go to the"),
        Line::from("  trash with restore metadata. Every fix lands in the"),
        Line::from("  undo log (~/.local/share/clinic/undo.jsonl)."),
        Line::from(""),
        Line::from(Span::styled("Press ? or Esc to close.", pal.dim)),
    ];
    frame.render_widget(
        Paragraph::new(Text::from(lines)).wrap(Wrap { trim: true }),
        inner,
    );
}

fn centered(area: Rect, pct_x: u16, pct_y: u16) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - pct_y) / 2),
            Constraint::Percentage(pct_y),
            Constraint::Percentage((100 - pct_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - pct_x) / 2),
            Constraint::Percentage(pct_x),
            Constraint::Percentage((100 - pct_x) / 2),
        ])
        .split(vertical[1])[1]
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

// Alignment is part of the public layout API surface we may use later.
#[allow(dead_code)]
fn _alignment_anchor() -> Alignment {
    Alignment::Left
}
