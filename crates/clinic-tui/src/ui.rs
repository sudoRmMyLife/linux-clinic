//! Rendering: header with penguin + score, findings list, detail pane,
//! fix-preview and help modals. Layout adapts to terminal size: full,
//! medium and compact headers; side-by-side panes on wide terminals and
//! one pane at a time (Tab to switch) on narrow ones.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Block, Borders, Clear, List, ListItem, Paragraph, Scrollbar, ScrollbarOrientation,
    ScrollbarState, Wrap,
};
use ratatui::Frame;
use unicode_width::UnicodeWidthChar;

use clinic_core::{sys, Finding, Mood, Safety, Severity};

use crate::app::{App, Focus, Mode, Row, StatusKind, TOOLS};

fn penguin(mood: Mood) -> &'static str {
    match mood {
        Mood::Thriving => {
            "    .--.\n   |^_^ |\n   |:>/ |\n  //   \\ \\\n (|     | )\n/'\\_   _/`\\\n\\___)=(___/"
        }
        Mood::Healthy => {
            "    .--.\n   |o_o |\n   |:_/ |\n  //   \\ \\\n (|     | )\n/'\\_   _/`\\\n\\___)=(___/"
        }
        Mood::Sluggish => {
            "    .--.\n   |-_- |\n   |:_( |\n  //   \\ \\\n (|     | )\n/'\\_   _/`\\\n\\___)=(___/"
        }
        Mood::Critical => {
            "    .--.\n   |x_x |\n   |:~( |\n  //   \\ \\\n (|     | )\n/'\\_   _/`\\\n\\___)=(___/"
        }
    }
}

fn mood_face(mood: Mood) -> &'static str {
    match mood {
        Mood::Thriving => "(^_^)",
        Mood::Healthy => "(o_o)",
        Mood::Sluggish => "(-_-)",
        Mood::Critical => "(x_x)",
    }
}

fn mood_short(mood: Mood) -> &'static str {
    match mood {
        Mood::Thriving => "Great shape.",
        Mood::Healthy => "Doing well.",
        Mood::Sluggish => "Time for treatment.",
        Mood::Critical => "Needs care now.",
    }
}

/// One marker per severity. The glyph differs per level so severity stays
/// readable when color is off; color adds a second signal.
fn severity_marker(sev: Severity) -> &'static str {
    match sev {
        Severity::Info => "· ",
        Severity::Low => "○ ",
        Severity::Medium => "● ",
        Severity::High => "◆ ",
        Severity::Critical => "▲ ",
    }
}

struct Palette {
    accent: Style,
    accent_bold: Style,
    dim: Style,
    bold: Style,
    header: Style,
    selected: Style,
    success: Style,
    error: Style,
    border_focus: Style,
    border_dim: Style,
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
                success: Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
                error: Style::default()
                    .fg(Color::LightRed)
                    .add_modifier(Modifier::BOLD),
                border_focus: Style::default().fg(teal),
                border_dim: Style::default().fg(Color::DarkGray),
            }
        } else {
            Palette {
                accent: Style::default(),
                accent_bold: Style::default().add_modifier(Modifier::BOLD),
                dim: Style::default().add_modifier(Modifier::DIM),
                bold: Style::default().add_modifier(Modifier::BOLD),
                header: Style::default().add_modifier(Modifier::BOLD),
                selected: Style::default().add_modifier(Modifier::REVERSED),
                success: Style::default().add_modifier(Modifier::BOLD),
                error: Style::default().add_modifier(Modifier::BOLD),
                border_focus: Style::default().add_modifier(Modifier::BOLD),
                border_dim: Style::default().add_modifier(Modifier::DIM),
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

    fn mood(&self, mood: Mood, color: bool) -> Style {
        if !color {
            return Style::default().add_modifier(Modifier::BOLD);
        }
        match mood {
            Mood::Thriving => Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
            Mood::Healthy => self.accent_bold,
            Mood::Sluggish => Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
            Mood::Critical => Style::default()
                .fg(Color::LightRed)
                .add_modifier(Modifier::BOLD),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderTier {
    Full,
    Medium,
    Compact,
}

fn header_tier(area: Rect) -> HeaderTier {
    if area.height >= 24 && area.width >= 64 {
        HeaderTier::Full
    } else if area.height >= 16 {
        HeaderTier::Medium
    } else {
        HeaderTier::Compact
    }
}

fn header_height(area: Rect) -> u16 {
    match header_tier(area) {
        // The full header carries a trend row under the gauge.
        HeaderTier::Full => 10,
        HeaderTier::Medium => 5,
        HeaderTier::Compact => 4,
    }
}

pub fn draw(frame: &mut Frame, app: &mut App) {
    let pal = Palette::new(app.color);
    let area = frame.area();

    // Below this size the panes cannot carry the diagnosis. Say so
    // plainly instead of rendering fragments.
    if area.width < 40 || area.height < 10 {
        let msg = Paragraph::new(format!(
            "Linux Clinic needs a bigger terminal.\n\nThis one is {}x{}; 40x10 or more works.\nPress q to quit, or resize.",
            area.width, area.height
        ))
        .style(pal.bold)
        .wrap(Wrap { trim: true });
        frame.render_widget(msg, area);
        return;
    }

    let max_status_lines = if area.height < 16 { 2 } else { 3 };
    let status_para = status_paragraph(app, &pal, area.width, max_status_lines);
    let status_lines = status_para
        .line_count(area.width.max(1))
        .clamp(1, max_status_lines) as u16;
    let footer_h = 1 + status_lines;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(header_height(area)),
            Constraint::Min(1),
            Constraint::Length(footer_h),
        ])
        .split(area);

    draw_header(frame, chunks[0], header_tier(area), app, &pal);
    draw_body(frame, chunks[1], app, &pal);
    draw_footer(frame, chunks[2], app, &pal, status_para);

    match app.mode {
        Mode::Preview => draw_preview(frame, area, app, &pal),
        Mode::Help => draw_help(frame, area, app, &pal),
        Mode::Tools => draw_tools(frame, area, app, &pal),
        Mode::Normal => {}
    }
}

fn status_paragraph(app: &App, pal: &Palette, width: u16, max_lines: usize) -> Paragraph<'static> {
    let (marker, style) = match app.status_kind {
        StatusKind::Info => ("· ", pal.accent),
        StatusKind::Success => ("✓ ", pal.success),
        StatusKind::Error => ("✗ ", pal.error),
    };
    let build = |text: String| {
        Paragraph::new(Line::from(vec![
            Span::styled(marker, style),
            Span::styled(text, style),
        ]))
        .wrap(Wrap { trim: true })
    };
    let para = build(app.status.clone());
    if width == 0 || para.line_count(width) <= max_lines {
        return para;
    }
    // Too long for the footer: cut with an ellipsis instead of clipping
    // mid-sentence. Word wrap wastes a little space, so shrink until it fits.
    let mut budget = (width as usize * max_lines).saturating_sub(3);
    for _ in 0..4 {
        let para = build(truncate_width(&app.status, budget));
        if para.line_count(width) <= max_lines {
            return para;
        }
        budget = budget.saturating_sub(width as usize / 2 + 1);
    }
    build(truncate_width(&app.status, budget))
}

fn meta_line(app: &App, width: usize) -> String {
    if width >= 76 {
        let demo = if app.is_demo() { "Demo data · " } else { "" };
        format!(
            "{}{} · {} findings · {} reclaimable · {} of boot flagged",
            demo,
            app.report.distro.name,
            app.report.findings.len(),
            sys::human_bytes(app.report.reclaimable_bytes()),
            sys::human_seconds(app.report.flagged_seconds())
        )
    } else if width >= 44 {
        format!(
            "{} findings · {} reclaimable · {} boot",
            app.report.findings.len(),
            sys::human_bytes(app.report.reclaimable_bytes()),
            sys::human_seconds(app.report.flagged_seconds())
        )
    } else {
        format!(
            "{} findings · {} · {} boot",
            app.report.findings.len(),
            sys::human_bytes(app.report.reclaimable_bytes()),
            sys::human_seconds(app.report.flagged_seconds())
        )
    }
}

fn draw_header(frame: &mut Frame, area: Rect, tier: HeaderTier, app: &App, pal: &Palette) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(pal.accent)
        .title(Span::styled(" Linux Clinic ", pal.accent_bold));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let score = &app.report.score;
    match tier {
        HeaderTier::Full => {
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Length(15), Constraint::Min(20)])
                .split(inner);
            frame.render_widget(
                Paragraph::new(penguin(score.mood)).style(pal.mood(score.mood, app.color)),
                cols[0],
            );
            let rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(1), // tagline
                    Constraint::Length(2), // meta (wraps)
                    Constraint::Length(1), // score
                    Constraint::Length(1), // gauge
                    Constraint::Length(1), // trend
                    Constraint::Length(2), // categories
                ])
                .split(cols[1]);
            let w = cols[1].width as usize;
            frame.render_widget(
                Paragraph::new(Span::styled(
                    truncate_width("Take your penguin to the vet.", w),
                    pal.bold,
                )),
                rows[0],
            );
            frame.render_widget(
                Paragraph::new(Span::styled(meta_line(app, usize::MAX), pal.dim))
                    .wrap(Wrap { trim: true }),
                rows[1],
            );
            frame.render_widget(
                Paragraph::new(score_line(app, pal, cols[1].width as usize)),
                rows[2],
            );
            let gauge_w = cols[1].width.min(48);
            let gauge_area = Rect {
                width: gauge_w,
                ..rows[3]
            };
            draw_gauge(frame, gauge_area, app, pal, false);
            frame.render_widget(
                Paragraph::new(trend_line(app, pal, cols[1].width as usize)),
                rows[4],
            );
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
                rows[5],
            );
        }
        HeaderTier::Medium => {
            let rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(1),
                    Constraint::Length(1),
                    Constraint::Length(1),
                ])
                .split(inner);
            frame.render_widget(
                Paragraph::new(score_line(app, pal, inner.width as usize)),
                rows[0],
            );
            frame.render_widget(
                Paragraph::new(Span::styled(
                    truncate_width(&meta_line(app, inner.width as usize), inner.width as usize),
                    pal.dim,
                )),
                rows[1],
            );
            draw_gauge(frame, rows[2], app, pal, true);
        }
        HeaderTier::Compact => {
            let rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(1), Constraint::Length(1)])
                .split(inner);
            frame.render_widget(
                Paragraph::new(score_line(app, pal, inner.width as usize)),
                rows[0],
            );
            frame.render_widget(
                Paragraph::new(Span::styled(
                    truncate_width(&meta_line(app, inner.width as usize), inner.width as usize),
                    pal.dim,
                )),
                rows[1],
            );
        }
    }
}

fn score_line(app: &App, pal: &Palette, width: usize) -> Line<'static> {
    let score = &app.report.score;
    let face = format!("{} ", mood_face(score.mood));
    let head = format!("Health score {}/100", score.total);
    let mood = format!(" · {}", score.mood.label());
    let blurb = format!(" · {}", mood_short(score.mood));
    let mut spans = vec![
        Span::styled(face.clone(), pal.mood(score.mood, app.color)),
        Span::styled(head.clone(), pal.accent_bold),
        Span::styled(mood.clone(), pal.mood(score.mood, app.color)),
    ];
    if text_width(&face) + text_width(&head) + text_width(&mood) + text_width(&blurb) <= width {
        spans.push(Span::styled(blurb, pal.dim));
    }
    Line::from(spans)
}

fn draw_gauge(frame: &mut Frame, area: Rect, app: &App, pal: &Palette, with_trend: bool) {
    if area.width < 8 || area.height == 0 {
        return;
    }
    let label = format!("{}% ", app.report.score.total);
    // The medium header has no trend row, so the trend rides
    // the gauge row as a suffix when the bar keeps a usable
    // width beside it.
    let suffix = if with_trend {
        trend_suffix(app, pal)
    } else {
        Vec::new()
    };
    let suffix_w: usize = suffix.iter().map(|s| text_width(&s.content)).sum();
    let room = (area.width as usize).saturating_sub(text_width(&label));
    let suffix = if suffix_w > 0 && room.saturating_sub(suffix_w) >= 12 {
        suffix
    } else {
        Vec::new()
    };
    let suffix_w: usize = suffix.iter().map(|s| text_width(&s.content)).sum();
    let bar_w = room.saturating_sub(suffix_w);
    let filled = (bar_w as f64 * app.report.score.total as f64 / 100.0).round() as usize;
    let mut spans = vec![
        Span::styled(label, pal.accent_bold),
        Span::styled("█".repeat(filled.min(bar_w)), pal.accent),
        Span::styled("░".repeat(bar_w.saturating_sub(filled)), pal.dim),
    ];
    spans.extend(suffix);
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// Movement since the previous checkup in words, with the
/// style that carries its direction without color: the
/// signed number itself does that work.
fn trend_movement(app: &App, pal: &Palette) -> Option<(String, Style)> {
    let current = app.report.score.total;
    let previous = app.trend.previous?;
    let delta = current as i32 - previous.score as i32;
    let date = sys::format_date(previous.taken_at_unix);
    Some(match delta {
        d if d > 0 => (format!("+{} since {}", d, date), pal.success),
        d if d < 0 => (format!("{} since {}", d, date), pal.error),
        _ => (format!("level since {}", date), pal.dim),
    })
}

/// The header trend line: a sparkline of the recorded
/// scores ending at the score on screen, the movement
/// since the previous checkup, and the window's best and
/// size when they fit. A first checkup says so plainly
/// instead of drawing a trend from one point.
fn trend_line(app: &App, pal: &Palette, width: usize) -> Line<'static> {
    let current = app.report.score.total;
    let points = app.trend.points(current);
    let movement = trend_movement(app, pal);
    let movement_text = match &movement {
        Some((text, _)) => text.clone(),
        None => "first recorded checkup".to_string(),
    };
    // Keep the movement readable: the sparkline shows the
    // most recent points that fit beside it, marked with a
    // leading ellipsis when older points fall off.
    let label = "Trend ";
    let fixed = text_width(label) + 2 + text_width(&movement_text);
    let spark_budget = width.saturating_sub(fixed).max(3);
    let shown = points.len().min(spark_budget);
    let truncated = shown < points.len();
    let spark_points = &points[points.len() - shown..];
    let spark = format!(
        "{}{}",
        if truncated { "…" } else { "" },
        clinic_core::sparkline(spark_points)
    );
    let mut spans = vec![
        Span::styled(label, pal.accent_bold),
        Span::styled(spark, pal.accent),
        Span::styled("  ", pal.dim),
    ];
    let movement_style = movement.map(|(_, style)| style).unwrap_or(pal.dim);
    spans.push(Span::styled(movement_text, movement_style));
    let used: usize = spans.iter().map(|s| text_width(&s.content)).sum();
    let tail = if points.len() >= 2 {
        let best = points.iter().copied().max().unwrap_or(current);
        format!(" · best {} · {} checkups", best, points.len())
    } else {
        " · the trend grows with each visit".to_string()
    };
    if used + text_width(&tail) <= width {
        spans.push(Span::styled(tail, pal.dim));
    }
    let used: usize = spans.iter().map(|s| text_width(&s.content)).sum();
    let hint = " · clinic history tells the full story";
    if points.len() >= 2 && used + text_width(hint) <= width {
        spans.push(Span::styled(hint, pal.dim));
    }
    Line::from(spans)
}

/// Short trend for the medium header's gauge row: the
/// recent sparkline and the signed movement, no dates.
fn trend_suffix(app: &App, pal: &Palette) -> Vec<Span<'static>> {
    let current = app.report.score.total;
    let points = app.trend.points(current);
    let shown = points.len().min(10);
    let spark = clinic_core::sparkline(&points[points.len() - shown..]);
    let (text, style) = match app.trend.delta(current) {
        Some(d) if d > 0 => (format!(" +{}", d), pal.success),
        Some(d) if d < 0 => (format!(" {}", d), pal.error),
        Some(_) => (" =0".to_string(), pal.dim),
        None => (" first checkup".to_string(), pal.dim),
    };
    vec![
        Span::styled("  ", pal.dim),
        Span::styled(spark, pal.accent),
        Span::styled(text, style),
    ]
}

fn draw_body(frame: &mut Frame, area: Rect, app: &mut App, pal: &Palette) {
    if area.width >= 64 {
        let list_w = (area.width * 42 / 100).clamp(26, area.width.saturating_sub(30).max(26));
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(list_w), Constraint::Min(0)])
            .split(area);
        draw_list(frame, cols[0], app, pal);
        draw_detail(frame, cols[1], app, pal);
    } else {
        match app.focus {
            Focus::List => draw_list(frame, area, app, pal),
            Focus::Detail => draw_detail(frame, area, app, pal),
        }
    }
}

fn pane_block(title: String, focused: bool, pal: &Palette) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(if focused {
            pal.border_focus
        } else {
            pal.border_dim
        })
        .title(Span::styled(
            title,
            if focused { pal.accent_bold } else { pal.dim },
        ))
}

fn draw_list(frame: &mut Frame, area: Rect, app: &mut App, pal: &Palette) {
    let title = match app.selection_position() {
        Some((n, total)) => format!(" Findings {}/{} ", n, total),
        None => " Findings ".to_string(),
    };
    let block = pane_block(title, app.focus == Focus::List, pal);
    let inner = block.inner(area);
    app.list_viewport = inner.height.max(1);

    if app.rows.is_empty() {
        frame.render_widget(block, area);
        frame.render_widget(
            Paragraph::new(Span::styled("No findings. All clear.", pal.dim))
                .wrap(Wrap { trim: true }),
            inner,
        );
        return;
    }

    let inner_w = inner.width as usize;
    let items: Vec<ListItem> = app
        .rows
        .iter()
        .map(|row| match row {
            Row::Header(family, count) => ListItem::new(Line::from(Span::styled(
                truncate_width(
                    &format!("{} ({})", family.label().to_uppercase(), count),
                    inner_w.saturating_sub(2),
                ),
                pal.header,
            ))),
            Row::Finding(i) => {
                let f = &app.report.findings[*i];
                let suffix = if let Some(b) = f.impact.bytes {
                    format!("  {}", sys::human_bytes(b))
                } else if let Some(s) = f.impact.seconds {
                    format!("  {}", sys::human_seconds(s))
                } else {
                    String::new()
                };
                // Budget: highlight symbol (2) + marker (2) + title + suffix.
                let mut title_max = inner_w
                    .saturating_sub(4)
                    .saturating_sub(text_width(&suffix));
                let mut show_suffix = true;
                if title_max < 10 {
                    show_suffix = false;
                    title_max = inner_w.saturating_sub(4);
                }
                let marker = Span::styled(
                    severity_marker(f.severity),
                    pal.severity(f.severity, app.color),
                );
                let mut spans = vec![marker, Span::raw(truncate_width(&f.title, title_max))];
                if show_suffix && !suffix.is_empty() {
                    spans.push(Span::styled(suffix, pal.dim));
                }
                ListItem::new(Line::from(spans))
            }
        })
        .collect();

    let list = List::new(items)
        .block(block)
        .highlight_style(pal.selected)
        .highlight_symbol("▸ ");
    app.list_state.select(Some(app.selected));
    frame.render_stateful_widget(list, area, &mut app.list_state);
}

fn draw_detail(frame: &mut Frame, area: Rect, app: &mut App, pal: &Palette) {
    let text = detail_text(app, pal);
    let focused = app.focus == Focus::Detail;
    // First pass with a plain title to learn the scroll range, then
    // re-render the block with a position suffix when content overflows.
    let block = pane_block(" Diagnosis ".to_string(), focused, pal);
    let inner = block.inner(area);
    if inner.width == 0 || inner.height == 0 {
        frame.render_widget(block, area);
        return;
    }
    let (total, viewport) =
        render_scrollable(frame, inner, text, &mut app.detail_scroll, pal, false);
    let title = if total > viewport {
        let start = app.detail_scroll as usize + 1;
        let end = (app.detail_scroll as usize + viewport).min(total);
        format!(" Diagnosis {}-{}/{} ", start, end, total)
    } else {
        " Diagnosis ".to_string()
    };
    // Redraw only the border + title over the scrolled text edges.
    let block = pane_block(title, focused, pal);
    frame.render_widget(block, area);
    // The border redraw covers the outer cells only; re-render the text
    // inside so the scrollbar and content stay on top.
    let text = detail_text(app, pal);
    render_scrollable(frame, inner, text, &mut app.detail_scroll, pal, true);
}

fn detail_text(app: &App, pal: &Palette) -> Text<'static> {
    let finding = match app.selected_finding() {
        Some(f) => f,
        None => {
            let text = if app.report.findings.is_empty() {
                "No findings. Your penguin is in perfect health.\n\nPress r to rescan, q to quit."
            } else {
                "Select a finding."
            };
            return Text::from(text.to_string());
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
                "-{:.1} pts ({}): {}",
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
            for cmd in fix.preview_with_trash(&app.preview_trash_dir()) {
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
                "Press Enter to preview this fix. Nothing runs without your OK.",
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

    Text::from(lines)
}

/// Render wrapped, scrollable text with a scrollbar when it overflows.
/// Clamps the scroll offset. Returns (total wrapped lines, viewport lines).
/// When `draw` is false the caller still gets clamped metrics without
/// painting (used to size titles before the final paint).
fn render_scrollable(
    frame: &mut Frame,
    area: Rect,
    text: Text<'static>,
    scroll: &mut u16,
    pal: &Palette,
    draw: bool,
) -> (usize, usize) {
    let viewport = area.height as usize;
    if area.width == 0 || viewport == 0 {
        return (0, viewport);
    }
    let para = Paragraph::new(text).wrap(Wrap { trim: true });
    let mut total = para.line_count(area.width);
    let mut text_area = area;
    if total > viewport && area.width > 2 {
        // Reserve the last column for the scrollbar and recount.
        text_area.width -= 1;
        total = para.line_count(text_area.width);
    }
    let max_scroll = total.saturating_sub(viewport);
    if *scroll as usize > max_scroll {
        *scroll = max_scroll as u16;
    }
    if draw {
        let para = para.scroll((*scroll, 0));
        frame.render_widget(para, text_area);
        if total > viewport {
            let bar_area = Rect {
                x: area.x + area.width - 1,
                width: 1,
                ..area
            };
            let mut state = ScrollbarState::new(total)
                .position(*scroll as usize)
                .viewport_content_length(viewport);
            let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .track_style(pal.dim)
                .thumb_style(pal.accent);
            frame.render_stateful_widget(bar, bar_area, &mut state);
        }
    }
    (total, viewport)
}

fn draw_footer(
    frame: &mut Frame,
    area: Rect,
    app: &App,
    pal: &Palette,
    status_para: Paragraph<'static>,
) {
    if area.height == 0 {
        return;
    }
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(area);
    frame.render_widget(
        Paragraph::new(Span::styled(hints(app, area.width), pal.dim)),
        rows[0],
    );
    if rows[1].height > 0 {
        frame.render_widget(status_para, rows[1]);
    }
}

fn hints(app: &App, width: u16) -> String {
    match app.mode {
        Mode::Preview => match app.selected_fix_safety() {
            Some(Safety::Confirm) => "y apply · Esc/n cancel · jk scroll".to_string(),
            _ => "Enter/y apply · Esc/n cancel · jk scroll".to_string(),
        },
        Mode::Help => "Esc/?/q close · jk scroll".to_string(),
        Mode::Tools => "Enter run tool · jk move · Esc/t close".to_string(),
        Mode::Normal => match app.focus {
            Focus::List => {
                if width >= 100 {
                    "↑↓/jk move · Tab diagnosis · Enter preview · u undo · r rescan · t tools · ? help · q quit"
                        .to_string()
                } else if width >= 64 {
                    "jk move · Tab diagnosis · Enter preview · u undo · r rescan · t tools · ? help · q quit"
                        .to_string()
                } else if width >= 50 {
                    "jk move · Tab read · Enter fix · ? help · q quit".to_string()
                } else {
                    "jk move · Tab read · Enter fix · q quit".to_string()
                }
            }
            Focus::Detail => {
                if width >= 64 {
                    "jk scroll · Tab findings · Enter preview · u undo · r rescan · t tools · ? help · q quit"
                        .to_string()
                } else if width >= 50 {
                    "jk scroll · Tab list · Enter fix · ? help · q quit".to_string()
                } else {
                    "jk scroll · Tab list · Enter · q quit".to_string()
                }
            }
        },
    }
}

fn draw_preview(frame: &mut Frame, area: Rect, app: &mut App, pal: &Palette) {
    let finding: &Finding = match app.selected_finding() {
        Some(f) => f,
        None => return,
    };
    let fix = match &finding.fix {
        Some(f) => f.clone(),
        None => return,
    };
    let modal = modal_rect(area, 84, 32);
    frame.render_widget(Clear, modal);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(pal.border_focus)
        .title(Span::styled(" Fix preview ", pal.accent_bold));
    let inner = block.inner(modal);
    frame.render_widget(block, modal);
    if inner.width == 0 || inner.height == 0 {
        return;
    }
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(1), Constraint::Length(1)])
        .split(inner);

    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(Span::styled(fix.title.clone(), pal.bold)));
    lines.push(Line::from(Span::styled(
        match fix.safety {
            Safety::Safe => "Safety: safe fix. It runs only after you confirm, and u undoes it.",
            Safety::Confirm => {
                "Safety: this fix asks first. Press y to apply; Enter alone does not apply it."
            }
        },
        pal.dim,
    )));
    lines.push(Line::from(""));
    lines.push(Line::from("Exactly these commands will run:"));
    lines.push(Line::from(""));
    for step in &fix.steps {
        lines.push(Line::from(format!("• {}", step.description())));
        for cmd in step.preview_with_trash(&app.preview_trash_dir()) {
            lines.push(Line::from(Span::styled(format!("  $ {}", cmd), pal.accent)));
        }
    }
    lines.push(Line::from(""));
    if fix.is_irreversible() {
        lines.push(Line::from(Span::styled(
            "Note: part of this fix cannot be undone. The undo log records what ran.",
            pal.severity(Severity::Medium, app.color),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Fully reversible: press u (or run `clinic undo`) to reverse it.",
            pal.dim,
        )));
    }
    if let Some(w) = &fix.warning {
        lines.push(Line::from(Span::styled(
            format!("! {}", w),
            pal.severity(Severity::Medium, app.color),
        )));
    }
    let (total, viewport) = render_scrollable(
        frame,
        rows[0],
        Text::from(lines),
        &mut app.preview_scroll,
        pal,
        true,
    );

    let apply_hint = match fix.safety {
        Safety::Safe => "Enter/y apply",
        Safety::Confirm => "y apply",
    };
    let w = rows[1].width as usize;
    let mut candidates = vec![format!("{} · Esc/n cancel", apply_hint)];
    if total > viewport {
        candidates.insert(0, format!("{} · Esc/n cancel · jk scroll", apply_hint));
    }
    candidates.push(format!("{} · Esc cancel", apply_hint));
    let actions = candidates
        .into_iter()
        .find(|c| text_width(c) <= w)
        .unwrap_or_else(|| format!("{} · Esc cancel", apply_hint));
    frame.render_widget(
        Paragraph::new(Span::styled(truncate_width(&actions, w), pal.accent_bold)),
        rows[1],
    );
}

fn draw_tools(frame: &mut Frame, area: Rect, app: &mut App, pal: &Palette) {
    let modal = modal_rect(area, 84, 32);
    frame.render_widget(Clear, modal);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(pal.border_focus)
        .title(Span::styled(" Tools ", pal.accent_bold));
    let inner = block.inner(modal);
    frame.render_widget(block, modal);
    if inner.width == 0 || inner.height == 0 {
        return;
    }
    let detail_h = if inner.height >= 12 { 4 } else { 2 };
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(detail_h),
            Constraint::Length(1),
        ])
        .split(inner);
    let w = inner.width as usize;

    frame.render_widget(
        Paragraph::new(Span::styled(
            truncate_width(
                "Read-only tools: each explains one part of the machine and changes nothing.",
                w,
            ),
            pal.dim,
        )),
        rows[0],
    );

    // Keep the selection visible.
    let list_h = rows[1].height as usize;
    if list_h > 0 {
        if app.tools_selected < app.tools_scroll {
            app.tools_scroll = app.tools_selected;
        } else if app.tools_selected >= app.tools_scroll + list_h {
            app.tools_scroll = app.tools_selected + 1 - list_h;
        }
        let max_scroll = TOOLS.len().saturating_sub(list_h);
        app.tools_scroll = app.tools_scroll.min(max_scroll);
    }
    let mut lines: Vec<Line> = Vec::new();
    for (i, tool) in TOOLS
        .iter()
        .enumerate()
        .skip(app.tools_scroll)
        .take(list_h.max(1))
    {
        let selected = i == app.tools_selected;
        let marker = if selected { "> " } else { "  " };
        let name = format!("{:<10}", tool.name);
        let blurb_budget = w.saturating_sub(2 + 10);
        let blurb = truncate_width(tool.blurb, blurb_budget);
        if selected {
            lines.push(Line::from(vec![
                Span::styled(marker, pal.selected),
                Span::styled(name, pal.selected),
                Span::styled(blurb, pal.selected),
            ]));
        } else {
            lines.push(Line::from(vec![
                Span::raw(marker),
                Span::styled(name, pal.bold),
                Span::styled(blurb, pal.dim),
            ]));
        }
    }
    frame.render_widget(Paragraph::new(Text::from(lines)), rows[1]);

    let tool = app.selected_tool();
    let run_note = if app.is_demo() {
        "  Demo runs nothing; use the command in a terminal."
    } else {
        "  Enter runs it here and returns."
    };
    // The command line comes first so it survives on
    // short terminals, where the detail text wraps past
    // the pane.
    let detail_lines: Vec<Line> = vec![
        Line::from(vec![
            Span::styled(format!("clinic {}", tool.name), pal.accent_bold),
            Span::styled(run_note, pal.dim),
        ]),
        Line::from(Span::raw(tool.detail.to_string())),
    ];
    frame.render_widget(
        Paragraph::new(Text::from(detail_lines)).wrap(Wrap { trim: true }),
        rows[2],
    );

    frame.render_widget(
        Paragraph::new(Span::styled(
            truncate_width("Enter run · jk move · g/G first/last · Esc/t close", w),
            pal.accent_bold,
        )),
        rows[3],
    );
}

fn draw_help(frame: &mut Frame, area: Rect, app: &mut App, pal: &Palette) {
    let modal = modal_rect(area, 72, 32);
    frame.render_widget(Clear, modal);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(pal.border_focus)
        .title(Span::styled(" Help ", pal.accent_bold));
    let inner = block.inner(modal);
    frame.render_widget(block, modal);
    if inner.width == 0 || inner.height == 0 {
        return;
    }
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(1), Constraint::Length(1)])
        .split(inner);

    let keys: &[(&str, &str)] = &[
        ("j/k, arrows", "move in the list, or scroll the diagnosis"),
        ("Tab", "switch between findings and diagnosis"),
        ("h/l, Left/Right", "switch pane"),
        ("PageUp/PageDown", "move or scroll by a page"),
        ("g/G, Home/End", "first / last finding, or top / bottom"),
        ("Enter", "preview the selected fix"),
        ("y", "apply the fix (in preview)"),
        ("Enter (preview)", "apply safe fixes only"),
        ("Esc/n/q", "cancel (in preview)"),
        ("u", "undo the last applied fix"),
        ("r", "rescan"),
        ("t", "browse and run the read-only tools"),
        ("?", "this help"),
        ("q, Ctrl-C", "quit"),
    ];
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(Span::styled("Keys", pal.accent_bold)));
    if inner.width >= 44 {
        for (key, action) in keys {
            lines.push(Line::from(vec![
                Span::styled(format!("  {:<17}", key), pal.bold),
                Span::raw(action.to_string()),
            ]));
        }
    } else {
        for (key, action) in keys {
            lines.push(Line::from(vec![
                Span::styled(format!("{}: ", key), pal.bold),
                Span::raw(action.to_string()),
            ]));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("Tools", pal.accent_bold)));
    lines.push(Line::from(
        "Press t for the read-only tools: vitals, logs, net, space, boot, services, packages, users, hardware, history, jobs, and bundle. Each explains one part of the machine and changes nothing; Enter runs it and returns here. The same tools run from the command line as clinic <name>, with --json for scripts.",
    ));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("Safety", pal.accent_bold)));
    lines.push(Line::from(
        "Nothing runs without a preview. Deletions go to the trash with restore metadata. Every fix lands in the undo log (~/.local/share/clinic/undo.jsonl), and u reverses the last one. Fixes marked [asks first] need an explicit y.",
    ));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Reading the screen",
        pal.accent_bold,
    )));
    lines.push(Line::from(
        "Severity markers: · info, ○ low, ● medium, ◆ high, ▲ critical. The focused pane has the bright border. On narrow terminals Tab swaps between the findings list and the diagnosis.",
    ));
    lines.push(Line::from(
        "The header trend draws your recorded scores as a sparkline ending at the score on screen, with the movement since the previous checkup. Every checkup and rescan records one point; clinic history tells the full story.",
    ));

    let (total, viewport) = render_scrollable(
        frame,
        rows[0],
        Text::from(lines),
        &mut app.help_scroll,
        pal,
        true,
    );
    let w = rows[1].width as usize;
    let close = if total > viewport && text_width("Esc, ? or q closes · jk scrolls") <= w {
        "Esc, ? or q closes · jk scrolls"
    } else {
        "Esc, ? or q closes"
    };
    frame.render_widget(
        Paragraph::new(Span::styled(truncate_width(close, w), pal.accent_bold)),
        rows[1],
    );
}

/// Centered modal size: three quarters of the screen on large terminals,
/// nearly full screen on small ones, never larger than the caps.
fn modal_rect(area: Rect, max_w: u16, max_h: u16) -> Rect {
    let target_w = if area.width < 60 {
        area.width.saturating_sub(2)
    } else {
        area.width * 3 / 4
    };
    let target_h = if area.height < 16 {
        area.height.saturating_sub(2)
    } else {
        area.height * 3 / 4
    };
    let w = target_w.min(max_w).max(10).min(area.width.max(1));
    let h = target_h.min(max_h).max(5).min(area.height.max(1));
    Rect {
        x: area.x + area.width.saturating_sub(w) / 2,
        y: area.y + area.height.saturating_sub(h) / 2,
        width: w,
        height: h,
    }
}

fn text_width(s: &str) -> usize {
    s.chars()
        .map(|c| UnicodeWidthChar::width(c).unwrap_or(0))
        .sum()
}

/// Truncate to a display width, ending with an ellipsis when cut.
fn truncate_width(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    if text_width(s) <= max {
        return s.to_string();
    }
    let mut out = String::new();
    let mut used = 0usize;
    for c in s.chars() {
        let cw = UnicodeWidthChar::width(c).unwrap_or(0);
        if used + cw > max.saturating_sub(1) {
            break;
        }
        out.push(c);
        used += cw;
    }
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_respects_width() {
        assert_eq!(truncate_width("hello", 10), "hello");
        assert_eq!(truncate_width("hello world", 8), "hello w…");
        assert_eq!(text_width(&truncate_width("hello world", 8)), 8);
        assert_eq!(truncate_width("hello", 0), "");
        assert_eq!(truncate_width("●●●●", 3), "●●…");
    }

    #[test]
    fn modal_fits_small_terminal() {
        let area = Rect::new(0, 0, 40, 12);
        let m = modal_rect(area, 84, 32);
        assert_eq!(m.width, 38);
        assert_eq!(m.height, 10);
        assert!(m.x + m.width <= area.width);
        assert!(m.y + m.height <= area.height);
    }

    #[test]
    fn modal_capped_on_large_terminal() {
        let area = Rect::new(0, 0, 200, 60);
        let m = modal_rect(area, 84, 32);
        assert_eq!(m.width, 84);
        assert_eq!(m.height, 32);
    }

    #[test]
    fn header_tiers() {
        assert_eq!(header_tier(Rect::new(0, 0, 120, 40)), HeaderTier::Full);
        assert_eq!(header_tier(Rect::new(0, 0, 80, 24)), HeaderTier::Full);
        assert_eq!(header_tier(Rect::new(0, 0, 60, 20)), HeaderTier::Medium);
        assert_eq!(header_tier(Rect::new(0, 0, 40, 12)), HeaderTier::Compact);
        assert_eq!(header_tier(Rect::new(0, 0, 50, 30)), HeaderTier::Medium);
    }

    #[test]
    fn severity_markers_are_distinct() {
        let markers = [
            severity_marker(Severity::Info),
            severity_marker(Severity::Low),
            severity_marker(Severity::Medium),
            severity_marker(Severity::High),
            severity_marker(Severity::Critical),
        ];
        for (i, a) in markers.iter().enumerate() {
            for b in markers.iter().skip(i + 1) {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn penguin_faces_differ_by_mood() {
        assert_ne!(penguin(Mood::Thriving), penguin(Mood::Critical));
        assert!(penguin(Mood::Thriving).contains("^_^"));
        assert!(penguin(Mood::Sluggish).contains("-_-"));
        assert!(penguin(Mood::Critical).contains("x_x"));
        assert_ne!(mood_face(Mood::Healthy), mood_face(Mood::Critical));
    }
}
