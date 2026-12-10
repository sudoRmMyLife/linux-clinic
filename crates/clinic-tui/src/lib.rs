//! Linux Clinic terminal UI (ratatui + crossterm).

pub mod app;
pub mod demo;
pub mod ui;

use std::io::{self, Stdout, Write};

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use app::{App, Focus, Mode};
use clinic_core::Safety;

/// Run the TUI until the user quits. When the tools
/// browser asks for a tool, the terminal is handed back
/// and `tool_runner` runs it by name (`vitals`, `space`,
/// and so on); the interface resumes when it returns.
pub fn run(mut app: App, tool_runner: &mut dyn FnMut(&str) -> Result<()>) -> Result<()> {
    install_panic_hook();
    let mut terminal = setup_terminal()?;
    let result = event_loop(&mut terminal, &mut app, tool_runner);
    restore_terminal(&mut terminal)?;
    result
}

fn setup_terminal() -> Result<Terminal<CrosstermBackend<Stdout>>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    Ok(Terminal::new(backend)?)
}

fn restore_terminal(terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> Result<()> {
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}

fn install_panic_hook() {
    let original = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        original(info);
    }));
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    app: &mut App,
    tool_runner: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<()> {
    loop {
        terminal.draw(|frame| ui::draw(frame, app))?;
        if app.should_quit {
            return Ok(());
        }
        if let Some(tool) = app.take_pending_tool() {
            // The busy status was just drawn. Tools print a
            // full report, so hand the terminal back, run
            // the tool, and wait for Enter before resuming.
            suspend_terminal(terminal)?;
            let _ = writeln!(io::stdout(), "Linux Clinic: clinic {}\n", tool.name);
            let ok = match tool_runner(tool.name) {
                Ok(()) => true,
                Err(e) => {
                    let _ = writeln!(io::stdout(), "clinic: {}", e);
                    false
                }
            };
            let _ = write!(io::stdout(), "\nPress Enter to return to the interface.");
            let _ = io::stdout().flush();
            let mut line = String::new();
            let _ = io::stdin().read_line(&mut line);
            resume_terminal(terminal)?;
            app.tool_finished(tool, ok);
            continue;
        }
        if app.pending.is_some() {
            // The busy status was just drawn. Real fixes may prompt for a
            // sudo password, so hand the terminal back while they run.
            if app.pending_needs_terminal() {
                suspend_terminal(terminal)?;
                let _ = writeln!(io::stdout(), "Linux Clinic: running fix...");
                app.execute_pending();
                resume_terminal(terminal)?;
            } else {
                app.execute_pending();
            }
            continue;
        }
        // Resize events need no handling: the next draw uses the new size.
        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            handle_key(app, key.code, key.modifiers);
        }
    }
}

fn suspend_terminal(terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> Result<()> {
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}

fn resume_terminal(terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> Result<()> {
    enable_raw_mode()?;
    execute!(terminal.backend_mut(), EnterAlternateScreen)?;
    terminal.hide_cursor()?;
    terminal.clear()?;
    Ok(())
}

fn handle_key(app: &mut App, code: KeyCode, modifiers: KeyModifiers) {
    if modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
        app.should_quit = true;
        return;
    }
    match app.mode {
        Mode::Normal => handle_normal(app, code, modifiers),
        Mode::Preview => handle_preview(app, code),
        Mode::Help => handle_help(app, code),
        Mode::Tools => handle_tools(app, code),
    }
}

fn handle_normal(app: &mut App, code: KeyCode, modifiers: KeyModifiers) {
    match code {
        KeyCode::Char('q') => app.should_quit = true,
        KeyCode::Tab | KeyCode::BackTab => app.toggle_focus(),
        KeyCode::Left | KeyCode::Char('h') => app.focus = Focus::List,
        KeyCode::Right | KeyCode::Char('l') => app.focus = Focus::Detail,
        KeyCode::Esc => app.focus = Focus::List,
        KeyCode::Enter => app.open_preview(),
        KeyCode::Char('d') if modifiers.contains(KeyModifiers::CONTROL) => match app.focus {
            Focus::List => app.page_down(),
            Focus::Detail => app.scroll_detail(app.list_viewport.max(1) as i32),
        },
        KeyCode::Char('u') if modifiers.contains(KeyModifiers::CONTROL) => match app.focus {
            Focus::List => app.page_up(),
            Focus::Detail => app.scroll_detail(-(app.list_viewport.max(1) as i32)),
        },
        KeyCode::Char('u') => app.request_undo(),
        KeyCode::Char('r') => app.request_rescan(),
        KeyCode::Char('t') => app.open_tools(),
        KeyCode::Char('?') => app.open_help(),
        KeyCode::Char('j') | KeyCode::Down => match app.focus {
            Focus::List => app.move_down(),
            Focus::Detail => app.scroll_detail(1),
        },
        KeyCode::Char('k') | KeyCode::Up => match app.focus {
            Focus::List => app.move_up(),
            Focus::Detail => app.scroll_detail(-1),
        },
        KeyCode::PageDown => match app.focus {
            Focus::List => app.page_down(),
            Focus::Detail => app.scroll_detail(app.list_viewport.max(1) as i32),
        },
        KeyCode::PageUp => match app.focus {
            Focus::List => app.page_up(),
            Focus::Detail => app.scroll_detail(-(app.list_viewport.max(1) as i32)),
        },
        KeyCode::Char('g') | KeyCode::Home => match app.focus {
            Focus::List => app.move_top(),
            Focus::Detail => app.detail_scroll = 0,
        },
        KeyCode::Char('G') | KeyCode::End => match app.focus {
            Focus::List => app.move_bottom(),
            Focus::Detail => app.scroll_detail(i32::MAX / 2),
        },
        _ => {}
    }
}

fn handle_preview(app: &mut App, code: KeyCode) {
    match code {
        KeyCode::Char('y') => app.request_apply(),
        KeyCode::Enter => match app.selected_fix_safety() {
            Some(Safety::Safe) => app.request_apply(),
            Some(Safety::Confirm) => {
                app.set_status(
                    app::StatusKind::Info,
                    "This fix asks first. Press y to apply it, Esc to cancel.",
                );
            }
            None => {}
        },
        KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('q') => app.mode = Mode::Normal,
        KeyCode::Char('j') | KeyCode::Down => app.scroll_preview(1),
        KeyCode::Char('k') | KeyCode::Up => app.scroll_preview(-1),
        KeyCode::PageDown => app.scroll_preview(10),
        KeyCode::PageUp => app.scroll_preview(-10),
        KeyCode::Char('g') | KeyCode::Home => app.preview_scroll = 0,
        KeyCode::Char('G') | KeyCode::End => app.scroll_preview(i32::MAX / 2),
        _ => {}
    }
}

fn handle_help(app: &mut App, code: KeyCode) {
    match code {
        KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Enter => {
            app.mode = Mode::Normal
        }
        KeyCode::Char('j') | KeyCode::Down => app.scroll_help(1),
        KeyCode::Char('k') | KeyCode::Up => app.scroll_help(-1),
        KeyCode::PageDown => app.scroll_help(10),
        KeyCode::PageUp => app.scroll_help(-10),
        KeyCode::Char('g') | KeyCode::Home => app.help_scroll = 0,
        KeyCode::Char('G') | KeyCode::End => app.scroll_help(i32::MAX / 2),
        _ => {}
    }
}

fn handle_tools(app: &mut App, code: KeyCode) {
    match code {
        KeyCode::Esc | KeyCode::Char('t') | KeyCode::Char('q') => app.mode = Mode::Normal,
        KeyCode::Enter => app.request_tool(),
        KeyCode::Char('j') | KeyCode::Down => app.tools_move_down(),
        KeyCode::Char('k') | KeyCode::Up => app.tools_move_up(),
        KeyCode::PageDown => app.tools_page_down(),
        KeyCode::PageUp => app.tools_page_up(),
        KeyCode::Char('g') | KeyCode::Home => app.tools_top(),
        KeyCode::Char('G') | KeyCode::End => app.tools_bottom(),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::style::Color;

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let mut text = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                text.push_str(buf[(x, y)].symbol());
            }
            text.push('\n');
        }
        text
    }

    fn render(app: &mut App, w: u16, h: u16) -> String {
        let backend = TestBackend::new(w, h);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| ui::draw(f, app)).unwrap();
        buffer_text(&terminal)
    }

    fn key(app: &mut App, code: KeyCode) {
        handle_key(app, code, KeyModifiers::NONE);
    }

    #[test]
    fn renders_demo_at_80x24() {
        let mut app = App::new_demo();
        let text = render(&mut app, 80, 24);
        assert!(text.contains("Linux Clinic"), "header missing:\n{}", text);
        assert!(text.contains("Health score"), "score missing:\n{}", text);
        assert!(text.contains("Findings"), "list missing:\n{}", text);
        assert!(text.contains("Diagnosis"), "detail missing:\n{}", text);
    }

    #[test]
    fn header_gauge_does_not_overwrite_text() {
        let mut app = App::new_demo();
        let text = render(&mut app, 80, 24);
        assert!(
            text.contains("Time for treatment."),
            "mood text clipped:\n{}",
            text
        );
        assert!(
            !text.contains("54/100tment"),
            "gauge overlap remains:\n{}",
            text
        );
        assert!(
            text.contains("Package freshness"),
            "category line clipped:\n{}",
            text
        );
    }

    #[test]
    fn renders_preview_modal() {
        let mut app = App::new_demo();
        app.move_down(); // journal finding has a fix
        app.open_preview();
        let text = render(&mut app, 100, 30);
        assert!(text.contains("Fix preview"), "modal missing:\n{}", text);
        assert!(
            text.contains("Exactly these commands"),
            "modal body missing:\n{}",
            text
        );
        assert!(
            text.contains("sudo journalctl"),
            "command missing:\n{}",
            text
        );
    }

    #[test]
    fn t_opens_tools_and_keys_drive_it() {
        let mut app = App::new_demo();
        key(&mut app, KeyCode::Char('t'));
        assert_eq!(app.mode, Mode::Tools);
        key(&mut app, KeyCode::Char('j'));
        assert_eq!(app.selected_tool().name, "logs");
        key(&mut app, KeyCode::Char('G'));
        assert_eq!(app.selected_tool().name, "bundle");
        key(&mut app, KeyCode::Enter);
        assert_eq!(app.pending_tool, None, "demo queues nothing");
        assert!(app.status.contains("clinic bundle"));
        key(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, Mode::Normal);
        key(&mut app, KeyCode::Char('t'));
        key(&mut app, KeyCode::Char('t'));
        assert_eq!(app.mode, Mode::Normal, "t toggles the browser closed");
    }

    #[test]
    fn renders_tools_modal() {
        let mut app = App::new_demo();
        app.open_tools();
        let text = render(&mut app, 120, 40);
        assert!(text.contains("Tools"), "modal missing:\n{}", text);
        assert!(text.contains("vitals"), "first tool missing:\n{}", text);
        assert!(text.contains("bundle"), "last tool missing:\n{}", text);
        assert!(
            text.contains("clinic vitals"),
            "selected command missing:\n{}",
            text
        );
        assert!(text.contains("Enter run"), "run hint missing:\n{}", text);
    }

    #[test]
    fn small_tools_modal_keeps_selection_visible() {
        let mut app = App::new_demo();
        app.open_tools();
        app.tools_bottom();
        let text = render(&mut app, 40, 12);
        assert!(text.contains("Tools"), "modal missing:\n{}", text);
        assert!(
            text.contains("bundle"),
            "selection scrolled into view:\n{}",
            text
        );
        assert!(
            text.contains("clinic bundle"),
            "selected command visible:\n{}",
            text
        );
    }

    #[test]
    fn renders_at_120x40() {
        let mut app = App::new_demo();
        let text = render(&mut app, 120, 40);
        assert!(text.contains("Take your penguin to the vet."));
        assert!(text.contains("journal") || text.contains("Journal"));
    }

    #[test]
    fn full_header_shows_the_score_trend() {
        let mut app = App::new_demo();
        let text = render(&mut app, 120, 40);
        assert!(text.contains("Trend"), "trend row missing:\n{}", text);
        assert!(
            text.contains("+3 since 2026-11-27"),
            "trend movement missing:\n{}",
            text
        );
        assert!(text.contains("best 54"), "trend best missing:\n{}", text);
        assert!(
            text.contains("5 checkups"),
            "trend window missing:\n{}",
            text
        );
        // The sparkline ends at the score on screen and
        // shares its blocks with clinic history.
        let spark = clinic_core::sparkline(&[18, 34, 29, 51, 54]);
        assert!(text.contains(&spark), "trend sparkline missing:\n{}", text);
    }

    #[test]
    fn medium_header_carries_the_trend_on_the_gauge_row() {
        let mut app = App::new_demo();
        let text = render(&mut app, 60, 20);
        assert!(
            text.contains("+3"),
            "medium trend movement missing:\n{}",
            text
        );
        let spark = clinic_core::sparkline(&[18, 34, 29, 51, 54]);
        assert!(
            text.contains(&spark),
            "medium trend sparkline missing:\n{}",
            text
        );
    }

    #[test]
    fn first_checkup_trend_says_so_plainly() {
        let mut app = App::new_demo();
        app.trend = clinic_core::ScoreTrend {
            earlier: Vec::new(),
            previous: None,
        };
        let text = render(&mut app, 120, 40);
        assert!(
            text.contains("first recorded checkup"),
            "first-checkup wording missing:\n{}",
            text
        );
        assert!(
            !text.contains("checkups"),
            "one point must not claim a window:\n{}",
            text
        );
    }

    #[test]
    fn small_terminal_keeps_score_and_quit_hint() {
        let mut app = App::new_demo();
        let text = render(&mut app, 40, 12);
        assert!(
            text.contains("Health score 54/100"),
            "score missing:\n{}",
            text
        );
        assert!(text.contains("q quit"), "quit hint missing:\n{}", text);
        assert!(text.contains("Findings"), "list missing:\n{}", text);
    }

    #[test]
    fn small_preview_shows_actions_and_command_after_scroll() {
        let mut app = App::new_demo();
        app.move_down();
        app.open_preview();
        let text = render(&mut app, 40, 12);
        assert!(text.contains("apply"), "apply hint missing:\n{}", text);
        assert!(text.contains("cancel"), "cancel hint missing:\n{}", text);
        key(&mut app, KeyCode::Char('G'));
        let text = render(&mut app, 40, 12);
        assert!(
            text.contains("permanently"),
            "warning not reachable at scroll end:\n{}",
            text
        );
        // The exact command must be reachable by scrolling too.
        let mut found = false;
        for _ in 0..12 {
            key(&mut app, KeyCode::Char('k'));
            let text = render(&mut app, 40, 12);
            if text.contains("journalctl") {
                found = true;
                break;
            }
        }
        assert!(found, "command not reachable by scrolling");
    }

    #[test]
    fn small_help_shows_close_hint() {
        let mut app = App::new_demo();
        app.open_help();
        let text = render(&mut app, 40, 12);
        assert!(text.contains("closes"), "close hint missing:\n{}", text);
        key(&mut app, KeyCode::Char('G'));
        let text = render(&mut app, 40, 12);
        assert!(
            text.contains("full story"),
            "help end not reachable:\n{}",
            text
        );
    }

    #[test]
    fn detail_scroll_reaches_treatment() {
        let mut app = App::new_demo();
        app.move_down(); // journal, detail has a treatment block
        let text = render(&mut app, 80, 24);
        assert!(text.contains("Diagnosis"), "detail missing:\n{}", text);
        key(&mut app, KeyCode::Tab);
        assert_eq!(app.focus, Focus::Detail);
        key(&mut app, KeyCode::Char('G'));
        let text = render(&mut app, 80, 24);
        assert!(
            text.contains("preview this fix"),
            "detail end not reachable:\n{}",
            text
        );
    }

    #[test]
    fn no_color_render_has_no_colors() {
        let mut app = App::new_demo();
        app.color = false;
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| ui::draw(f, &mut app)).unwrap();
        let buf = terminal.backend().buffer();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                let cell = &buf[(x, y)];
                assert_eq!(cell.fg, Color::Reset, "fg color at {},{}", x, y);
                assert_eq!(cell.bg, Color::Reset, "bg color at {},{}", x, y);
            }
        }
        let text = buffer_text(&terminal);
        // Severity stays readable through distinct markers.
        assert!(text.contains("●"), "medium marker missing:\n{}", text);
        assert!(text.contains("○"), "low marker missing:\n{}", text);
    }

    #[test]
    fn empty_state_renders_cleanly() {
        let mut app = App::new_demo();
        app.report.findings.clear();
        app.report.score = clinic_core::ScoreReport::compute(&app.report.findings);
        app.rebuild_rows();
        let text = render(&mut app, 80, 24);
        assert!(
            text.contains("No findings"),
            "empty list missing:\n{}",
            text
        );
        assert!(
            text.contains("in perfect"),
            "empty detail missing:\n{}",
            text
        );
        assert!(text.contains("^_^"), "thriving penguin missing:\n{}", text);
    }

    #[test]
    fn q_quits_in_normal_but_cancels_in_preview() {
        let mut app = App::new_demo();
        app.move_down();
        key(&mut app, KeyCode::Enter);
        assert_eq!(app.mode, Mode::Preview);
        key(&mut app, KeyCode::Char('q'));
        assert_eq!(app.mode, Mode::Normal);
        assert!(!app.should_quit);
        key(&mut app, KeyCode::Char('q'));
        assert!(app.should_quit);
    }

    #[test]
    fn esc_and_n_cancel_preview() {
        let mut app = App::new_demo();
        app.move_down();
        key(&mut app, KeyCode::Enter);
        key(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, Mode::Normal);
        key(&mut app, KeyCode::Enter);
        key(&mut app, KeyCode::Char('n'));
        assert_eq!(app.mode, Mode::Normal);
        assert_eq!(app.pending, None);
    }

    fn select_fix_with_safety(app: &mut App, safety: Safety) {
        app.move_top();
        for _ in 0..32 {
            if app.selected_fix_safety() == Some(safety) {
                return;
            }
            app.move_down();
        }
        panic!("no {:?} fix in demo data", safety);
    }

    #[test]
    fn enter_applies_safe_fix_via_pending() {
        let mut app = App::new_demo();
        select_fix_with_safety(&mut app, Safety::Safe);
        key(&mut app, KeyCode::Enter);
        key(&mut app, KeyCode::Enter);
        assert_eq!(app.pending, Some(app::Pending::Apply));
        app.execute_pending();
        assert_eq!(app.status_kind, app::StatusKind::Success);
    }

    #[test]
    fn enter_does_not_apply_confirm_fix_but_y_does() {
        let mut app = App::new_demo();
        select_fix_with_safety(&mut app, Safety::Confirm);
        assert_eq!(app.selected_fix_safety(), Some(Safety::Confirm));
        key(&mut app, KeyCode::Enter);
        assert_eq!(app.mode, Mode::Preview);
        key(&mut app, KeyCode::Enter);
        assert_eq!(
            app.mode,
            Mode::Preview,
            "Enter must not apply a confirm fix"
        );
        assert_eq!(app.pending, None);
        assert!(app.status.contains("asks first"));
        key(&mut app, KeyCode::Char('y'));
        assert_eq!(app.pending, Some(app::Pending::Apply));
    }

    #[test]
    fn help_opens_and_closes() {
        let mut app = App::new_demo();
        key(&mut app, KeyCode::Char('?'));
        assert_eq!(app.mode, Mode::Help);
        key(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, Mode::Normal);
        key(&mut app, KeyCode::Char('?'));
        key(&mut app, KeyCode::Char('?'));
        assert_eq!(app.mode, Mode::Normal);
    }

    #[test]
    fn arrows_and_jk_move_selection() {
        let mut app = App::new_demo();
        let first = app.selected_finding().unwrap().id.clone();
        key(&mut app, KeyCode::Down);
        assert_ne!(app.selected_finding().unwrap().id, first);
        key(&mut app, KeyCode::Up);
        assert_eq!(app.selected_finding().unwrap().id, first);
        key(&mut app, KeyCode::Char('j'));
        assert_ne!(app.selected_finding().unwrap().id, first);
        key(&mut app, KeyCode::Char('k'));
        assert_eq!(app.selected_finding().unwrap().id, first);
    }

    #[test]
    fn detail_focus_scrolls_instead_of_moving() {
        let mut app = App::new_demo();
        let first = app.selected_finding().unwrap().id.clone();
        key(&mut app, KeyCode::Tab);
        key(&mut app, KeyCode::Char('j'));
        assert_eq!(app.selected_finding().unwrap().id, first);
        assert_eq!(app.detail_scroll, 1);
        key(&mut app, KeyCode::Char('h'));
        assert_eq!(app.focus, Focus::List);
        key(&mut app, KeyCode::Right);
        assert_eq!(app.focus, Focus::Detail);
    }

    #[test]
    fn undo_and_rescan_queue_pending_work() {
        let mut app = App::new_demo();
        key(&mut app, KeyCode::Char('u'));
        assert_eq!(app.pending, Some(app::Pending::Undo));
        app.execute_pending();
        assert_eq!(app.status, "Nothing to undo.");
        key(&mut app, KeyCode::Char('r'));
        assert_eq!(app.pending, Some(app::Pending::Rescan));
        app.execute_pending();
        assert!(app.status.contains("Demo rescanned"));
    }

    #[test]
    fn ctrl_c_quits_from_preview() {
        let mut app = App::new_demo();
        app.move_down();
        key(&mut app, KeyCode::Enter);
        handle_key(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert!(app.should_quit);
    }

    #[test]
    fn gauge_uses_glyphs_without_color() {
        let mut app = App::new_demo();
        app.color = false;
        let text = render(&mut app, 80, 24);
        assert!(text.contains("54%"), "gauge label missing:\n{}", text);
        assert!(text.contains("█"), "filled gauge missing:\n{}", text);
        assert!(text.contains("░"), "unfilled gauge missing:\n{}", text);
    }

    #[test]
    fn long_status_truncates_with_ellipsis() {
        let mut app = App::new_demo();
        app.set_status(
            app::StatusKind::Error,
            "Fix failed: the command exited with a very long explanation that keeps going well past what a small footer can show on two lines of text",
        );
        let text = render(&mut app, 40, 12);
        assert!(
            text.contains("Fix failed"),
            "status start missing:\n{}",
            text
        );
        assert!(text.contains("…"), "ellipsis missing:\n{}", text);
        assert!(text.contains("q quit"), "hints pushed out:\n{}", text);
    }

    #[test]
    fn narrow_score_line_keeps_mood() {
        let mut app = App::new_demo();
        let text = render(&mut app, 40, 12);
        assert!(text.contains("Sluggish"), "mood missing:\n{}", text);
        assert!(text.contains("13 findings"), "meta missing:\n{}", text);
        assert!(text.contains("boot"), "meta boot missing:\n{}", text);
    }

    #[test]
    fn page_keys_move_selection() {
        let mut app = App::new_demo();
        render(&mut app, 80, 24); // sets list_viewport from the real layout
        let start = app.selection_position().unwrap().0;
        key(&mut app, KeyCode::PageDown);
        assert!(app.selection_position().unwrap().0 > start);
        key(&mut app, KeyCode::PageUp);
        assert_eq!(app.selection_position().unwrap().0, start);
    }
}
