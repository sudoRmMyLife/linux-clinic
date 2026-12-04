//! Linux Clinic terminal UI (ratatui + crossterm).

pub mod app;
pub mod demo;
pub mod ui;

use std::io::{self, Stdout};

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use app::{App, Mode};

/// Run the TUI until the user quits.
pub fn run(mut app: App) -> Result<()> {
    install_panic_hook();
    let mut terminal = setup_terminal()?;
    let result = event_loop(&mut terminal, &mut app);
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

fn event_loop(terminal: &mut Terminal<CrosstermBackend<Stdout>>, app: &mut App) -> Result<()> {
    loop {
        terminal.draw(|frame| ui::draw(frame, app))?;
        if app.should_quit {
            return Ok(());
        }
        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            handle_key(app, key.code, key.modifiers);
        }
    }
}

fn handle_key(app: &mut App, code: KeyCode, modifiers: KeyModifiers) {
    if modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
        app.should_quit = true;
        return;
    }
    match app.mode {
        Mode::Normal => match code {
            KeyCode::Char('q') => app.should_quit = true,
            KeyCode::Char('j') | KeyCode::Down => app.move_down(),
            KeyCode::Char('k') | KeyCode::Up => app.move_up(),
            KeyCode::Char('g') | KeyCode::Home => app.move_top(),
            KeyCode::Char('G') | KeyCode::End => app.move_bottom(),
            KeyCode::Enter => app.open_preview(),
            KeyCode::Char('u') => app.undo(),
            KeyCode::Char('r') => app.rescan(),
            KeyCode::Char('?') => app.mode = Mode::Help,
            _ => {}
        },
        Mode::Preview => match code {
            KeyCode::Enter | KeyCode::Char('y') => app.confirm_apply(),
            KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('q') => app.mode = Mode::Normal,
            _ => {}
        },
        Mode::Help => match code {
            KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Enter => {
                app.mode = Mode::Normal
            }
            _ => {}
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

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

    #[test]
    fn renders_demo_at_80x24() {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        let app = App::new_demo();
        terminal.draw(|f| ui::draw(f, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("Linux Clinic"), "header missing:\n{}", text);
        assert!(text.contains("Health score"), "score missing:\n{}", text);
        assert!(text.contains("Findings"), "list missing:\n{}", text);
        assert!(text.contains("Diagnosis"), "detail missing:\n{}", text);
    }

    #[test]
    fn renders_preview_modal() {
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = App::new_demo();
        app.move_down(); // journal finding has a fix
        app.open_preview();
        terminal.draw(|f| ui::draw(f, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("Fix preview"), "modal missing:\n{}", text);
        assert!(
            text.contains("Exactly these commands"),
            "modal body missing:\n{}",
            text
        );
    }

    #[test]
    fn renders_at_120x40() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let app = App::new_demo();
        terminal.draw(|f| ui::draw(f, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("Take your penguin to the vet."));
        assert!(text.contains("journal") || text.contains("Journal"));
    }
}
