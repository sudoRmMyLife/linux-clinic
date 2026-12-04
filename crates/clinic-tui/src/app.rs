//! TUI application state and event handling.

use clinic_core::{
    run_checks, CheckContext, Config, Executor, Family, Finding, Report, ScoreReport,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Normal,
    Preview,
    Help,
}

/// One row in the findings list: a group header or a finding.
#[derive(Debug, Clone)]
pub enum Row {
    Header(Family, usize),
    Finding(usize), // index into report.findings
}

pub enum AppKind {
    Demo {
        /// Findings removed by simulated fixes, for demo undo.
        removed: Vec<(usize, Finding)>,
    },
    Real {
        executor: Executor,
        config: Config,
    },
}

pub struct App {
    pub report: Report,
    pub rows: Vec<Row>,
    pub selected: usize, // index into rows (always a Finding row when findings exist)
    pub mode: Mode,
    pub status: String,
    pub should_quit: bool,
    pub kind: AppKind,
    pub color: bool,
}

impl App {
    pub fn new_demo() -> App {
        let report = crate::demo::demo_report();
        let mut app = App {
            report,
            rows: Vec::new(),
            selected: 0,
            mode: Mode::Normal,
            status: "Demo mode: fixes are simulated. Press Enter on a finding to preview its fix."
                .to_string(),
            should_quit: false,
            kind: AppKind::Demo {
                removed: Vec::new(),
            },
            color: color_enabled(),
        };
        app.rebuild_rows();
        app
    }

    pub fn new_real(report: Report, executor: Executor, config: Config) -> App {
        let mut app = App {
            report,
            rows: Vec::new(),
            selected: 0,
            mode: Mode::Normal,
            status: "Press Enter on a finding to preview its fix. Nothing changes without your OK."
                .to_string(),
            should_quit: false,
            kind: AppKind::Real { executor, config },
            color: color_enabled(),
        };
        app.rebuild_rows();
        app
    }

    pub fn is_demo(&self) -> bool {
        matches!(self.kind, AppKind::Demo { .. })
    }

    pub fn rebuild_rows(&mut self) {
        self.rows.clear();
        for family in Family::all() {
            let idxs: Vec<usize> = self
                .report
                .findings
                .iter()
                .enumerate()
                .filter(|(_, f)| f.family == family)
                .map(|(i, _)| i)
                .collect();
            if idxs.is_empty() {
                continue;
            }
            self.rows.push(Row::Header(family, idxs.len()));
            for i in idxs {
                self.rows.push(Row::Finding(i));
            }
        }
        // Keep selection on a finding row.
        if self.selected >= self.rows.len() {
            self.selected = self.rows.len().saturating_sub(1);
        }
        if matches!(self.rows.get(self.selected), Some(Row::Header(..))) {
            self.move_down();
        }
    }

    pub fn selected_finding(&self) -> Option<&Finding> {
        match self.rows.get(self.selected) {
            Some(Row::Finding(i)) => self.report.findings.get(*i),
            _ => None,
        }
    }

    pub fn move_down(&mut self) {
        let mut i = self.selected + 1;
        while i < self.rows.len() {
            if matches!(self.rows[i], Row::Finding(_)) {
                self.selected = i;
                return;
            }
            i += 1;
        }
    }

    pub fn move_up(&mut self) {
        let mut i = self.selected;
        while i > 0 {
            i -= 1;
            if matches!(self.rows[i], Row::Finding(_)) {
                self.selected = i;
                return;
            }
        }
    }

    pub fn move_top(&mut self) {
        self.selected = 0;
        if matches!(self.rows.first(), Some(Row::Header(..))) {
            self.move_down();
        }
    }

    pub fn move_bottom(&mut self) {
        self.selected = self.rows.len().saturating_sub(1);
        if matches!(self.rows.get(self.selected), Some(Row::Header(..))) {
            self.move_up();
        }
    }

    /// Enter pressed: open the fix preview (or explain why there is none).
    pub fn open_preview(&mut self) {
        match self.selected_finding() {
            Some(f) if f.fix.is_some() => {
                self.mode = Mode::Preview;
            }
            Some(_) => {
                self.status =
                    "No automatic fix for this one; the explanation says what to do.".to_string();
            }
            None => {}
        }
    }

    /// Confirm in preview modal: apply the fix.
    pub fn confirm_apply(&mut self) {
        self.mode = Mode::Normal;
        let finding = match self.selected_finding().cloned() {
            Some(f) => f,
            None => return,
        };
        let plan = match &finding.fix {
            Some(p) => p.clone(),
            None => return,
        };
        match &mut self.kind {
            AppKind::Demo { removed } => {
                if let Some(pos) = self.report.findings.iter().position(|f| f.id == finding.id) {
                    let f = self.report.findings.remove(pos);
                    removed.push((pos, f));
                }
                self.report.score = ScoreReport::compute(&self.report.findings);
                self.status = format!(
                    "Demo: applied \"{}\". Score is now {}. (u to undo)",
                    plan.title, self.report.score.total
                );
                self.rebuild_rows();
            }
            AppKind::Real { executor, .. } => {
                let now = clinic_core::sys::now_unix();
                match executor.apply(&plan, &finding.id, now) {
                    Ok(_) => {
                        self.status = format!("Applied \"{}\". Rescanning...", plan.title);
                        self.rescan();
                        self.status = format!(
                            "Applied \"{}\". Score is now {}. Press u to undo.",
                            plan.title, self.report.score.total
                        );
                    }
                    Err(e) => {
                        self.status = format!("Fix failed: {}", e);
                    }
                }
            }
        }
    }

    pub fn undo(&mut self) {
        match &mut self.kind {
            AppKind::Demo { removed } => {
                if let Some((pos, f)) = removed.pop() {
                    let title = f.title.clone();
                    let pos = pos.min(self.report.findings.len());
                    self.report.findings.insert(pos, f);
                    self.report.score = ScoreReport::compute(&self.report.findings);
                    self.status = format!("Demo: undid fix for \"{}\".", title);
                    self.rebuild_rows();
                } else {
                    self.status = "Nothing to undo.".to_string();
                }
            }
            AppKind::Real { executor, .. } => match executor.undo_last() {
                Ok(report) => {
                    self.rescan();
                    let mut msg = format!("Undid \"{}\".", report.record.title);
                    if report.record.has_irreversible() {
                        msg.push_str(" (Some steps were not reversible; see notes.)");
                    }
                    self.status = msg;
                }
                Err(e) => {
                    self.status = format!("Undo failed: {}", e);
                }
            },
        }
    }

    pub fn rescan(&mut self) {
        match &self.kind {
            AppKind::Demo { .. } => {
                self.report = crate::demo::demo_report();
                if let AppKind::Demo { removed } = &mut self.kind {
                    removed.clear();
                }
                self.status = "Demo reset.".to_string();
                self.rebuild_rows();
            }
            AppKind::Real { config, .. } => {
                let ctx = CheckContext::system(config.clone());
                self.report = run_checks(&clinic_checks::all_checks(), &ctx);
                self.rebuild_rows();
            }
        }
    }
}

fn color_enabled() -> bool {
    std::env::var_os("NO_COLOR").is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_starts_with_findings_and_selection() {
        let app = App::new_demo();
        assert!(!app.report.findings.is_empty());
        assert!(app.selected_finding().is_some());
        assert!(app.report.score.total < 100);
        assert!(app.report.score.total >= 40);
    }

    #[test]
    fn demo_apply_raises_score_and_undo_restores() {
        let mut app = App::new_demo();
        let before = app.report.score.total;
        app.move_down(); // journal finding (first one has no fix)
        app.open_preview();
        assert_eq!(app.mode, Mode::Preview);
        app.confirm_apply();
        assert!(app.report.score.total > before);
        app.undo();
        assert_eq!(app.report.score.total, before);
    }

    #[test]
    fn navigation_skips_headers() {
        let mut app = App::new_demo();
        app.move_top();
        let first = app.selected_finding().unwrap().id.clone();
        app.move_down();
        assert_ne!(app.selected_finding().unwrap().id, first);
        app.move_up();
        assert_eq!(app.selected_finding().unwrap().id, first);
        app.move_bottom();
        assert!(app.selected_finding().is_some());
    }
}
