//! TUI application state and event handling.

use clinic_core::snapshot::{record_checkup, score_trend, ScoreTrend, SnapshotStore};
use clinic_core::{
    run_checks, CheckContext, Config, Executor, Family, Finding, Report, Safety, ScoreReport,
};
use ratatui::widgets::ListState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Normal,
    Preview,
    Help,
    Tools,
}

/// One read-only tool the interface can browse and run. The
/// name is the subcommand (`clinic <name>`); the catalog is
/// pinned against the command line by a test in clinic-cli,
/// so a new tool cannot be missing here.
#[derive(Debug, Clone, Copy)]
pub struct ToolEntry {
    pub name: &'static str,
    /// Short line for the list.
    pub blurb: &'static str,
    /// Fuller plain-language note for the detail pane.
    pub detail: &'static str,
}

pub const TOOLS: &[ToolEntry] = &[
    ToolEntry {
        name: "vitals",
        blurb: "how the machine is doing right now",
        detail: "Processor, memory, load, temperatures, and top processes, with a plain-language overall read.",
    },
    ToolEntry {
        name: "logs",
        blurb: "recent system errors, grouped and explained",
        detail: "Errors from the journal grouped so repeats count once, each with a hint and a suggested command that is printed, never run.",
    },
    ToolEntry {
        name: "net",
        blurb: "listening ports and connections, explained",
        detail: "Listening ports and active connections named by process, each with an expected or worth-a-look read, plus whether the host firewall guards the ports. Sends no traffic and does no name lookups.",
    },
    ToolEntry {
        name: "space",
        blurb: "where the disk space went",
        detail: "Scans your home folder and explains the biggest folders and files, grouped by kind. The scan can take a moment on a large home folder.",
    },
    ToolEntry {
        name: "boot",
        blurb: "how the last boot went and where the time went",
        detail: "Boot phases with their shares, the slowest units in plain words, and the critical chain the boot actually waited on.",
    },
    ToolEntry {
        name: "services",
        blurb: "what is running and what each service does",
        detail: "Running services explained, what starts at boot, and what failed. A missing size means accounting is off, not a problem.",
    },
    ToolEntry {
        name: "packages",
        blurb: "what is installed, orphans, updates, and source trust",
        detail: "Package count and sizes from the manager's own figures, the biggest packages, orphans, updates waiting in the local lists, and whether package sources still verify signatures.",
    },
    ToolEntry {
        name: "users",
        blurb: "who can log in and who holds administrator rights",
        detail: "Accounts, administrator rights, password status, and last logins. Password hashes are never read into the report.",
    },
    ToolEntry {
        name: "hardware",
        blurb: "what this machine is made of, and how its parts are holding up",
        detail: "System model, processor, memory, storage, and graphics with the driver in use, plus drive wear, battery health, temperatures and fans, memory errors, and graphics load. Serial numbers are never read.",
    },
    ToolEntry {
        name: "history",
        blurb: "how the health score has moved across checkups",
        detail: "Score trend across recorded checkups: the areas that moved, home-folder growth, and services and ports that appeared or went away.",
    },
    ToolEntry {
        name: "jobs",
        blurb: "what runs on a schedule, in plain words",
        detail: "Systemd timers, cron entries, anacron jobs, and the at queue, each schedule in plain words, with the quietly broken jobs named.",
    },
    ToolEntry {
        name: "env",
        blurb: "your shell, PATH, and startup files, explained",
        detail: "PATH folders in search order with the risky entries named, shadowed commands, startup files by size (contents never read), and the standard variables. Only named variables are shown; the full environment is never dumped.",
    },
    ToolEntry {
        name: "startup",
        blurb: "what starts when you log in, explained",
        detail: "Autostart entries from your folder and the system folders: what each one runs, which are switched off or belong to another desktop, and the dead entries whose program is gone. Entry files are read, never run.",
    },
    ToolEntry {
        name: "bundle",
        blurb: "one paste-ready support report",
        detail: "Score, machine, boot, services, packages, accounts as counts only, jobs, recent errors, and trend in one report. Private details stay out; review it before posting.",
    },
];

/// Which pane the keyboard drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    List,
    Detail,
}

/// How the status line should read. The kind drives styling and a text
/// marker, so success and failure stay distinct without color.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    Info,
    Success,
    Error,
}

/// Work that blocks (running fixes, rescanning). Keys queue it; the event
/// loop draws the busy status first, then runs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pending {
    Apply,
    Undo,
    Rescan,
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
        config: Box<Config>,
        /// Where rescans record their checkup snapshot, the
        /// same store the text checkup writes to.
        snapshots: SnapshotStore,
    },
}

pub struct App {
    pub report: Report,
    pub rows: Vec<Row>,
    pub selected: usize, // index into rows (always a Finding row when findings exist)
    /// Id of the selected finding, tracked separately so a rebuild after
    /// the report changed can find the same finding again.
    pub selected_id: Option<String>,
    pub mode: Mode,
    pub focus: Focus,
    pub status: String,
    pub status_kind: StatusKind,
    pub should_quit: bool,
    pub kind: AppKind,
    pub color: bool,
    pub pending: Option<Pending>,
    pub list_state: ListState,
    /// Visible finding rows in the list pane, set by the renderer.
    pub list_viewport: u16,
    pub detail_scroll: u16,
    pub preview_scroll: u16,
    pub help_scroll: u16,
    /// Selected row in the tools browser (index into TOOLS).
    pub tools_selected: usize,
    /// First visible row in the tools browser, kept by the renderer.
    pub tools_scroll: usize,
    /// Tool the event loop should run on the handed-back
    /// terminal (index into TOOLS). The runner itself lives
    /// in clinic-cli; the interface only asks.
    pub pending_tool: Option<usize>,
    /// Recorded scores before the current checkup, for the
    /// header trend line. Refreshed whenever a rescan
    /// records a new snapshot.
    pub trend: ScoreTrend,
}

impl App {
    pub fn new_demo() -> App {
        let report = crate::demo::demo_report();
        let mut app = App {
            report,
            rows: Vec::new(),
            selected: 0,
            selected_id: None,
            mode: Mode::Normal,
            focus: Focus::List,
            status: "Demo mode: fixes are simulated. Press Enter on a finding to preview its fix."
                .to_string(),
            status_kind: StatusKind::Info,
            should_quit: false,
            kind: AppKind::Demo {
                removed: Vec::new(),
            },
            color: color_enabled(),
            pending: None,
            list_state: ListState::default(),
            list_viewport: 10,
            detail_scroll: 0,
            preview_scroll: 0,
            help_scroll: 0,
            tools_selected: 0,
            tools_scroll: 0,
            pending_tool: None,
            trend: crate::demo::demo_trend(),
        };
        app.rebuild_rows();
        app
    }

    pub fn new_real(report: Report, executor: Executor, config: Config) -> App {
        Self::new_real_with_snapshots(report, executor, config, SnapshotStore::system())
    }

    /// Real app with an explicit snapshot store. Tests point it
    /// at a temporary file so rescans never touch the real
    /// checkup history.
    pub fn new_real_with_snapshots(
        report: Report,
        executor: Executor,
        config: Config,
        snapshots: SnapshotStore,
    ) -> App {
        let trend = score_trend(
            &snapshots.load(),
            report.score.total,
            report.generated_at_unix,
        );
        let mut app = App {
            report,
            rows: Vec::new(),
            selected: 0,
            selected_id: None,
            mode: Mode::Normal,
            focus: Focus::List,
            status: "Press Enter on a finding to preview its fix. Nothing changes without your OK."
                .to_string(),
            status_kind: StatusKind::Info,
            should_quit: false,
            kind: AppKind::Real {
                executor,
                config: Box::new(config),
                snapshots,
            },
            color: color_enabled(),
            pending: None,
            list_state: ListState::default(),
            list_viewport: 10,
            detail_scroll: 0,
            preview_scroll: 0,
            help_scroll: 0,
            tools_selected: 0,
            tools_scroll: 0,
            pending_tool: None,
            trend,
        };
        app.rebuild_rows();
        app
    }

    pub fn is_demo(&self) -> bool {
        matches!(self.kind, AppKind::Demo { .. })
    }

    /// Trash directory fix previews should name. The demo previews its
    /// own fabricated trash, so demo screens never show the real
    /// machine's home path.
    pub fn preview_trash_dir(&self) -> std::path::PathBuf {
        if self.is_demo() {
            crate::demo::demo_trash_dir()
        } else {
            clinic_core::sys::trash_dir()
        }
    }

    pub fn set_status(&mut self, kind: StatusKind, msg: impl Into<String>) {
        self.status_kind = kind;
        self.status = msg.into();
    }

    /// Rebuild the grouped rows, keeping the selection on the same finding
    /// (by id) when it still exists.
    pub fn rebuild_rows(&mut self) {
        let keep_id = self.selected_id.clone();
        let keep_row = self.selected;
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
        if self.rows.is_empty() {
            self.selected = 0;
            self.selected_id = None;
            self.list_state.select(None);
            return;
        }
        if let Some(id) = keep_id {
            if let Some(pos) = self.rows.iter().position(|r| match r {
                Row::Finding(i) => self.report.findings.get(*i).map(|f| &f.id) == Some(&id),
                Row::Header(..) => false,
            }) {
                self.selected = pos;
                self.sync_selected_id();
                return;
            }
        }
        self.selected = keep_row.min(self.rows.len() - 1);
        if matches!(self.rows.get(self.selected), Some(Row::Header(..))) {
            // Land on the next finding, or the previous one at the end.
            let before = self.selected;
            self.move_down();
            if self.selected == before {
                self.move_up();
            }
        }
        self.sync_selected_id();
    }

    fn sync_selected_id(&mut self) {
        self.selected_id = self.selected_finding().map(|f| f.id.clone());
    }

    pub fn selected_finding(&self) -> Option<&Finding> {
        match self.rows.get(self.selected) {
            Some(Row::Finding(i)) => self.report.findings.get(*i),
            _ => None,
        }
    }

    /// 1-based position of the selection among findings, for the list title.
    pub fn selection_position(&self) -> Option<(usize, usize)> {
        let total = self.report.findings.len();
        if total == 0 {
            return None;
        }
        let mut n = 0;
        for (i, row) in self.rows.iter().enumerate() {
            if matches!(row, Row::Finding(_)) {
                n += 1;
                if i == self.selected {
                    return Some((n, total));
                }
            }
        }
        None
    }

    pub fn move_down(&mut self) {
        let mut i = self.selected + 1;
        while i < self.rows.len() {
            if matches!(self.rows[i], Row::Finding(_)) {
                self.select_row(i);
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
                self.select_row(i);
                return;
            }
        }
    }

    pub fn page_down(&mut self) {
        let step = self.list_viewport.max(1) as usize;
        for _ in 0..step {
            self.move_down();
        }
    }

    pub fn page_up(&mut self) {
        let step = self.list_viewport.max(1) as usize;
        for _ in 0..step {
            self.move_up();
        }
    }

    pub fn move_top(&mut self) {
        if let Some(pos) = self.rows.iter().position(|r| matches!(r, Row::Finding(_))) {
            self.select_row(pos);
        }
    }

    pub fn move_bottom(&mut self) {
        if let Some(pos) = self.rows.iter().rposition(|r| matches!(r, Row::Finding(_))) {
            self.select_row(pos);
        }
    }

    fn select_row(&mut self, row: usize) {
        if self.selected != row {
            self.selected = row;
            self.detail_scroll = 0;
        }
        self.sync_selected_id();
    }

    pub fn toggle_focus(&mut self) {
        self.focus = match self.focus {
            Focus::List => Focus::Detail,
            Focus::Detail => Focus::List,
        };
    }

    pub fn scroll_detail(&mut self, delta: i32) {
        self.detail_scroll = scroll_by(self.detail_scroll, delta);
    }

    pub fn scroll_preview(&mut self, delta: i32) {
        self.preview_scroll = scroll_by(self.preview_scroll, delta);
    }

    pub fn scroll_help(&mut self, delta: i32) {
        self.help_scroll = scroll_by(self.help_scroll, delta);
    }

    /// Enter pressed: open the fix preview (or explain why there is none).
    pub fn open_preview(&mut self) {
        match self.selected_finding() {
            Some(f) if f.fix.is_some() => {
                self.mode = Mode::Preview;
                self.preview_scroll = 0;
            }
            Some(_) => {
                self.set_status(
                    StatusKind::Info,
                    "No automatic fix for this one; the explanation says what to do.",
                );
            }
            None => {
                self.set_status(
                    StatusKind::Info,
                    "No findings to preview. Press r to rescan.",
                );
            }
        }
    }

    pub fn open_help(&mut self) {
        self.mode = Mode::Help;
        self.help_scroll = 0;
    }

    pub fn open_tools(&mut self) {
        self.mode = Mode::Tools;
    }

    pub fn selected_tool(&self) -> &'static ToolEntry {
        &TOOLS[self.tools_selected.min(TOOLS.len() - 1)]
    }

    pub fn tools_move_down(&mut self) {
        self.tools_selected = (self.tools_selected + 1).min(TOOLS.len() - 1);
    }

    pub fn tools_move_up(&mut self) {
        self.tools_selected = self.tools_selected.saturating_sub(1);
    }

    pub fn tools_page_down(&mut self) {
        self.tools_selected = (self.tools_selected + 5).min(TOOLS.len() - 1);
    }

    pub fn tools_page_up(&mut self) {
        self.tools_selected = self.tools_selected.saturating_sub(5);
    }

    pub fn tools_top(&mut self) {
        self.tools_selected = 0;
    }

    pub fn tools_bottom(&mut self) {
        self.tools_selected = TOOLS.len() - 1;
    }

    /// Enter in the tools browser: queue the selected tool
    /// for the event loop, which hands the terminal back,
    /// runs it, and returns here. The demo runs nothing and
    /// says where the real command lives instead.
    pub fn request_tool(&mut self) {
        let tool = self.selected_tool();
        if self.is_demo() {
            self.set_status(
                StatusKind::Info,
                format!(
                    "Demo mode runs no tools. In a terminal: clinic {}",
                    tool.name
                ),
            );
            return;
        }
        self.pending_tool = Some(self.tools_selected);
        self.set_status(StatusKind::Info, format!("Running clinic {}...", tool.name));
    }

    /// Take the queued tool, if any. The event loop calls
    /// this after drawing, like execute_pending.
    pub fn take_pending_tool(&mut self) -> Option<&'static ToolEntry> {
        self.pending_tool.take().map(|i| &TOOLS[i])
    }

    /// Record a finished tool run. The browser stays open
    /// so another tool can run right away.
    pub fn tool_finished(&mut self, tool: &ToolEntry, ok: bool) {
        if ok {
            self.set_status(
                StatusKind::Success,
                format!(
                    "Ran clinic {}. Press t for tools, Esc to go back.",
                    tool.name
                ),
            );
        } else {
            self.set_status(
                StatusKind::Error,
                format!(
                    "clinic {} did not finish cleanly; its output said why.",
                    tool.name
                ),
            );
        }
    }

    /// Queue the fix shown in the preview. Runs on the next loop pass,
    /// after the busy status has been drawn.
    pub fn request_apply(&mut self) {
        self.mode = Mode::Normal;
        self.pending = Some(Pending::Apply);
        self.set_status(StatusKind::Info, "Applying fix...");
    }

    pub fn request_undo(&mut self) {
        self.pending = Some(Pending::Undo);
        self.set_status(StatusKind::Info, "Undoing last fix...");
    }

    pub fn request_rescan(&mut self) {
        self.pending = Some(Pending::Rescan);
        self.set_status(StatusKind::Info, "Rescanning...");
    }

    /// Run queued work. The event loop suspends the terminal first for
    /// real fixes, so a sudo password prompt stays usable.
    pub fn execute_pending(&mut self) {
        match self.pending.take() {
            Some(Pending::Apply) => self.confirm_apply(),
            Some(Pending::Undo) => self.undo(),
            Some(Pending::Rescan) => self.rescan(),
            None => {}
        }
    }

    /// True when queued work may prompt on the terminal (real apply/undo).
    pub fn pending_needs_terminal(&self) -> bool {
        matches!(self.pending, Some(Pending::Apply) | Some(Pending::Undo)) && !self.is_demo()
    }

    /// Apply the selected finding's fix now. Only reached from the
    /// preview confirmation (Enter for safe fixes, y for all fixes).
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
                let msg = format!(
                    "Demo: applied \"{}\". Score is now {}. Press u to undo.",
                    plan.title, self.report.score.total
                );
                self.set_status(StatusKind::Success, msg);
                self.rebuild_rows();
            }
            AppKind::Real { executor, .. } => {
                let now = clinic_core::sys::now_unix();
                match executor.apply(&plan, &finding.id, now) {
                    Ok(_) => {
                        self.rescan_quiet();
                        let msg = format!(
                            "Applied \"{}\". Score is now {}. Press u to undo.",
                            plan.title, self.report.score.total
                        );
                        self.set_status(StatusKind::Success, msg);
                    }
                    Err(e) => {
                        self.set_status(StatusKind::Error, format!("Fix failed: {}", e));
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
                    self.set_status(
                        StatusKind::Success,
                        format!("Demo: undid fix for \"{}\".", title),
                    );
                    self.rebuild_rows();
                } else {
                    self.set_status(StatusKind::Info, "Nothing to undo.");
                }
            }
            AppKind::Real { executor, .. } => match executor.undo_last() {
                Ok(report) => {
                    self.rescan_quiet();
                    let mut msg = format!("Undid \"{}\".", report.record.title);
                    if report.record.has_irreversible() {
                        msg.push_str(" Some steps were not reversible; see the undo log.");
                    }
                    self.set_status(StatusKind::Success, msg);
                }
                Err(clinic_core::ExecError::NothingToUndo) => {
                    self.set_status(StatusKind::Info, "Nothing to undo.");
                }
                Err(e) => {
                    self.set_status(StatusKind::Error, format!("Undo failed: {}", e));
                }
            },
        }
    }

    pub fn rescan(&mut self) {
        self.rescan_quiet();
        if self.is_demo() {
            self.set_status(StatusKind::Info, "Demo rescanned. Simulated fixes cleared.");
        } else {
            let msg = format!(
                "Rescan done. Score {}/100, {} finding(s).",
                self.report.score.total,
                self.report.findings.len()
            );
            self.set_status(StatusKind::Success, msg);
        }
    }

    /// Install a fresh report after a rescan. A real rescan
    /// records its snapshot exactly like a text checkup, so
    /// fixes applied and undone in the interface reach
    /// `clinic history`; the demo records nothing.
    fn finish_rescan(&mut self, mut report: Report, home: &std::path::Path) {
        if let AppKind::Real { snapshots, .. } = &self.kind {
            record_checkup(&mut report, home, snapshots);
            self.trend = score_trend(
                &snapshots.load(),
                report.score.total,
                report.generated_at_unix,
            );
        }
        self.report = report;
        self.rebuild_rows();
    }

    fn rescan_quiet(&mut self) {
        match &self.kind {
            AppKind::Demo { .. } => {
                self.report = crate::demo::demo_report();
                self.trend = crate::demo::demo_trend();
                if let AppKind::Demo { removed } = &mut self.kind {
                    removed.clear();
                }
                self.rebuild_rows();
            }
            AppKind::Real { config, .. } => {
                let ctx = CheckContext::system((**config).clone());
                let report = run_checks(&clinic_checks::all_checks(), &ctx);
                self.finish_rescan(report, &ctx.home);
            }
        }
    }

    /// Safety of the selected fix, if any. Confirm fixes need an explicit
    /// y in the preview; Enter alone does not apply them.
    pub fn selected_fix_safety(&self) -> Option<Safety> {
        self.selected_finding()
            .and_then(|f| f.fix.as_ref())
            .map(|p| p.safety)
    }
}

fn scroll_by(current: u16, delta: i32) -> u16 {
    let next = current as i32 + delta;
    next.clamp(0, u16::MAX as i32) as u16
}

fn color_enabled() -> bool {
    color_enabled_from(
        std::env::var_os("NO_COLOR").is_some(),
        std::env::var("TERM").ok().as_deref(),
        std::env::var("CLICOLOR").ok().as_deref(),
    )
}

/// Color is on unless NO_COLOR is set (any value, per the NO_COLOR spec),
/// TERM is dumb, or CLICOLOR is 0.
fn color_enabled_from(no_color: bool, term: Option<&str>, clicolor: Option<&str>) -> bool {
    if no_color {
        return false;
    }
    if term == Some("dumb") {
        return false;
    }
    if clicolor == Some("0") {
        return false;
    }
    true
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
    fn demo_previews_name_the_demo_trash_not_the_real_home() {
        let app = App::new_demo();
        assert_eq!(app.preview_trash_dir(), crate::demo::demo_trash_dir());
        let trash_fix = app
            .report
            .findings
            .iter()
            .filter_map(|f| f.fix.as_ref())
            .find(|fix| {
                fix.steps
                    .iter()
                    .any(|s| matches!(s, clinic_core::FixStep::Trash { .. }))
            })
            .expect("demo has a trash fix");
        let lines = trash_fix.preview_with_trash(&app.preview_trash_dir());
        assert!(
            lines
                .iter()
                .all(|l| l.contains("/home/me/.local/share/Trash/files")),
            "demo preview lines: {lines:?}"
        );
        let real = clinic_core::sys::trash_dir()
            .join("files")
            .display()
            .to_string();
        assert!(lines.iter().all(|l| !l.contains(&real)));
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
        assert_eq!(app.status_kind, StatusKind::Success);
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

    #[test]
    fn selection_change_resets_detail_scroll() {
        let mut app = App::new_demo();
        app.scroll_detail(5);
        assert_eq!(app.detail_scroll, 5);
        app.move_down();
        assert_eq!(app.detail_scroll, 0);
    }

    #[test]
    fn page_moves_by_viewport() {
        let mut app = App::new_demo();
        app.list_viewport = 3;
        let (start, _) = app.selection_position().unwrap();
        app.page_down();
        let (after, _) = app.selection_position().unwrap();
        assert_eq!(after, start + 3);
        app.page_up();
        assert_eq!(app.selection_position().unwrap().0, start);
    }

    #[test]
    fn selection_preserved_by_id_across_rebuild() {
        let mut app = App::new_demo();
        app.move_down(); // journal
        app.move_down(); // docker
        let docker = app.selected_finding().unwrap().id.clone();
        // Remove an earlier finding, as a rescan after a fix would.
        app.report.findings.retain(|f| f.id != "journal-size");
        app.rebuild_rows();
        assert_eq!(app.selected_finding().unwrap().id, docker);
    }

    #[test]
    fn pending_apply_runs_on_execute() {
        let mut app = App::new_demo();
        let before = app.report.score.total;
        app.move_down();
        app.open_preview();
        app.request_apply();
        assert_eq!(app.pending, Some(Pending::Apply));
        assert_eq!(app.report.score.total, before, "nothing applied yet");
        app.execute_pending();
        assert_eq!(app.pending, None);
        assert!(app.report.score.total > before);
    }

    #[test]
    fn undo_with_nothing_to_undo_is_info() {
        let mut app = App::new_demo();
        app.undo();
        assert_eq!(app.status, "Nothing to undo.");
        assert_eq!(app.status_kind, StatusKind::Info);
    }

    #[test]
    fn open_preview_without_findings_explains() {
        let mut app = App::new_demo();
        app.report.findings.clear();
        app.rebuild_rows();
        app.open_preview();
        assert_eq!(app.mode, Mode::Normal);
        assert!(app.status.contains("No findings"));
    }

    #[test]
    fn demo_rescan_clears_simulated_fixes() {
        let mut app = App::new_demo();
        let before = app.report.score.total;
        app.move_down();
        app.open_preview();
        app.confirm_apply();
        assert!(app.report.score.total > before);
        app.rescan();
        assert_eq!(app.report.score.total, before);
        assert!(app.status.contains("Demo rescanned"));
    }

    #[test]
    fn tools_browser_moves_and_clamps() {
        let mut app = App::new_demo();
        app.open_tools();
        assert_eq!(app.mode, Mode::Tools);
        assert_eq!(app.selected_tool().name, "vitals");
        app.tools_move_down();
        assert_eq!(app.selected_tool().name, "logs");
        app.tools_move_up();
        app.tools_move_up();
        assert_eq!(app.selected_tool().name, "vitals", "clamped at the top");
        app.tools_bottom();
        assert_eq!(app.selected_tool().name, "bundle");
        app.tools_move_down();
        assert_eq!(app.selected_tool().name, "bundle", "clamped at the bottom");
        app.tools_top();
        app.tools_page_down();
        assert_eq!(app.tools_selected, 5);
        app.tools_page_up();
        assert_eq!(app.tools_selected, 0);
    }

    #[test]
    fn demo_tool_request_runs_nothing() {
        let mut app = App::new_demo();
        app.open_tools();
        app.tools_bottom();
        app.request_tool();
        assert_eq!(app.pending_tool, None);
        assert!(
            app.status.contains("clinic bundle"),
            "status names the real command: {}",
            app.status
        );
    }

    #[test]
    fn real_tool_request_queues_for_the_event_loop() {
        let tmp = tempfile::tempdir().unwrap();
        let mut app = App::new_real_with_snapshots(
            crate::demo::demo_report(),
            Executor::system(Vec::new()),
            Config::default(),
            SnapshotStore::at(tmp.path().join("snapshots.json")),
        );
        app.open_tools();
        app.tools_move_down();
        app.tools_move_down();
        app.request_tool();
        let tool = app.take_pending_tool().expect("tool queued");
        assert_eq!(tool.name, "net");
        assert_eq!(app.pending_tool, None, "taken once");
        app.tool_finished(tool, true);
        assert_eq!(app.status_kind, StatusKind::Success);
        assert!(app.status.contains("clinic net"));
        assert_eq!(app.mode, Mode::Tools, "browser stays open after a run");
    }

    #[test]
    fn real_rescan_records_a_snapshot_like_a_text_checkup() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let store = SnapshotStore::at(tmp.path().join("snapshots.json"));
        let mut app = App::new_real_with_snapshots(
            crate::demo::demo_report(),
            Executor::system(Vec::new()),
            Config::default(),
            SnapshotStore::at(tmp.path().join("snapshots.json")),
        );

        app.finish_rescan(crate::demo::demo_report(), &home);
        assert_eq!(store.load().len(), 1, "rescan recorded one snapshot");
        assert!(
            app.report.changes.is_empty(),
            "first record has no previous"
        );

        let mut improved = crate::demo::demo_report();
        improved.score.total = 99;
        app.finish_rescan(improved, &home);
        assert_eq!(store.load().len(), 2);
        assert!(
            app.report.changes.iter().any(|l| l.contains("-> 99")),
            "change lines ride the rescanned report: {:?}",
            app.report.changes
        );
        // The header trend follows the recorded history:
        // the first rescan is the previous checkup now.
        assert_eq!(app.trend.points(99), vec![54, 99]);
        assert_eq!(app.trend.delta(99), Some(45));
    }

    #[test]
    fn demo_rescan_records_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let mut app = App::new_demo();
        let mut report = crate::demo::demo_report();
        report.changes = vec!["demo line".to_string()];
        app.finish_rescan(report, tmp.path());
        assert_eq!(
            app.report.changes,
            vec!["demo line".to_string()],
            "demo keeps its canned changes and writes no snapshot"
        );
    }

    #[test]
    fn color_rules() {
        assert!(color_enabled_from(false, Some("xterm-256color"), None));
        assert!(!color_enabled_from(true, Some("xterm-256color"), None));
        assert!(!color_enabled_from(false, Some("dumb"), None));
        assert!(!color_enabled_from(false, Some("xterm"), Some("0")));
        assert!(color_enabled_from(false, None, Some("1")));
    }
}
