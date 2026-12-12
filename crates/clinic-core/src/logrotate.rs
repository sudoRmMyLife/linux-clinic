//! Log rotation: will the logs the machine promises
//! to rotate actually rotate?
//!
//! Almost every Linux machine rotates its logs with
//! logrotate: /etc/logrotate.conf holds the global
//! rules and includes /etc/logrotate.d, where each
//! package drops a snippet naming its log files and
//! how to rotate them. The setup goes stale in
//! silence. A service is removed or its log moves,
//! and the snippet still names the old path. Without
//! `missingok`, logrotate reports an error for that
//! path at every run and the rotation the snippet
//! promised does not happen, so the log that replaced
//! it grows without bound until the disk or the
//! journal check complains, months later. The same
//! quiet failure follows a missing include, an
//! `olddir` folder that was deleted, a log path
//! claimed by two snippets (logrotate refuses the
//! duplicate), a rotate script naming a helper
//! program that was uninstalled, and a block that was
//! never closed.
//!
//! This module reads the configuration the way
//! logrotate reads it and judges only proven states:
//!
//! - The main file is /etc/logrotate.conf; `include`
//!   lines are followed into files and folders, with
//!   the taboo suffixes logrotate skips in an included
//!   folder (`.rpmsave`, `.dpkg-old`, `.disabled`, a
//!   trailing `~`, and friends) left unjudged, because
//!   logrotate never reads them. Snippets sitting in
//!   /etc/logrotate.d with no main file to include
//!   them are a fault of their own: nothing ever reads
//!   them. No main file and no snippets is healthy:
//!   this machine does not rotate logs this way.
//! - A log path in a block is judged by existence. A
//!   glob pattern in the last path component is
//!   judged against its folder's listing. A missing
//!   path scores only when neither the block nor the
//!   globals in force say `missingok`, because
//!   `missingok` is the owner saying the log may
//!   legitimately be absent. Paths on removable
//!   mounts (/media, /run/media, /mnt), relative
//!   paths, and globs in a folder component count as
//!   unjudgeable, never as faults.
//! - An `include` naming a file or folder that does
//!   not exist, and an absolute `olddir` folder that
//!   does not exist, are faults: logrotate errors on
//!   both and the rotation they belong to does not
//!   happen as written.
//! - The same log path claimed by two blocks is a
//!   fault, because logrotate refuses a duplicate log
//!   entry. A block that is never closed, a closing
//!   brace with no block, and an `endscript` with no
//!   script are faults of their own.
//! - Inside a rotate script (postrotate, prerotate,
//!   firstaction, lastaction, preremove), a line whose
//!   first word is an absolute program path is judged
//!   as a regular executable file. Bare names, shell
//!   conditionals, and anything else a shell might do
//!   are unjudgeable, and script arguments are never
//!   carried.
//! - A container and a configuration file that cannot
//!   be read read as unknown with the reason named.
//!
//! The logrotate check scores this summary; `clinic
//! logs` carries the same summary beside the error
//! digest, because unrotated logs are where the
//! errors pile up, so the tool and the checkup never
//! disagree. Log contents are never read, only
//! whether the named paths exist.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;
use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The
/// logs report treats this exact text as "not
/// collected".
pub const NOT_COLLECTED: &str = "Log rotation was not collected for this report.";

/// Most faults listed in the summary; the rest are
/// counted in `hidden_faults`.
const MAX_FAULTS: usize = 10;

/// Configuration files examined at most, includes
/// counted. A real setup holds a few dozen snippets;
/// past the bound the rest count as unjudgeable
/// rather than scanning without bound.
const MAX_FILES: usize = 128;

/// Blocks and log paths examined at most.
const MAX_BLOCKS: usize = 512;
const MAX_PATHS: usize = 1024;

/// One configuration file is read at most this far.
/// A longer file counts as unreadable instead of
/// being judged on a truncated read.
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// Suffixes logrotate skips in an included folder by
/// default (its taboo extensions), plus a trailing
/// tilde. Files with these names are never read, so
/// they are never judged.
const TABOO_SUFFIXES: &[&str] = &[
    ".rpmsave",
    ".rpmorig",
    ".rpmnew",
    ".dpkg-old",
    ".dpkg-dist",
    ".dpkg-new",
    ".disabled",
    ".swp",
    ".cfsaved",
    "~",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogrotateState {
    /// Every judged path exists, or no rotation is
    /// configured this way.
    Healthy,
    /// A proven fault: rotation as written does not
    /// happen for at least one log.
    Broken,
    /// The configuration could not be judged.
    #[default]
    Unknown,
}

impl LogrotateState {
    pub fn label(&self) -> &'static str {
        match self {
            LogrotateState::Healthy => "healthy",
            LogrotateState::Broken => "broken",
            LogrotateState::Unknown => "could not be verified",
        }
    }
}

/// What kind of fault one line names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogrotateFaultKind {
    /// Snippets wait in /etc/logrotate.d but no
    /// /etc/logrotate.conf includes them.
    MissingMainConfig,
    /// A log path (or glob pattern) in a block names
    /// nothing that exists, with no `missingok` to
    /// excuse it.
    MissingLogPath,
    /// An `include` line names a file or folder that
    /// does not exist.
    MissingInclude,
    /// An absolute `olddir` folder does not exist.
    MissingOlddir,
    /// Two blocks claim the same log path.
    DuplicateLogPath,
    /// A rotate script names an absolute program
    /// path that does not exist.
    MissingScriptProgram,
    /// A rotate script names a program that exists
    /// but cannot run.
    ScriptProgramNotExecutable,
    /// A block never closed, a stray closing brace,
    /// or an `endscript` with no script.
    UnreadableConfig,
}

/// One proven fault in the logrotate configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogrotateFault {
    pub kind: LogrotateFaultKind,
    /// The configuration file the fault sits in, as
    /// the machine names it.
    pub file: String,
    /// 1-based line number in that file, when the
    /// fault sits on one line.
    pub line: Option<u64>,
    /// The path the fault is about, as written.
    pub subject: Option<String>,
    /// The fault in plain words.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogrotateSummary {
    pub state: LogrotateState,
    /// Proven faults, in the order read, at most 10.
    pub faults: Vec<LogrotateFault>,
    /// Faults beyond the cap.
    pub hidden_faults: usize,
    /// Configuration files read, includes counted.
    pub files_total: usize,
    /// Rotation blocks read.
    pub blocks_total: usize,
    /// Log paths named in blocks.
    pub paths_total: usize,
    /// Log paths judged by existence or excused by
    /// `missingok`.
    pub paths_checked: usize,
    /// Log paths a `missingok` rule allows to be
    /// absent, counted so the quiet is explained.
    pub paths_may_be_absent: usize,
    /// Paths and lines that could not be judged
    /// either way (removable mounts, relative paths,
    /// folder globs, entries past the scan bounds).
    /// Counted, never faulted.
    pub unjudgeable: usize,
    pub detail: String,
}

impl Default for LogrotateSummary {
    fn default() -> Self {
        LogrotateSummary {
            state: LogrotateState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            files_total: 0,
            blocks_total: 0,
            paths_total: 0,
            paths_checked: 0,
            paths_may_be_absent: 0,
            unjudgeable: 0,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

impl LogrotateSummary {
    /// Total proven faults, listed plus hidden.
    pub fn fault_count(&self) -> usize {
        self.faults.len() + self.hidden_faults
    }

    fn unknown(detail: String) -> Self {
        LogrotateSummary {
            detail,
            ..LogrotateSummary::default()
        }
    }
}

/// Collect the logrotate summary for the real system.
pub fn collect_logrotate() -> LogrotateSummary {
    evaluate(Path::new("/"), in_container())
}

/// The global rules in force while reading. A block
/// starts from these and its own directives override.
#[derive(Debug, Clone, Copy, Default)]
struct Globals {
    missingok: bool,
}

struct Judge<'a> {
    root: &'a Path,
    faults: Vec<LogrotateFault>,
    files_total: usize,
    blocks_total: usize,
    paths_total: usize,
    paths_checked: usize,
    paths_may_be_absent: usize,
    unjudgeable: usize,
    seen_paths: HashSet<String>,
    seen_files: HashSet<PathBuf>,
    unreadable: Option<String>,
}

impl Judge<'_> {
    fn fault(
        &mut self,
        kind: LogrotateFaultKind,
        file: &str,
        line: Option<u64>,
        subject: Option<String>,
        detail: String,
    ) {
        self.faults.push(LogrotateFault {
            kind,
            file: sys::sanitize_display(file),
            line,
            subject: subject.map(|s| sys::sanitize_display(&s)),
            detail,
        });
    }

    /// The filesystem path under the root for an
    /// absolute path as written.
    fn under_root(&self, written: &str) -> PathBuf {
        self.root.join(written.trim_start_matches('/'))
    }

    /// Whether a written absolute path exists.
    /// `None` when existence cannot be proven either
    /// way (a permission wall, for example).
    fn exists(&self, written: &str) -> Option<bool> {
        match std::fs::metadata(self.under_root(written)) {
            Ok(_) => Some(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
            Err(_) => None,
        }
    }
}

pub fn evaluate(root: &Path, container: bool) -> LogrotateSummary {
    if container {
        return LogrotateSummary::unknown(
            "Running in a container; the host owns log rotation, so the configuration is not judged."
                .to_string(),
        );
    }

    let main = root.join("etc/logrotate.conf");
    let snippet_dir = root.join("etc/logrotate.d");
    if std::fs::symlink_metadata(&main).is_err() {
        let snippets = snippet_files(&snippet_dir);
        if snippets.is_empty() {
            return LogrotateSummary {
                state: LogrotateState::Healthy,
                detail: "No /etc/logrotate.conf and no snippets in /etc/logrotate.d, so this machine does not rotate logs with logrotate.".to_string(),
                ..LogrotateSummary::default()
            };
        }
        let mut summary = LogrotateSummary {
            state: LogrotateState::Broken,
            files_total: 0,
            detail: format!(
                "{} log rotation snippet(s) wait in /etc/logrotate.d, but there is no /etc/logrotate.conf to include them, so nothing ever reads them and the logs they name are not rotated.",
                snippets.len()
            ),
            ..LogrotateSummary::default()
        };
        summary.faults.push(LogrotateFault {
            kind: LogrotateFaultKind::MissingMainConfig,
            file: "/etc/logrotate.conf".to_string(),
            line: None,
            subject: Some("/etc/logrotate.d".to_string()),
            detail: summary.detail.clone(),
        });
        return summary;
    }

    let mut judge = Judge {
        root,
        faults: Vec::new(),
        files_total: 0,
        blocks_total: 0,
        paths_total: 0,
        paths_checked: 0,
        paths_may_be_absent: 0,
        unjudgeable: 0,
        seen_paths: HashSet::new(),
        seen_files: HashSet::new(),
        unreadable: None,
    };
    let mut globals = Globals::default();
    judge.read_file(&main, "/etc/logrotate.conf", &mut globals, 0);

    if let Some(reason) = judge.unreadable.take() {
        return LogrotateSummary::unknown(reason);
    }

    // Faults read in file and line order, even though
    // a block's paths are judged when the block closes.
    judge
        .faults
        .sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
    let fault_count = judge.faults.len();
    let hidden_faults = fault_count.saturating_sub(MAX_FAULTS);
    judge.faults.truncate(MAX_FAULTS);
    let detail = if fault_count == 0 {
        format!(
            "Log rotation reads clean: {} log path(s) in {} block(s) across {} configuration file(s), every judged path present{}.",
            judge.paths_total,
            judge.blocks_total,
            judge.files_total,
            if judge.paths_may_be_absent > 0 {
                format!(
                    ", {} allowed to be absent by missingok",
                    judge.paths_may_be_absent
                )
            } else {
                String::new()
            }
        )
    } else {
        format!(
            "Log rotation has {} fault(s) across {} configuration file(s) naming {} log path(s), so at least one log is not rotating as written.",
            fault_count, judge.files_total, judge.paths_total
        )
    };
    LogrotateSummary {
        state: if fault_count == 0 {
            LogrotateState::Healthy
        } else {
            LogrotateState::Broken
        },
        faults: judge.faults,
        hidden_faults,
        files_total: judge.files_total,
        blocks_total: judge.blocks_total,
        paths_total: judge.paths_total,
        paths_checked: judge.paths_checked,
        paths_may_be_absent: judge.paths_may_be_absent,
        unjudgeable: judge.unjudgeable,
        detail,
    }
}

/// Snippet files in a folder, sorted by name, with
/// the taboo suffixes and dotfiles logrotate skips
/// left out. Empty when the folder cannot be read.
fn snippet_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            !name.starts_with('.')
                && !TABOO_SUFFIXES.iter().any(|s| name.ends_with(s))
                && e.path().is_file()
        })
        .map(|e| e.path())
        .collect();
    files.sort();
    files
}

/// One block being read: its log paths and the rules
/// that decide how they are judged.
#[derive(Default)]
struct Block {
    /// (path as written, line) pairs.
    paths: Vec<(String, u64)>,
    missingok: Option<bool>,
    start_line: u64,
}

impl Judge<'_> {
    fn read_file(&mut self, path: &Path, display: &str, globals: &mut Globals, depth: usize) {
        if self.unreadable.is_some() {
            return;
        }
        if self.files_total >= MAX_FILES {
            self.unjudgeable += 1;
            return;
        }
        let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if !self.seen_files.insert(key) {
            return;
        }
        let text = match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.len() <= MAX_FILE_BYTES => sys::read_capped(path, MAX_FILE_BYTES),
            _ => None,
        };
        let Some(text) = text else {
            self.unreadable = Some(format!(
                "{} could not be read, so log rotation cannot be judged.",
                sys::sanitize_display(display)
            ));
            return;
        };
        self.files_total += 1;
        self.parse(&text, display, globals, depth);
    }

    fn parse(&mut self, text: &str, display: &str, globals: &mut Globals, depth: usize) {
        // Log paths accumulate until the opening brace,
        // which may sit on a later line than the paths.
        let mut pending_paths: Vec<(String, u64)> = Vec::new();
        let mut block: Option<Block> = None;
        let mut in_script = false;

        for (index, raw) in text.lines().enumerate() {
            let line_no = index as u64 + 1;
            let line = raw.trim();
            if in_script {
                if line == "endscript" {
                    in_script = false;
                } else {
                    self.judge_script_line(line, display, line_no);
                }
                continue;
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "endscript" {
                self.fault(
                    LogrotateFaultKind::UnreadableConfig,
                    display,
                    Some(line_no),
                    None,
                    format!(
                        "Line {} of {} says endscript with no script open, so logrotate rejects the file around it and the rotation it describes does not run as written.",
                        line_no,
                        sys::sanitize_display(display)
                    ),
                );
                continue;
            }
            if block.is_some() {
                if line == "}" {
                    let finished = block.take().unwrap();
                    self.judge_block(finished, display, *globals);
                    continue;
                }
                let mut words = line.split_whitespace();
                match words.next().unwrap_or("") {
                    "missingok" => {
                        if let Some(b) = block.as_mut() {
                            b.missingok = Some(true);
                        }
                    }
                    "nomissingok" => {
                        if let Some(b) = block.as_mut() {
                            b.missingok = Some(false);
                        }
                    }
                    "olddir" => {
                        if let Some(dir) = words.next() {
                            self.judge_olddir(dir, display, line_no);
                        }
                    }
                    "postrotate" | "prerotate" | "firstaction" | "lastaction" | "preremove" => {
                        in_script = true;
                    }
                    _ => {}
                }
                continue;
            }
            // Outside a block: a directive, an include,
            // log paths, or the opening brace.
            if line == "}" {
                self.fault(
                    LogrotateFaultKind::UnreadableConfig,
                    display,
                    Some(line_no),
                    None,
                    format!(
                        "Line {} of {} closes a block that was never opened, so logrotate rejects the file around it and the rotation it describes does not run as written.",
                        line_no,
                        sys::sanitize_display(display)
                    ),
                );
                continue;
            }
            if line == "{" {
                block = Some(Block {
                    paths: std::mem::take(&mut pending_paths),
                    missingok: None,
                    start_line: line_no,
                });
                continue;
            }
            let mut words = split_words(line);
            let first = words.first().map(String::as_str).unwrap_or("");
            match first {
                // A script may also be global, applying
                // to every block that follows.
                "postrotate" | "prerotate" | "firstaction" | "lastaction" | "preremove"
                    if pending_paths.is_empty() =>
                {
                    in_script = true;
                }
                "include" => {
                    if let Some(target) = words.get(1).cloned() {
                        self.judge_include(&target, display, line_no, globals, depth);
                    }
                }
                "missingok" if pending_paths.is_empty() => globals.missingok = true,
                "nomissingok" if pending_paths.is_empty() => globals.missingok = false,
                "olddir" if pending_paths.is_empty() => {
                    if let Some(dir) = words.get(1).cloned() {
                        self.judge_olddir(&dir, display, line_no);
                    }
                }
                _ if is_global_directive(first) && pending_paths.is_empty() => {}
                _ => {
                    // Log paths, possibly with the opening
                    // brace at the end of the line.
                    let opens = words.last().map(String::as_str) == Some("{");
                    if opens {
                        words.pop();
                    }
                    for word in words {
                        pending_paths.push((word, line_no));
                    }
                    if opens {
                        block = Some(Block {
                            paths: std::mem::take(&mut pending_paths),
                            missingok: None,
                            start_line: line_no,
                        });
                    }
                }
            }
        }
        if let Some(open) = block {
            self.fault(
                LogrotateFaultKind::UnreadableConfig,
                display,
                Some(open.start_line),
                None,
                format!(
                    "The block opening at line {} of {} is never closed, so logrotate rejects the file and the logs in that block are not rotated.",
                    open.start_line,
                    sys::sanitize_display(display)
                ),
            );
            // The paths are still named; judge them so
            // a missing log is not hidden by the brace.
            self.judge_block(open, display, *globals);
        }
        if in_script {
            self.fault(
                LogrotateFaultKind::UnreadableConfig,
                display,
                None,
                None,
                format!(
                    "A rotate script in {} is never closed with endscript, so logrotate rejects the file and the rotation it describes does not run as written.",
                    sys::sanitize_display(display)
                ),
            );
        }
    }

    fn judge_include(
        &mut self,
        target: &str,
        display: &str,
        line_no: u64,
        globals: &mut Globals,
        depth: usize,
    ) {
        if !target.starts_with('/') || target.contains(['*', '?', '[']) {
            self.unjudgeable += 1;
            return;
        }
        match self.exists(target) {
            Some(false) => {
                self.fault(
                    LogrotateFaultKind::MissingInclude,
                    display,
                    Some(line_no),
                    Some(target.to_string()),
                    format!(
                        "Line {} of {} includes {}, which does not exist, so logrotate errors on the include and the rotation rules it was meant to load never apply.",
                        line_no,
                        sys::sanitize_display(display),
                        sys::sanitize_display(target)
                    ),
                );
            }
            None => self.unjudgeable += 1,
            Some(true) => {
                if depth >= 4 {
                    self.unjudgeable += 1;
                    return;
                }
                let path = self.under_root(target);
                if path.is_dir() {
                    for file in snippet_files(&path) {
                        let name = file
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let child_display = format!("{}/{}", target.trim_end_matches('/'), name);
                        self.read_file(&file, &child_display, globals, depth + 1);
                    }
                } else {
                    self.read_file(&path, target, globals, depth + 1);
                }
            }
        }
    }

    fn judge_olddir(&mut self, dir: &str, display: &str, line_no: u64) {
        if !dir.starts_with('/') || on_removable_mount(dir) {
            // A relative olddir is relative to each log
            // file's folder; that is the owner's layout
            // to prove, not a fault.
            self.unjudgeable += 1;
            return;
        }
        match self.exists(dir) {
            Some(false) => {
                self.fault(
                    LogrotateFaultKind::MissingOlddir,
                    display,
                    Some(line_no),
                    Some(dir.to_string()),
                    format!(
                        "Line {} of {} sends rotated logs to the olddir folder {}, which does not exist, so logrotate cannot move the rotated logs there and that rotation fails.",
                        line_no,
                        sys::sanitize_display(display),
                        sys::sanitize_display(dir)
                    ),
                );
            }
            None => self.unjudgeable += 1,
            Some(true) => {}
        }
    }

    fn judge_script_line(&mut self, line: &str, display: &str, line_no: u64) {
        let Some(program) = line.split_whitespace().next() else {
            return;
        };
        if !program.starts_with('/')
            || !program
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+'))
        {
            return;
        }
        let path = self.under_root(program);
        match std::fs::metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.fault(
                    LogrotateFaultKind::MissingScriptProgram,
                    display,
                    Some(line_no),
                    Some(program.to_string()),
                    format!(
                        "The rotate script at line {} of {} runs {}, which does not exist, so the script fails at every rotation and whatever it was meant to tell the service never happens.",
                        line_no,
                        sys::sanitize_display(display),
                        sys::sanitize_display(program)
                    ),
                );
            }
            Ok(meta) if !meta.is_file() || !is_executable(&meta) => {
                self.fault(
                    LogrotateFaultKind::ScriptProgramNotExecutable,
                    display,
                    Some(line_no),
                    Some(program.to_string()),
                    format!(
                        "The rotate script at line {} of {} runs {}, which exists but cannot run as a program, so the script fails at every rotation and whatever it was meant to tell the service never happens.",
                        line_no,
                        sys::sanitize_display(display),
                        sys::sanitize_display(program)
                    ),
                );
            }
            Ok(_) => {}
            Err(_) => self.unjudgeable += 1,
        }
    }

    fn judge_block(&mut self, block: Block, display: &str, globals: Globals) {
        self.blocks_total += 1;
        if self.blocks_total > MAX_BLOCKS {
            self.unjudgeable += block.paths.len();
            return;
        }
        let missingok = block.missingok.unwrap_or(globals.missingok);
        for (written, line_no) in block.paths {
            self.paths_total += 1;
            if self.paths_total > MAX_PATHS {
                self.unjudgeable += 1;
                continue;
            }
            if !self.seen_paths.insert(written.clone()) {
                self.fault(
                    LogrotateFaultKind::DuplicateLogPath,
                    display,
                    Some(line_no),
                    Some(written.clone()),
                    format!(
                        "The log path {} is claimed by more than one rotation block (again at line {} of {}), and logrotate refuses a duplicate log entry, so one of the two rules silently does not apply.",
                        sys::sanitize_display(&written),
                        line_no,
                        sys::sanitize_display(display)
                    ),
                );
                continue;
            }
            if missingok {
                self.paths_checked += 1;
                self.paths_may_be_absent += 1;
                continue;
            }
            if !written.starts_with('/') || on_removable_mount(&written) {
                self.unjudgeable += 1;
                continue;
            }
            match self.path_present(&written) {
                Some(true) => self.paths_checked += 1,
                None => self.unjudgeable += 1,
                Some(false) => {
                    self.paths_checked += 1;
                    self.fault(
                        LogrotateFaultKind::MissingLogPath,
                        display,
                        Some(line_no),
                        Some(written.clone()),
                        format!(
                            "Line {} of {} rotates {}, which does not exist, and the block does not say missingok, so logrotate errors on that path at every run and the log it was meant to rotate grows without bound wherever it now lives.",
                            line_no,
                            sys::sanitize_display(display),
                            sys::sanitize_display(&written)
                        ),
                    );
                }
            }
        }
    }

    /// Whether a written log path names something
    /// that exists. A glob in the last component is
    /// matched against its folder; a glob in a folder
    /// component is unjudgeable.
    fn path_present(&self, written: &str) -> Option<bool> {
        let (dir, name) = match written.rsplit_once('/') {
            Some((dir, name)) => (if dir.is_empty() { "/" } else { dir }, name),
            None => return None,
        };
        if dir.contains(['*', '?', '[']) {
            return None;
        }
        if !name.contains(['*', '?', '[']) {
            return self.exists(written);
        }
        let entries = match std::fs::read_dir(self.under_root(dir)) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(false),
            Err(_) => return None,
        };
        Some(
            entries
                .flatten()
                .any(|e| glob_match(name, &e.file_name().to_string_lossy())),
        )
    }
}

fn on_removable_mount(path: &str) -> bool {
    path == "/media"
        || path.starts_with("/media/")
        || path == "/run/media"
        || path.starts_with("/run/media/")
        || path == "/mnt"
        || path.starts_with("/mnt/")
}

#[cfg(unix)]
fn is_executable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_meta: &std::fs::Metadata) -> bool {
    true
}

/// Directives that may appear outside a block and
/// name no path this module judges. Anything else
/// outside a block is read as log paths, the way
/// logrotate reads it.
fn is_global_directive(word: &str) -> bool {
    matches!(
        word,
        "weekly"
            | "daily"
            | "monthly"
            | "yearly"
            | "hourly"
            | "rotate"
            | "compress"
            | "nocompress"
            | "delaycompress"
            | "nodelaycompress"
            | "notifempty"
            | "ifempty"
            | "create"
            | "nocreate"
            | "su"
            | "dateext"
            | "nodateext"
            | "dateformat"
            | "dateyesterday"
            | "sharedscripts"
            | "nosharedscripts"
            | "copytruncate"
            | "nocopytruncate"
            | "copy"
            | "nocopy"
            | "size"
            | "minsize"
            | "maxsize"
            | "maxage"
            | "shred"
            | "noshred"
            | "shredcycles"
            | "tabooext"
            | "taboopat"
            | "compresscmd"
            | "uncompresscmd"
            | "compressext"
            | "compressoptions"
            | "extension"
            | "addextension"
            | "mail"
            | "nomail"
            | "mailfirst"
            | "maillast"
            | "missingok"
            | "nomissingok"
    )
}

/// Split a line into words, honoring double quotes
/// around a path with spaces.
fn split_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut started = false;
    for c in line.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            c if c.is_whitespace() && !quoted => {
                if started {
                    words.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            c => {
                current.push(c);
                started = true;
            }
        }
    }
    if started {
        words.push(current);
    }
    words
}

/// Match a file name against a glob pattern with
/// `*`, `?`, and `[...]` classes (ranges and `!`
/// negation). No escaping: a backslash in a log path
/// pattern is unjudgeable upstream only in folder
/// components, and here it simply matches itself.
fn glob_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    glob_match_at(&p, 0, &n, 0)
}

fn glob_match_at(p: &[char], mut pi: usize, n: &[char], mut ni: usize) -> bool {
    while pi < p.len() {
        match p[pi] {
            '*' => {
                while pi < p.len() && p[pi] == '*' {
                    pi += 1;
                }
                if pi == p.len() {
                    return true;
                }
                for skip in ni..=n.len() {
                    if glob_match_at(p, pi, n, skip) {
                        return true;
                    }
                }
                return false;
            }
            '?' => {
                if ni >= n.len() {
                    return false;
                }
                pi += 1;
                ni += 1;
            }
            '[' => {
                if ni >= n.len() {
                    return false;
                }
                let mut i = pi + 1;
                let negated = i < p.len() && (p[i] == '!' || p[i] == '^');
                if negated {
                    i += 1;
                }
                let mut matched = false;
                let mut first = true;
                while i < p.len() && (p[i] != ']' || first) {
                    first = false;
                    if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
                        if p[i] <= n[ni] && n[ni] <= p[i + 2] {
                            matched = true;
                        }
                        i += 3;
                    } else {
                        if p[i] == n[ni] {
                            matched = true;
                        }
                        i += 1;
                    }
                }
                if i >= p.len() {
                    // No closing bracket: the bracket is
                    // a literal character.
                    if n[ni] != '[' {
                        return false;
                    }
                    pi += 1;
                    ni += 1;
                } else {
                    if matched == negated {
                        return false;
                    }
                    pi = i + 1;
                    ni += 1;
                }
            }
            c => {
                if ni >= n.len() || n[ni] != c {
                    return false;
                }
                pi += 1;
                ni += 1;
            }
        }
    }
    ni == n.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "clinic-logrotate-{}-{}",
                std::process::id(),
                name
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("etc/logrotate.d")).unwrap();
            fs::create_dir_all(root.join("var/log")).unwrap();
            Fixture { root }
        }

        fn write(&self, rel: &str, text: &str) {
            let path = self.root.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        fn touch(&self, rel: &str) {
            self.write(rel, "log line\n");
        }

        fn evaluate(&self) -> LogrotateSummary {
            evaluate(&self.root, false)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn sound_configuration_is_healthy() {
        let f = Fixture::new("sound");
        f.touch("var/log/syslog");
        f.write(
            "etc/logrotate.conf",
            "weekly\nrotate 4\ninclude /etc/logrotate.d\n",
        );
        f.write(
            "etc/logrotate.d/rsyslog",
            "/var/log/syslog\n{\n rotate 4\n weekly\n missingok\n}\n",
        );
        let s = f.evaluate();
        assert_eq!(s.state, LogrotateState::Healthy, "{}", s.detail);
        assert_eq!(s.files_total, 2);
        assert_eq!(s.paths_total, 1);
        assert_eq!(s.paths_may_be_absent, 1);
    }

    #[test]
    fn no_configuration_is_healthy_and_empty() {
        let f = Fixture::new("none");
        let s = f.evaluate();
        assert_eq!(s.state, LogrotateState::Healthy);
        assert_eq!(s.files_total, 0);
    }

    #[test]
    fn snippets_without_main_config_are_a_fault() {
        let f = Fixture::new("orphan");
        f.write("etc/logrotate.d/apt", "/var/log/apt.log {\n missingok\n}\n");
        let s = f.evaluate();
        assert_eq!(s.state, LogrotateState::Broken);
        assert_eq!(s.faults[0].kind, LogrotateFaultKind::MissingMainConfig);
    }

    #[test]
    fn missing_log_without_missingok_scores() {
        let f = Fixture::new("missing");
        f.write(
            "etc/logrotate.conf",
            "/var/log/gone.log {\n rotate 4\n weekly\n}\n",
        );
        let s = f.evaluate();
        assert_eq!(s.state, LogrotateState::Broken);
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.faults[0].kind, LogrotateFaultKind::MissingLogPath);
        assert_eq!(s.faults[0].subject.as_deref(), Some("/var/log/gone.log"));
    }

    #[test]
    fn missingok_global_and_block_excuse_absent_logs() {
        let f = Fixture::new("excused");
        f.write(
            "etc/logrotate.conf",
            "missingok\n/var/log/gone.log {\n rotate 4\n}\n/var/log/also-gone.log {\n nomissingok\n rotate 4\n}\n",
        );
        let s = f.evaluate();
        // The global excuses the first; the block's
        // nomissingok overrides it for the second.
        assert_eq!(s.faults.len(), 1);
        assert_eq!(
            s.faults[0].subject.as_deref(),
            Some("/var/log/also-gone.log")
        );
        assert_eq!(s.paths_may_be_absent, 1);
    }

    #[test]
    fn glob_paths_match_the_folder_listing() {
        let f = Fixture::new("glob");
        f.touch("var/log/app-2026.log");
        f.write(
            "etc/logrotate.conf",
            "/var/log/app-*.log {\n rotate 4\n}\n/var/log/other-*.log {\n rotate 4\n}\n",
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.faults[0].subject.as_deref(), Some("/var/log/other-*.log"));
    }

    #[test]
    fn missing_include_and_olddir_score() {
        let f = Fixture::new("include-olddir");
        f.touch("var/log/syslog");
        f.write(
            "etc/logrotate.conf",
            "include /etc/logrotate.d/gone\n/var/log/syslog {\n olddir /var/log/old\n rotate 4\n}\n",
        );
        let s = f.evaluate();
        let kinds: Vec<_> = s.faults.iter().map(|x| x.kind).collect();
        assert_eq!(
            kinds,
            vec![
                LogrotateFaultKind::MissingInclude,
                LogrotateFaultKind::MissingOlddir
            ]
        );
    }

    #[test]
    fn duplicate_log_path_scores_once() {
        let f = Fixture::new("duplicate");
        f.touch("var/log/syslog");
        f.write(
            "etc/logrotate.conf",
            "include /etc/logrotate.d\n/var/log/syslog {\n rotate 4\n}\n",
        );
        f.write(
            "etc/logrotate.d/rsyslog",
            "/var/log/syslog {\n rotate 4\n}\n",
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.faults[0].kind, LogrotateFaultKind::DuplicateLogPath);
    }

    #[test]
    fn script_programs_are_judged() {
        let f = Fixture::new("script");
        f.touch("var/log/syslog");
        f.write("usr/lib/rsyslog/rsyslog-rotate", "#!/bin/sh\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                f.root.join("usr/lib/rsyslog/rsyslog-rotate"),
                fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        f.write(
            "etc/logrotate.conf",
            "/var/log/syslog {\n rotate 4\n postrotate\n  /usr/lib/rsyslog/rsyslog-rotate\n  /usr/bin/gone-helper reload\n  invoke-rc.d rsyslog rotate\n endscript\n}\n",
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 1, "{:?}", s.faults);
        assert_eq!(s.faults[0].kind, LogrotateFaultKind::MissingScriptProgram);
        assert_eq!(s.faults[0].subject.as_deref(), Some("/usr/bin/gone-helper"));
    }

    #[test]
    fn unclosed_block_and_stray_brace_score() {
        let f = Fixture::new("braces");
        f.touch("var/log/syslog");
        f.write("etc/logrotate.conf", "}\n/var/log/syslog {\n rotate 4\n");
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 2);
        assert!(s
            .faults
            .iter()
            .all(|x| x.kind == LogrotateFaultKind::UnreadableConfig));
    }

    #[test]
    fn taboo_snippets_are_never_judged() {
        let f = Fixture::new("taboo");
        f.write("etc/logrotate.conf", "include /etc/logrotate.d\n");
        f.write(
            "etc/logrotate.d/old.dpkg-old",
            "/var/log/gone.log {\n rotate 4\n}\n",
        );
        f.write(
            "etc/logrotate.d/backup~",
            "/var/log/gone.log {\n rotate 4\n}\n",
        );
        let s = f.evaluate();
        assert_eq!(s.state, LogrotateState::Healthy, "{}", s.detail);
        assert_eq!(s.files_total, 1);
    }

    #[test]
    fn removable_and_relative_paths_are_unjudgeable() {
        let f = Fixture::new("unjudgeable");
        f.write(
            "etc/logrotate.conf",
            "/media/usb/app.log {\n rotate 4\n}\nrelative.log {\n rotate 4\n}\n/var/*/app.log {\n rotate 4\n}\n",
        );
        let s = f.evaluate();
        assert_eq!(s.state, LogrotateState::Healthy, "{}", s.detail);
        assert_eq!(s.unjudgeable, 3);
    }

    #[test]
    fn container_is_unknown() {
        let f = Fixture::new("container");
        let s = evaluate(&f.root, true);
        assert_eq!(s.state, LogrotateState::Unknown);
        assert!(s.detail.contains("container"));
    }

    #[test]
    fn glob_matcher_covers_classes() {
        assert!(glob_match("app-*.log", "app-2026.log"));
        assert!(glob_match("app-?.log", "app-1.log"));
        assert!(!glob_match("app-?.log", "app-12.log"));
        assert!(glob_match("app-[0-9].log", "app-7.log"));
        assert!(!glob_match("app-[!0-9].log", "app-7.log"));
        assert!(glob_match("*.log", ".log"));
        assert!(!glob_match("*.log", "app.txt"));
    }

    #[test]
    fn hostile_names_are_sanitized() {
        let f = Fixture::new("hostile");
        f.write(
            "etc/logrotate.conf",
            "\"/var/log/evil\u{1b}[31m.log\" {\n rotate 4\n}\n",
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 1);
        assert!(!s.faults[0].detail.contains('\u{1b}'));
        assert!(!s.faults[0]
            .subject
            .as_deref()
            .unwrap_or("")
            .contains('\u{1b}'));
    }
}
