//! The executor: the only code allowed to change the system.
//!
//! Safety contract:
//! - Deletions go to the freedesktop trash with restore metadata. Never `rm`
//!   (the single exception is emptying old trash, which is permanent by
//!   definition and always requires explicit confirmation).
//! - Every applied fix appends an undo record to a JSONL log; `undo_last`
//!   reverses it.
//! - `sudo` wraps individual commands only. The clinic process itself never
//!   runs as root.
//! - Trash targets are validated: protected paths, the home directory itself,
//!   and critical system directories are refused outright.
//! - If a step fails mid-plan, completed steps are rolled back.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::fix::{FixPlan, FixStep};
use crate::sys::{self, CmdOutput};

#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("command failed: {0}")]
    CommandFailed(String),
    #[error("refused: {0}")]
    Refused(String),
    #[error("nothing to undo")]
    NothingToUndo,
    #[error("undo log is corrupt: {0}")]
    CorruptLog(String),
}

/// Runs external commands. Abstracted so tests never touch the real system.
pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[String], sudo: bool) -> Result<CmdOutput, ExecError>;
}

/// The real runner: argv execution, no shell.
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[String], sudo: bool) -> Result<CmdOutput, ExecError> {
        let (prog, full_args): (&str, Vec<String>) = if sudo {
            let mut a = vec![program.to_string()];
            a.extend(args.iter().cloned());
            ("sudo", a)
        } else {
            (program, args.to_vec())
        };
        let out = std::process::Command::new(prog)
            .args(&full_args)
            .output()
            .map_err(|e| ExecError::CommandFailed(format!("cannot run {}: {}", prog, e)))?;
        Ok(CmdOutput {
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            success: out.status.success(),
        })
    }
}

/// One reversible action recorded in the undo log.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum UndoAction {
    RestoreTrash {
        original: PathBuf,
        trashed: PathBuf,
        info: PathBuf,
    },
    RunCommand {
        program: String,
        args: Vec<String>,
        sudo: bool,
    },
    RestoreMode {
        path: PathBuf,
        mode: u32,
    },
    /// Recorded for honesty; cannot be reversed.
    Irreversible {
        note: String,
    },
}

/// One applied fix, as stored in the undo log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoRecord {
    pub id: String,
    pub finding_id: String,
    pub title: String,
    pub applied_at_unix: u64,
    pub actions: Vec<UndoAction>,
}

impl UndoRecord {
    pub fn has_irreversible(&self) -> bool {
        self.actions
            .iter()
            .any(|a| matches!(a, UndoAction::Irreversible { .. }))
    }
}

/// Result of applying a fix.
#[derive(Debug, Clone)]
pub struct ApplyReport {
    pub record: UndoRecord,
    pub commands_run: Vec<String>,
}

/// Result of an undo.
#[derive(Debug, Clone)]
pub struct UndoReport {
    pub record: UndoRecord,
    pub notes: Vec<String>,
}

pub struct Executor {
    home: PathBuf,
    trash_dir: PathBuf,
    undo_log: PathBuf,
    protected: Vec<PathBuf>,
    runner: Box<dyn CommandRunner>,
}

impl Executor {
    /// Executor bound to a specific home (used by tests and the real CLI).
    pub fn for_home(home: PathBuf, protected: Vec<PathBuf>) -> Self {
        let trash_dir = home.join(".local").join("share").join("Trash");
        let undo_log = home
            .join(".local")
            .join("share")
            .join("clinic")
            .join("undo.jsonl");
        Executor {
            home,
            trash_dir,
            undo_log,
            protected,
            runner: Box::new(SystemRunner),
        }
    }

    /// Executor for the current user.
    pub fn system(protected: Vec<PathBuf>) -> Self {
        let mut ex = Executor::for_home(sys::home_dir(), protected);
        ex.trash_dir = sys::trash_dir();
        ex.undo_log = sys::clinic_data_dir().join("undo.jsonl");
        ex
    }

    pub fn with_runner(mut self, runner: Box<dyn CommandRunner>) -> Self {
        self.runner = runner;
        self
    }

    /// Dry-run: the exact commands a plan would run. Touches nothing.
    pub fn dry_run(&self, plan: &FixPlan) -> Vec<String> {
        plan.preview()
    }

    /// Apply a fix plan. On any step failure, completed steps roll back.
    pub fn apply(
        &self,
        plan: &FixPlan,
        finding_id: &str,
        now: u64,
    ) -> Result<ApplyReport, ExecError> {
        self.validate(plan)?;
        let mut actions: Vec<UndoAction> = Vec::new();
        let mut commands_run: Vec<String> = Vec::new();

        for step in &plan.steps {
            match self.apply_step(step, now) {
                Ok(step_actions) => {
                    commands_run.extend(step.preview());
                    actions.extend(step_actions);
                }
                Err(e) => {
                    // Roll back what already happened, best effort.
                    let _ = self.run_undo_actions(&actions);
                    return Err(e);
                }
            }
        }

        let record = UndoRecord {
            id: format!("{}-{}", now, finding_id),
            finding_id: finding_id.to_string(),
            title: plan.title.clone(),
            applied_at_unix: now,
            actions,
        };
        self.append_log(&record)?;
        Ok(ApplyReport {
            record,
            commands_run,
        })
    }

    /// Undo the most recent applied fix.
    pub fn undo_last(&self) -> Result<UndoReport, ExecError> {
        let mut records = self.read_log()?;
        let record = records.pop().ok_or(ExecError::NothingToUndo)?;
        let notes = self.run_undo_actions(&record.actions)?;
        self.write_log(&records)?;
        Ok(UndoReport { record, notes })
    }

    /// All undo records, oldest first.
    pub fn history(&self) -> Result<Vec<UndoRecord>, ExecError> {
        self.read_log()
    }

    // ---- validation -------------------------------------------------------

    fn validate(&self, plan: &FixPlan) -> Result<(), ExecError> {
        for step in &plan.steps {
            match step {
                FixStep::Trash { paths, .. } => {
                    for p in paths {
                        self.validate_trash_target(p)?;
                    }
                }
                FixStep::Chmod { path, .. } if !path.exists() => {
                    return Err(ExecError::Refused(format!(
                        "chmod target does not exist: {}",
                        path.display()
                    )));
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn validate_trash_target(&self, path: &Path) -> Result<(), ExecError> {
        if !path.is_absolute() {
            return Err(ExecError::Refused(format!(
                "trash target is not absolute: {}",
                path.display()
            )));
        }
        if !path.exists() && std::fs::symlink_metadata(path).is_err() {
            return Err(ExecError::Refused(format!(
                "trash target does not exist: {}",
                path.display()
            )));
        }
        let critical: Vec<PathBuf> = vec![
            PathBuf::from("/"),
            self.home.clone(),
            self.home.join(".ssh"),
            self.home.join(".config"),
            self.home.join(".local"),
            PathBuf::from("/etc"),
            PathBuf::from("/usr"),
            PathBuf::from("/bin"),
            PathBuf::from("/sbin"),
            PathBuf::from("/var"),
            PathBuf::from("/boot"),
            PathBuf::from("/root"),
            PathBuf::from("/opt"),
        ];
        if critical.iter().any(|c| c == path) {
            return Err(ExecError::Refused(format!(
                "refusing to trash critical directory: {}",
                path.display()
            )));
        }
        if self
            .protected
            .iter()
            .any(|p| path == p || path.starts_with(p))
        {
            return Err(ExecError::Refused(format!(
                "path is protected by config: {}",
                path.display()
            )));
        }
        Ok(())
    }

    // ---- step application -------------------------------------------------

    fn apply_step(&self, step: &FixStep, now: u64) -> Result<Vec<UndoAction>, ExecError> {
        match step {
            FixStep::Command {
                program,
                args,
                sudo,
                undo,
                ..
            } => {
                let out = self.runner.run(program, args, *sudo)?;
                if !out.success {
                    return Err(ExecError::CommandFailed(format!(
                        "{} {} exited with failure: {}",
                        program,
                        args.join(" "),
                        out.stderr.trim()
                    )));
                }
                match undo {
                    Some(u) => Ok(vec![self.step_to_undo_action(u)?]),
                    None => Ok(vec![UndoAction::Irreversible {
                        note: format!("{} {} has no undo", program, args.join(" ")),
                    }]),
                }
            }
            FixStep::Trash { paths, sudo, .. } => {
                let mut actions = Vec::new();
                for p in paths {
                    actions.push(self.trash_one(p, *sudo, now)?);
                }
                Ok(actions)
            }
            FixStep::Chmod { path, mode, .. } => {
                let old = current_mode(path)?;
                set_mode(path, *mode)?;
                Ok(vec![UndoAction::RestoreMode {
                    path: path.clone(),
                    mode: old,
                }])
            }
            FixStep::EmptyTrashOld {
                older_than_days, ..
            } => {
                let removed = self.empty_old_trash(*older_than_days, now)?;
                Ok(vec![UndoAction::Irreversible {
                    note: format!(
                        "emptied {} trash item(s) older than {} days",
                        removed, older_than_days
                    ),
                }])
            }
        }
    }

    fn step_to_undo_action(&self, step: &FixStep) -> Result<UndoAction, ExecError> {
        match step {
            FixStep::Command {
                program,
                args,
                sudo,
                ..
            } => Ok(UndoAction::RunCommand {
                program: program.clone(),
                args: args.clone(),
                sudo: *sudo,
            }),
            FixStep::Chmod { path, mode, .. } => Ok(UndoAction::RestoreMode {
                path: path.clone(),
                mode: *mode,
            }),
            _ => Err(ExecError::Refused(
                "this step type cannot be used as an undo step".into(),
            )),
        }
    }

    fn trash_one(&self, path: &Path, sudo: bool, now: u64) -> Result<UndoAction, ExecError> {
        let files_dir = self.trash_dir.join("files");
        let info_dir = self.trash_dir.join("info");
        std::fs::create_dir_all(&files_dir)?;
        std::fs::create_dir_all(&info_dir)?;

        let base = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "item".to_string());
        let mut name = base.clone();
        let mut n = 1;
        while files_dir.join(&name).exists()
            || info_dir.join(format!("{}.trashinfo", name)).exists()
        {
            name = format!("{}.{}", base, n);
            n += 1;
        }
        let dest = files_dir.join(&name);
        let info = info_dir.join(format!("{}.trashinfo", name));

        // Write metadata first so a crash never leaves an orphan file.
        let info_content = format!(
            "[Trash Info]\nPath={}\nDeletionDate={}\n",
            percent_encode(&path.display().to_string()),
            sys::format_datetime(now)
        );
        std::fs::write(&info, info_content)?;

        let moved = if sudo {
            let out = self.runner.run(
                "mv",
                &[path.display().to_string(), dest.display().to_string()],
                true,
            )?;
            if out.success {
                Ok(())
            } else {
                Err(ExecError::CommandFailed(format!(
                    "sudo mv failed: {}",
                    out.stderr.trim()
                )))
            }
        } else {
            move_path(path, &dest)
        };
        if let Err(e) = moved {
            let _ = std::fs::remove_file(&info);
            return Err(e);
        }

        Ok(UndoAction::RestoreTrash {
            original: path.to_path_buf(),
            trashed: dest,
            info,
        })
    }

    fn empty_old_trash(&self, older_than_days: u32, now: u64) -> Result<usize, ExecError> {
        let files_dir = self.trash_dir.join("files");
        let info_dir = self.trash_dir.join("info");
        if !info_dir.is_dir() {
            return Ok(0);
        }
        let cutoff = now.saturating_sub(older_than_days as u64 * 86_400);
        let mut removed = 0usize;
        for entry in std::fs::read_dir(&info_dir)?.flatten() {
            let info_path = entry.path();
            let content = match std::fs::read_to_string(&info_path) {
                Ok(c) => c,
                Err(_) => continue,
            };
            let deleted_at = parse_trashinfo_date(&content);
            let old_enough = match deleted_at {
                Some(ts) => ts <= cutoff,
                None => false,
            };
            if !old_enough {
                continue;
            }
            let name = info_path
                .file_name()
                .map(|s| {
                    s.to_string_lossy()
                        .trim_end_matches(".trashinfo")
                        .to_string()
                })
                .unwrap_or_default();
            let file_path = files_dir.join(&name);
            if file_path.is_dir() {
                std::fs::remove_dir_all(&file_path)?;
            } else if file_path.exists() {
                std::fs::remove_file(&file_path)?;
            }
            std::fs::remove_file(&info_path)?;
            removed += 1;
        }
        Ok(removed)
    }

    // ---- undo --------------------------------------------------------------

    fn run_undo_actions(&self, actions: &[UndoAction]) -> Result<Vec<String>, ExecError> {
        let mut notes = Vec::new();
        for action in actions.iter().rev() {
            match action {
                UndoAction::RestoreTrash {
                    original,
                    trashed,
                    info,
                } => {
                    if original.exists() {
                        return Err(ExecError::Refused(format!(
                            "cannot restore: {} already exists",
                            original.display()
                        )));
                    }
                    if let Some(parent) = original.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    move_path(trashed, original)?;
                    let _ = std::fs::remove_file(info);
                    notes.push(format!("restored {}", original.display()));
                }
                UndoAction::RunCommand {
                    program,
                    args,
                    sudo,
                } => {
                    let out = self.runner.run(program, args, *sudo)?;
                    if !out.success {
                        return Err(ExecError::CommandFailed(format!(
                            "undo command failed: {} {}: {}",
                            program,
                            args.join(" "),
                            out.stderr.trim()
                        )));
                    }
                    notes.push(format!("ran {} {}", program, args.join(" ")));
                }
                UndoAction::RestoreMode { path, mode } => {
                    set_mode(path, *mode)?;
                    notes.push(format!("restored mode {:o} on {}", mode, path.display()));
                }
                UndoAction::Irreversible { note } => {
                    notes.push(format!("not reversible: {}", note));
                }
            }
        }
        Ok(notes)
    }

    // ---- undo log ----------------------------------------------------------

    fn append_log(&self, record: &UndoRecord) -> Result<(), ExecError> {
        if let Some(parent) = self.undo_log.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let line =
            serde_json::to_string(record).map_err(|e| ExecError::CorruptLog(e.to_string()))?;
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.undo_log)?;
        writeln!(f, "{}", line)?;
        Ok(())
    }

    fn read_log(&self) -> Result<Vec<UndoRecord>, ExecError> {
        let content = match std::fs::read_to_string(&self.undo_log) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut records = Vec::new();
        for line in content.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let rec: UndoRecord =
                serde_json::from_str(line).map_err(|e| ExecError::CorruptLog(e.to_string()))?;
            records.push(rec);
        }
        Ok(records)
    }

    fn write_log(&self, records: &[UndoRecord]) -> Result<(), ExecError> {
        if let Some(parent) = self.undo_log.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = String::new();
        for r in records {
            out.push_str(
                &serde_json::to_string(r).map_err(|e| ExecError::CorruptLog(e.to_string()))?,
            );
            out.push('\n');
        }
        std::fs::write(&self.undo_log, out)?;
        Ok(())
    }
}

/// Move a file/dir, falling back to copy+remove across filesystems.
fn move_path(src: &Path, dst: &Path) -> Result<(), ExecError> {
    match std::fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            copy_recursive(src, dst)?;
            if src.is_dir() {
                std::fs::remove_dir_all(src)?;
            } else {
                std::fs::remove_file(src)?;
            }
            Ok(())
        }
    }
}

fn copy_recursive(src: &Path, dst: &Path) -> Result<(), ExecError> {
    let meta = std::fs::symlink_metadata(src)?;
    if meta.is_dir() {
        std::fs::create_dir_all(dst)?;
        for entry in std::fs::read_dir(src)?.flatten() {
            copy_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        }
        Ok(())
    } else {
        std::fs::copy(src, dst)?;
        Ok(())
    }
}

fn current_mode(path: &Path) -> Result<u32, ExecError> {
    use std::os::unix::fs::PermissionsExt;
    Ok(std::fs::metadata(path)?.permissions().mode() & 0o7777)
}

fn set_mode(path: &Path, mode: u32) -> Result<(), ExecError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Percent-encode a path for trashinfo (freedesktop spec).
fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Parse DeletionDate from trashinfo content into unix seconds (UTC).
fn parse_trashinfo_date(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(v) = line.strip_prefix("DeletionDate=") {
            return parse_datetime(v.trim());
        }
    }
    None
}

fn parse_datetime(s: &str) -> Option<u64> {
    // YYYY-MM-DDTHH:MM:SS
    let (date, time) = s.split_once('T')?;
    let mut dp = date.split('-');
    let y: i64 = dp.next()?.parse().ok()?;
    let m: u32 = dp.next()?.parse().ok()?;
    let d: u32 = dp.next()?.parse().ok()?;
    let mut tp = time.split(':');
    let hh: u64 = tp.next()?.parse().ok()?;
    let mm: u64 = tp.next()?.parse().ok()?;
    let ss: u64 = tp.next().unwrap_or("0").parse().ok()?;
    let days = days_from_civil(y, m, d);
    Some(days as u64 * 86_400 + hh * 3600 + mm * 60 + ss)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fix::Safety;
    use std::sync::Mutex;

    struct FakeRunner {
        calls: Mutex<Vec<(String, Vec<String>, bool)>>,
        fail_program: Option<String>,
    }

    impl FakeRunner {
        fn new() -> Self {
            FakeRunner {
                calls: Mutex::new(Vec::new()),
                fail_program: None,
            }
        }
        fn failing(program: &str) -> Self {
            FakeRunner {
                calls: Mutex::new(Vec::new()),
                fail_program: Some(program.to_string()),
            }
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, program: &str, args: &[String], sudo: bool) -> Result<CmdOutput, ExecError> {
            self.calls
                .lock()
                .unwrap()
                .push((program.to_string(), args.to_vec(), sudo));
            let success = self.fail_program.as_deref() != Some(program);
            Ok(CmdOutput {
                stdout: String::new(),
                stderr: if success {
                    String::new()
                } else {
                    "boom".into()
                },
                success,
            })
        }
    }

    fn test_executor(home: &Path) -> Executor {
        Executor::for_home(home.to_path_buf(), vec![]).with_runner(Box::new(FakeRunner::new()))
    }

    #[test]
    fn trash_and_undo_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let cache = home.join(".cache").join("bigapp");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("blob.bin"), vec![0u8; 10]).unwrap();

        let ex = test_executor(home);
        let plan = FixPlan::new(
            "Trash bigapp cache",
            Safety::Safe,
            vec![FixStep::Trash {
                paths: vec![cache.clone()],
                sudo: false,
                description: "trash it".into(),
            }],
        );
        let report = ex.apply(&plan, "cache-hogs", 1_700_000_000).unwrap();
        assert!(!cache.exists());
        assert_eq!(report.record.actions.len(), 1);

        let undo = ex.undo_last().unwrap();
        assert!(cache.exists());
        assert!(cache.join("blob.bin").exists());
        assert!(!undo.notes.is_empty());
        assert!(ex.history().unwrap().is_empty());
    }

    #[test]
    fn chmod_round_trip() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let key = home.join("id_test");
        std::fs::write(&key, "secret").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();

        let ex = test_executor(home);
        let plan = FixPlan::new(
            "Fix key perms",
            Safety::Safe,
            vec![FixStep::Chmod {
                path: key.clone(),
                mode: 0o600,
                description: "chmod 600".into(),
            }],
        );
        ex.apply(&plan, "ssh-perms", 1_700_000_000).unwrap();
        assert_eq!(current_mode(&key).unwrap(), 0o600);
        ex.undo_last().unwrap();
        assert_eq!(current_mode(&key).unwrap(), 0o644);
    }

    #[test]
    fn command_step_records_and_undoes() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let ex =
            Executor::for_home(home.to_path_buf(), vec![]).with_runner(Box::new(FakeRunner::new()));
        let plan = FixPlan::new(
            "Disable cups",
            Safety::Confirm,
            vec![FixStep::Command {
                program: "systemctl".into(),
                args: vec!["disable".into(), "--now".into(), "cups.service".into()],
                sudo: true,
                description: "disable".into(),
                undo: Some(Box::new(FixStep::Command {
                    program: "systemctl".into(),
                    args: vec!["enable".into(), "--now".into(), "cups.service".into()],
                    sudo: true,
                    description: "enable".into(),
                    undo: None,
                })),
            }],
        );
        let report = ex
            .apply(&plan, "boot-blame-cups.service", 1_700_000_000)
            .unwrap();
        assert!(!report.record.has_irreversible());
        let undo = ex.undo_last().unwrap();
        assert!(undo.notes.iter().any(|n| n.contains("enable")));
    }

    #[test]
    fn failure_rolls_back_completed_steps() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let cache = home.join(".cache").join("x");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("f"), "data").unwrap();

        let ex = Executor::for_home(home.to_path_buf(), vec![])
            .with_runner(Box::new(FakeRunner::failing("systemctl")));
        let plan = FixPlan::new(
            "two steps",
            Safety::Confirm,
            vec![
                FixStep::Trash {
                    paths: vec![cache.clone()],
                    sudo: false,
                    description: "trash".into(),
                },
                FixStep::Command {
                    program: "systemctl".into(),
                    args: vec!["restart".into(), "x".into()],
                    sudo: true,
                    description: "restart".into(),
                    undo: None,
                },
            ],
        );
        assert!(ex.apply(&plan, "test", 1_700_000_000).is_err());
        // Rolled back: cache restored, no undo record left behind.
        assert!(cache.exists());
        assert!(ex.history().unwrap().is_empty());
    }

    #[test]
    fn refuses_critical_and_protected_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let keep = home.join("keep");
        std::fs::create_dir_all(&keep).unwrap();
        let ex = Executor::for_home(home.to_path_buf(), vec![keep.clone()])
            .with_runner(Box::new(FakeRunner::new()));

        let plan = FixPlan::new(
            "bad",
            Safety::Safe,
            vec![FixStep::Trash {
                paths: vec![keep],
                sudo: false,
                description: "x".into(),
            }],
        );
        assert!(matches!(
            ex.apply(&plan, "t", 0),
            Err(ExecError::Refused(_))
        ));

        let plan2 = FixPlan::new(
            "bad2",
            Safety::Safe,
            vec![FixStep::Trash {
                paths: vec![home.to_path_buf()],
                sudo: false,
                description: "x".into(),
            }],
        );
        assert!(matches!(
            ex.apply(&plan2, "t", 0),
            Err(ExecError::Refused(_))
        ));
    }

    #[test]
    fn trashinfo_date_round_trip() {
        let ts = 1_700_000_000u64;
        let s = format!("DeletionDate={}", sys::format_datetime(ts));
        assert_eq!(parse_trashinfo_date(&s), Some(ts));
    }
}
