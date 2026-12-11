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
    #[error(
        "partially undid the fix; {failed} action(s) could not be reversed ({message}). Fix the cause and run `clinic undo` again."
    )]
    PartialUndo { failed: usize, message: String },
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
        #[serde(default)]
        sudo: bool,
    },
    RunCommand {
        program: String,
        args: Vec<String>,
        sudo: bool,
    },
    RestoreMode {
        path: PathBuf,
        mode: u32,
        #[serde(default)]
        sudo: bool,
    },
    /// Recorded for honesty; cannot be reversed.
    Irreversible { note: String },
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

    /// True when nothing in the record can be reversed.
    pub fn all_irreversible(&self) -> bool {
        !self.actions.is_empty()
            && self
                .actions
                .iter()
                .all(|a| matches!(a, UndoAction::Irreversible { .. }))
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

    pub fn with_trash_dir(mut self, trash_dir: PathBuf) -> Self {
        self.trash_dir = trash_dir;
        self
    }

    /// The trash directory this executor moves files into.
    pub fn trash_dir(&self) -> &Path {
        &self.trash_dir
    }

    pub fn system_with_config(config: &crate::config::Config) -> Self {
        Executor::system(config.protected_paths.clone()).with_trash_dir(config.trash_dir())
    }

    /// Dry-run: the exact commands a plan would run. Touches nothing.
    pub fn dry_run(&self, plan: &FixPlan) -> Vec<String> {
        plan.preview_with_trash(&self.trash_dir)
    }

    /// Check a plan against the safety rules without running it.
    /// The CLI calls this before asking for consent, so a refusal
    /// surfaces before the prompt instead of after it.
    pub fn validate_plan(&self, plan: &FixPlan) -> Result<(), ExecError> {
        self.validate(plan)
    }

    /// Apply a fix plan. On any step failure, completed steps roll back.
    pub fn apply(
        &self,
        plan: &FixPlan,
        finding_id: &str,
        now: u64,
    ) -> Result<ApplyReport, ExecError> {
        self.validate(plan)?;
        // Preflight the undo log before touching anything: if the log
        // cannot be written, refuse now instead of stranding a change.
        self.preflight_log()?;
        let mut actions: Vec<UndoAction> = Vec::new();
        let mut commands_run: Vec<String> = Vec::new();

        for step in &plan.steps {
            match self.apply_step(step, now) {
                Ok(step_actions) => {
                    commands_run.extend(step.preview_with_trash(&self.trash_dir));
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
            id: format!("{}-{}-{}", now, finding_id, std::process::id()),
            finding_id: finding_id.to_string(),
            title: plan.title.clone(),
            applied_at_unix: now,
            actions,
        };
        if let Err(e) = self.append_log(&record) {
            // The fix changed the system but could not be recorded. Roll it
            // back rather than leaving an unrecorded change behind.
            let _ = self.run_undo_actions(&record.actions);
            return Err(e);
        }
        Ok(ApplyReport {
            record,
            commands_run,
        })
    }

    /// Undo the most recent applied fix. Best effort per action: one
    /// failing action (say, a file that no longer exists) does not
    /// block the others. Failed actions stay in the log for a retry.
    pub fn undo_last(&self) -> Result<UndoReport, ExecError> {
        let mut records = self.read_log()?;
        let mut record = records.pop().ok_or(ExecError::NothingToUndo)?;
        self.preflight_undo(&record.actions)?;
        let mut notes = Vec::new();
        let mut failed: Vec<UndoAction> = Vec::new();
        let mut first_error: Option<ExecError> = None;

        for action in record.actions.iter().rev() {
            match self.run_one_undo_action(action) {
                Ok(note) => notes.push(note),
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                    failed.push(action.clone());
                }
            }
        }

        if let Some(e) = first_error {
            failed.reverse();
            let failed_count = failed.len();
            record.actions = failed;
            records.push(record);
            self.write_log(&records)?;
            return Err(ExecError::PartialUndo {
                failed: failed_count,
                message: e.to_string(),
            });
        }

        self.write_log(&records)?;
        Ok(UndoReport { record, notes })
    }

    /// All undo records, oldest first.
    pub fn history(&self) -> Result<Vec<UndoRecord>, ExecError> {
        self.read_log()
    }

    // ---- validation -------------------------------------------------------

    fn validate(&self, plan: &FixPlan) -> Result<(), ExecError> {
        if plan.steps.is_empty() {
            return Err(ExecError::Refused("fix plan has no steps".into()));
        }
        if plan.safety == crate::fix::Safety::Safe && plan.is_irreversible() {
            return Err(ExecError::Refused(
                "irreversible fixes must ask first and cannot be marked safe".into(),
            ));
        }
        for step in &plan.steps {
            match step {
                FixStep::Trash { paths, sudo, .. } => {
                    if paths.is_empty() {
                        return Err(ExecError::Refused("trash step has no paths".into()));
                    }
                    for p in paths {
                        self.validate_trash_target(p, *sudo)?;
                    }
                }
                FixStep::Chmod {
                    path, mode, sudo, ..
                } => {
                    let meta = match std::fs::symlink_metadata(path) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            return Err(ExecError::Refused(format!(
                                "chmod target is a symlink: {}",
                                path.display()
                            )));
                        }
                        Ok(meta) => meta,
                        Err(_) => {
                            return Err(ExecError::Refused(format!(
                                "chmod target does not exist: {}",
                                path.display()
                            )));
                        }
                    };
                    if *sudo {
                        // A sudo chmod may only tighten: the
                        // new mode must remove permission
                        // bits, never add any. That keeps a
                        // buggy check from loosening a system
                        // file through this route. One addition
                        // is allowed, because it only ever
                        // restricts: a directory writable by
                        // everyone gaining the sticky bit, so
                        // only a file's owner can delete it.
                        // The new mode must be the current
                        // mode with that one bit added and
                        // nothing else changed.
                        if !path.is_absolute() || *mode & !0o7777 != 0 {
                            return Err(ExecError::Refused(format!(
                                "sudo chmod target or mode is not acceptable: {}",
                                path.display()
                            )));
                        }
                        let current = current_mode(path)?;
                        let sticky_add = meta.is_dir()
                            && current & 0o002 != 0
                            && current & 0o1000 == 0
                            && *mode == current | 0o1000;
                        if !meta.file_type().is_file() && !sticky_add {
                            return Err(ExecError::Refused(format!(
                                "sudo chmod target is not a regular file: {}",
                                path.display()
                            )));
                        }
                        if *mode & !current != 0 && !sticky_add {
                            return Err(ExecError::Refused(format!(
                                "sudo chmod may only remove permission bits: {}",
                                path.display()
                            )));
                        }
                    } else if !resolved_location(path).starts_with(resolved_location(&self.home)) {
                        return Err(ExecError::Refused(format!(
                            "chmod target is outside your home directory: {}",
                            path.display()
                        )));
                    }
                    if self.is_protected_path(path) {
                        return Err(ExecError::Refused(format!(
                            "path is protected by config: {}",
                            path.display()
                        )));
                    }
                }
                FixStep::Command {
                    program,
                    args,
                    undo,
                    ..
                } => {
                    // Defense in depth: command steps may only run the
                    // system tools the checks are built around. A buggy
                    // check must not be able to emit rm or a shell.
                    const ALLOWED_PROGRAMS: &[&str] = &[
                        "systemctl",
                        "journalctl",
                        "docker",
                        "apt-get",
                        "dnf",
                        "pacman",
                        "paccache",
                        "zypper",
                        "apk",
                        "snap",
                        "timedatectl",
                        "sysctl",
                        "mv",
                    ];
                    let mut programs = vec![program.as_str()];
                    if let Some(u) = undo {
                        if let FixStep::Command {
                            program: uprogram, ..
                        } = u.as_ref()
                        {
                            programs.push(uprogram.as_str());
                        }
                    }
                    for p in programs {
                        if p.trim().is_empty() {
                            return Err(ExecError::Refused("command step has no program".into()));
                        }
                        if !ALLOWED_PROGRAMS.contains(&p) {
                            return Err(ExecError::Refused(format!(
                                "command step program is not allowed: {}",
                                p
                            )));
                        }
                    }
                    // sysctl writes kernel settings, so its route is
                    // narrower than the program allowlist: one write
                    // of one named setting to a plain number. The
                    // setting list is the kernel-settings check's
                    // judged set; anything else is refused, in the
                    // step and in its undo alike.
                    if program == "sysctl" {
                        validate_sysctl_args(args)?;
                    }
                    if let Some(u) = undo {
                        if let FixStep::Command {
                            program: uprogram,
                            args: uargs,
                            ..
                        } = u.as_ref()
                        {
                            if uprogram == "sysctl" {
                                validate_sysctl_args(uargs)?;
                            }
                        }
                    }
                }
                FixStep::EmptyTrashOld { .. } if plan.safety != crate::fix::Safety::Confirm => {
                    return Err(ExecError::Refused("emptying trash must ask first".into()));
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn is_protected_path(&self, path: &Path) -> bool {
        let resolved = resolved_location(path);
        self.protected.iter().any(|p| {
            let protected = resolved_location(p);
            resolved == protected
                || resolved.starts_with(&protected)
                || protected.starts_with(&resolved)
        })
    }

    fn validate_trash_target(&self, path: &Path, sudo: bool) -> Result<(), ExecError> {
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
        if path.to_str().is_none() {
            return Err(ExecError::Refused(format!(
                "trash target path is not valid UTF-8: {}",
                path.display()
            )));
        }
        // Judge the target by where it really lives: canonicalized, so
        // ".." segments and symlinked parent directories cannot smuggle
        // a system path in as a home path. A symlink itself is judged by
        // its location and moved as a link.
        let resolved = resolved_location(path);
        let home = resolved_location(&self.home);
        let critical: Vec<PathBuf> = vec![
            PathBuf::from("/"),
            home.clone(),
            home.join(".ssh"),
            home.join(".config"),
            home.join(".local"),
            PathBuf::from("/etc"),
            PathBuf::from("/usr"),
            PathBuf::from("/bin"),
            PathBuf::from("/sbin"),
            PathBuf::from("/var"),
            PathBuf::from("/boot"),
            PathBuf::from("/root"),
            PathBuf::from("/opt"),
        ];
        if critical
            .iter()
            .any(|c| c == &resolved || c.starts_with(&resolved))
        {
            return Err(ExecError::Refused(format!(
                "refusing to trash critical directory: {}",
                path.display()
            )));
        }
        if self.is_protected_path(path) {
            return Err(ExecError::Refused(format!(
                "path is protected by config: {}",
                path.display()
            )));
        }
        if resolved.starts_with(resolved_location(&self.trash_dir).join("files")) {
            return Err(ExecError::Refused(format!(
                "path is already in the trash: {}",
                path.display()
            )));
        }
        if sudo {
            let allowed_roots = [
                PathBuf::from("/var/lib/systemd/coredump"),
                PathBuf::from("/var/log"),
                PathBuf::from("/var/cache"),
                PathBuf::from("/var/tmp"),
                PathBuf::from("/tmp"),
            ];
            if !allowed_roots.iter().any(|root| resolved.starts_with(root)) {
                return Err(ExecError::Refused(format!(
                    "refusing to trash system path outside known junk areas: {}",
                    path.display()
                )));
            }
        } else if !resolved.starts_with(&home) {
            return Err(ExecError::Refused(format!(
                "trash target is outside your home directory: {}",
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
            FixStep::Chmod {
                path, mode, sudo, ..
            } => {
                let old = current_mode(path)?;
                if *sudo {
                    let out = self.runner.run(
                        "chmod",
                        &[format!("{:o}", mode), path.display().to_string()],
                        true,
                    )?;
                    if !out.success {
                        return Err(ExecError::CommandFailed(format!(
                            "sudo chmod {:o} {} failed: {}",
                            mode,
                            path.display(),
                            out.stderr.trim()
                        )));
                    }
                } else {
                    set_mode(path, *mode)?;
                }
                Ok(vec![UndoAction::RestoreMode {
                    path: path.clone(),
                    mode: old,
                    sudo: *sudo,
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
            FixStep::Chmod {
                path, mode, sudo, ..
            } => Ok(UndoAction::RestoreMode {
                path: path.clone(),
                mode: *mode,
                sudo: *sudo,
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
        // Claim the slot by creating the info file with create_new:
        // two clinic processes trashing same-named items at once must
        // not pick the same slot and overwrite each other's metadata.
        let info_content = format!(
            "[Trash Info]\nPath={}\nDeletionDate={}\n",
            percent_encode(&path.display().to_string()),
            sys::format_datetime(now)
        );
        let mut name = base.clone();
        let mut n = 1;
        let (dest, info) = loop {
            let info = info_dir.join(format!("{}.trashinfo", name));
            let dest = files_dir.join(&name);
            if dest.exists() || std::fs::symlink_metadata(&dest).is_ok() {
                name = format!("{}.{}", base, n);
                n += 1;
                continue;
            }
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&info)
            {
                Ok(mut f) => {
                    use std::io::Write;
                    // Metadata first so a crash never leaves an orphan file.
                    f.write_all(info_content.as_bytes())?;
                    break (dest, info);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    name = format!("{}.{}", base, n);
                    n += 1;
                }
                Err(e) => return Err(e.into()),
            }
        };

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
            sudo,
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
            // Best effort per item: one stubborn entry does not stop
            // the rest from being emptied.
            let removed_file = match std::fs::symlink_metadata(&file_path) {
                Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                    std::fs::remove_dir_all(&file_path).is_ok()
                }
                Ok(_) => std::fs::remove_file(&file_path).is_ok(),
                Err(_) => true, // already gone; the info record is stale
            };
            if removed_file && std::fs::remove_file(&info_path).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }

    // ---- undo --------------------------------------------------------------

    fn preflight_undo(&self, actions: &[UndoAction]) -> Result<(), ExecError> {
        for action in actions {
            if let UndoAction::RestoreTrash {
                original, trashed, ..
            } = action
            {
                if original.exists() || std::fs::symlink_metadata(original).is_ok() {
                    return Err(ExecError::Refused(format!(
                        "cannot restore: {} already exists",
                        original.display()
                    )));
                }
                if !trashed.exists() && std::fs::symlink_metadata(trashed).is_err() {
                    return Err(ExecError::Refused(format!(
                        "cannot restore: trashed item is missing: {}",
                        trashed.display()
                    )));
                }
            }
        }
        Ok(())
    }

    fn run_undo_actions(&self, actions: &[UndoAction]) -> Result<Vec<String>, ExecError> {
        self.preflight_undo(actions)?;
        let mut notes = Vec::new();
        for action in actions.iter().rev() {
            notes.push(self.run_one_undo_action(action)?);
        }
        Ok(notes)
    }

    fn run_one_undo_action(&self, action: &UndoAction) -> Result<String, ExecError> {
        match action {
            UndoAction::RestoreTrash {
                original,
                trashed,
                info,
                sudo,
            } => {
                if original.exists() || std::fs::symlink_metadata(original).is_ok() {
                    return Err(ExecError::Refused(format!(
                        "cannot restore: {} already exists",
                        original.display()
                    )));
                }
                if let Some(parent) = original.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                if *sudo {
                    let out = self.runner.run(
                        "mv",
                        &[
                            trashed.display().to_string(),
                            original.display().to_string(),
                        ],
                        true,
                    )?;
                    if !out.success {
                        return Err(ExecError::CommandFailed(format!(
                            "sudo mv failed: {}",
                            out.stderr.trim()
                        )));
                    }
                } else {
                    move_path(trashed, original)?;
                }
                let _ = std::fs::remove_file(info);
                Ok(format!("restored {}", original.display()))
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
                Ok(format!("ran {} {}", program, args.join(" ")))
            }
            UndoAction::RestoreMode { path, mode, sudo } => {
                if *sudo {
                    let out = self.runner.run(
                        "chmod",
                        &[format!("{:o}", mode), path.display().to_string()],
                        true,
                    )?;
                    if !out.success {
                        return Err(ExecError::CommandFailed(format!(
                            "undo sudo chmod {:o} {} failed: {}",
                            mode,
                            path.display(),
                            out.stderr.trim()
                        )));
                    }
                } else {
                    set_mode(path, *mode)?;
                }
                Ok(format!("restored mode {:o} on {}", mode, path.display()))
            }
            UndoAction::Irreversible { note } => Ok(format!("not reversible: {}", note)),
        }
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
        f.sync_all()?;
        Ok(())
    }

    /// Make sure the undo log can be appended to before a fix runs.
    fn preflight_log(&self) -> Result<(), ExecError> {
        if let Some(parent) = self.undo_log.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.undo_log)?;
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
            // A torn final line (crash mid-append) must not brick undo:
            // unparseable lines are skipped here and preserved verbatim
            // by write_log, so the good records keep working.
            if let Ok(rec) = serde_json::from_str::<UndoRecord>(line) {
                records.push(rec);
            }
        }
        Ok(records)
    }

    /// Lines in the current log file that do not parse as records.
    /// They are kept verbatim across rewrites instead of being dropped.
    fn preserved_log_lines(&self) -> Vec<String> {
        let Ok(content) = std::fs::read_to_string(&self.undo_log) else {
            return Vec::new();
        };
        content
            .lines()
            .filter(|line| {
                !line.trim().is_empty() && serde_json::from_str::<UndoRecord>(line).is_err()
            })
            .map(|line| line.to_string())
            .collect()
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
        for line in self.preserved_log_lines() {
            out.push_str(&line);
            out.push('\n');
        }
        let tmp = self.undo_log.with_extension("jsonl.tmp");
        std::fs::write(&tmp, out)?;
        std::fs::rename(&tmp, &self.undo_log)?;
        Ok(())
    }
}

/// Where a path really lives, for safety comparisons. Existing paths
/// canonicalize (resolving ".." and symlinked parents). A symlink is
/// judged by its own location, not its target, because trashing moves
/// the link itself. Missing paths resolve through their nearest
/// existing ancestor with the remaining components normalized.
/// Kernel settings a command step may write. This is the
/// kernel-settings check's judged set, kept here so the
/// executor, not the check, decides what may change.
const SYSCTL_WRITABLE_KEYS: &[&str] = &[
    "kernel.dmesg_restrict",
    "kernel.kptr_restrict",
    "kernel.yama.ptrace_scope",
    "fs.suid_dumpable",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.conf.all.accept_redirects",
];

/// A sysctl step must be exactly one write of one writable
/// setting to a short plain number: `sysctl -w key=value`.
/// No other flags, no second assignment, no value that is
/// not digits.
fn validate_sysctl_args(args: &[String]) -> Result<(), ExecError> {
    let refuse = |why: &str| {
        Err(ExecError::Refused(format!(
            "sysctl step is not acceptable: {}",
            why
        )))
    };
    if args.len() != 2 || args[0] != "-w" {
        return refuse("only a single -w write is allowed");
    }
    let Some((key, value)) = args[1].split_once('=') else {
        return refuse("the write must name a setting and a value");
    };
    if !SYSCTL_WRITABLE_KEYS.contains(&key) {
        return refuse("that kernel setting may not be written");
    }
    if value.is_empty() || value.len() > 3 || !value.chars().all(|c| c.is_ascii_digit()) {
        return refuse("the value must be a plain number");
    }
    Ok(())
}

fn resolved_location(path: &Path) -> PathBuf {
    use std::path::Component;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
                let base = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
                return base.join(name);
            }
        }
    }
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    // Nearest existing ancestor plus normalized remainder.
    let mut ancestor = path;
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match ancestor.parent() {
            Some(parent) => {
                if let Some(name) = ancestor.file_name() {
                    rest.push(name.to_os_string());
                }
                ancestor = parent;
                if let Ok(base) = std::fs::canonicalize(ancestor) {
                    let mut out = base;
                    for part in rest.iter().rev() {
                        if part == ".." {
                            out.pop();
                        } else if part != "." {
                            out.push(part);
                        }
                    }
                    return out;
                }
            }
            None => {
                // No existing ancestor: normalize lexically.
                let mut out = PathBuf::new();
                for component in path.components() {
                    match component {
                        Component::ParentDir => {
                            out.pop();
                        }
                        Component::CurDir => {}
                        other => out.push(other.as_os_str()),
                    }
                }
                return out;
            }
        }
    }
}

/// Move a file/dir, falling back to copy+remove across filesystems.
fn move_path(src: &Path, dst: &Path) -> Result<(), ExecError> {
    match std::fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            copy_recursive(src, dst)?;
            let meta = std::fs::symlink_metadata(src)?;
            if meta.is_dir() && !meta.file_type().is_symlink() {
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
    if meta.file_type().is_symlink() {
        let target = std::fs::read_link(src)?;
        std::os::unix::fs::symlink(target, dst)?;
        return Ok(());
    }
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
    fn configured_trash_dir_is_used_and_undoable() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let cache = home.join(".cache").join("bigapp");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("blob.bin"), vec![0u8; 10]).unwrap();

        let custom_trash = home.join("my-trash");
        let ex = test_executor(home).with_trash_dir(custom_trash.clone());
        assert_eq!(ex.trash_dir(), custom_trash.as_path());
        let plan = FixPlan::new(
            "Trash bigapp cache",
            Safety::Safe,
            vec![FixStep::Trash {
                paths: vec![cache.clone()],
                sudo: false,
                description: "trash it".into(),
            }],
        );
        ex.apply(&plan, "cache-hogs", 1_700_000_000).unwrap();
        assert!(!cache.exists());
        // The file landed in the configured trash, not the default one.
        assert!(custom_trash.join("files").join("bigapp").exists());
        assert!(!home
            .join(".local")
            .join("share")
            .join("Trash")
            .join("files")
            .join("bigapp")
            .exists());

        ex.undo_last().unwrap();
        assert!(cache.join("blob.bin").exists());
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
                sudo: false,
                description: "chmod 600".into(),
            }],
        );
        ex.apply(&plan, "ssh-perms", 1_700_000_000).unwrap();
        assert_eq!(current_mode(&key).unwrap(), 0o600);
        ex.undo_last().unwrap();
        assert_eq!(current_mode(&key).unwrap(), 0o644);
    }

    /// A runner that performs chmod for real, so the sudo
    /// chmod route can be proven end to end without root.
    struct ChmodRunner;

    impl CommandRunner for ChmodRunner {
        fn run(&self, program: &str, args: &[String], sudo: bool) -> Result<CmdOutput, ExecError> {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(program, "chmod");
            assert!(sudo);
            let mode = u32::from_str_radix(&args[0], 8).unwrap();
            std::fs::set_permissions(&args[1], std::fs::Permissions::from_mode(mode))?;
            Ok(CmdOutput {
                stdout: String::new(),
                stderr: String::new(),
                success: true,
            })
        }
    }

    #[test]
    fn sudo_chmod_tightens_outside_home_and_undoes() {
        use std::os::unix::fs::PermissionsExt;
        let home_tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let key = outside.path().join("ssh_host_rsa_key");
        std::fs::write(&key, "host key").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();

        let ex = Executor::for_home(home_tmp.path().to_path_buf(), vec![])
            .with_runner(Box::new(ChmodRunner));
        let plan = FixPlan::new(
            "Tighten the SSH host key permissions",
            Safety::Safe,
            vec![FixStep::Chmod {
                path: key.clone(),
                mode: 0o600,
                sudo: true,
                description: "sudo chmod 600".into(),
            }],
        );
        ex.apply(&plan, "ssh-server-host-key-perms", 1_700_000_000)
            .unwrap();
        assert_eq!(current_mode(&key).unwrap(), 0o600);
        ex.undo_last().unwrap();
        assert_eq!(current_mode(&key).unwrap(), 0o644);
    }

    #[test]
    fn sudo_chmod_refuses_to_loosen_or_touch_a_directory() {
        use std::os::unix::fs::PermissionsExt;
        let home_tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let key = outside.path().join("ssh_host_rsa_key");
        std::fs::write(&key, "host key").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();

        let ex = Executor::for_home(home_tmp.path().to_path_buf(), vec![])
            .with_runner(Box::new(ChmodRunner));
        let loosen = FixPlan::new(
            "Loosen",
            Safety::Safe,
            vec![FixStep::Chmod {
                path: key.clone(),
                mode: 0o666,
                sudo: true,
                description: "sudo chmod 666".into(),
            }],
        );
        let err = ex.apply(&loosen, "x", 1_700_000_000).unwrap_err();
        assert!(err.to_string().contains("may only remove"), "{}", err);
        assert_eq!(current_mode(&key).unwrap(), 0o644);

        let dir_plan = FixPlan::new(
            "Directory",
            Safety::Safe,
            vec![FixStep::Chmod {
                path: outside.path().to_path_buf(),
                mode: 0o700,
                sudo: true,
                description: "sudo chmod 700".into(),
            }],
        );
        let err = ex.apply(&dir_plan, "x", 1_700_000_000).unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{}", err);
    }

    #[test]
    fn sudo_chmod_adds_the_sticky_bit_to_a_shared_folder_and_undoes() {
        use std::os::unix::fs::PermissionsExt;
        let home_tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let shared = outside.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();

        let ex = Executor::for_home(home_tmp.path().to_path_buf(), vec![])
            .with_runner(Box::new(ChmodRunner));
        let plan = FixPlan::new(
            "Add the sticky bit",
            Safety::Safe,
            vec![FixStep::Chmod {
                path: shared.clone(),
                mode: 0o1777,
                sudo: true,
                description: "sudo chmod 1777".into(),
            }],
        );
        ex.apply(&plan, "temp-folders", 1_700_000_000).unwrap();
        assert_eq!(current_mode(&shared).unwrap(), 0o1777);
        ex.undo_last().unwrap();
        assert_eq!(current_mode(&shared).unwrap(), 0o777);
    }

    #[test]
    fn sudo_chmod_sticky_exception_refuses_every_other_addition() {
        use std::os::unix::fs::PermissionsExt;
        let home_tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let ex = Executor::for_home(home_tmp.path().to_path_buf(), vec![])
            .with_runner(Box::new(ChmodRunner));

        // Sticky on a folder that is not writable by everyone.
        let private = outside.path().join("private");
        std::fs::create_dir(&private).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o755)).unwrap();
        let plan = FixPlan::new(
            "Sticky",
            Safety::Safe,
            vec![FixStep::Chmod {
                path: private.clone(),
                mode: 0o1755,
                sudo: true,
                description: "sudo chmod 1755".into(),
            }],
        );
        assert!(ex.apply(&plan, "x", 1_700_000_000).is_err());
        assert_eq!(current_mode(&private).unwrap(), 0o755);

        // Sticky plus another change on a shared folder.
        let shared = outside.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        let plan = FixPlan::new(
            "Sticky and loosen",
            Safety::Safe,
            vec![FixStep::Chmod {
                path: shared.clone(),
                mode: 0o1777 | 0o2000,
                sudo: true,
                description: "sudo chmod 3777".into(),
            }],
        );
        assert!(ex.apply(&plan, "x", 1_700_000_000).is_err());
        assert_eq!(current_mode(&shared).unwrap(), 0o777);

        // The sticky bit on a regular file.
        let file = outside.path().join("file");
        std::fs::write(&file, "x").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        let plan = FixPlan::new(
            "Sticky file",
            Safety::Safe,
            vec![FixStep::Chmod {
                path: file.clone(),
                mode: 0o1666,
                sudo: true,
                description: "sudo chmod 1666".into(),
            }],
        );
        assert!(ex.apply(&plan, "x", 1_700_000_000).is_err());
        assert_eq!(current_mode(&file).unwrap(), 0o666);
    }

    #[test]
    fn home_chmod_round_trip() {
        // The ssh-home-perms fix chmods the home directory itself
        // (775 to 755, so sshd StrictModes accepts key login
        // again). The home directory is its own ancestor check
        // boundary, so this proves the step validates, applies,
        // and undo restores the exact old mode.
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o775)).unwrap();

        let ex = test_executor(home);
        let plan = FixPlan::new(
            "Remove group and other write access from the home directory",
            Safety::Safe,
            vec![FixStep::Chmod {
                path: home.to_path_buf(),
                mode: 0o755,
                sudo: false,
                description: "chmod 755 home".into(),
            }],
        );
        ex.apply(&plan, "ssh-home-perms", 1_700_000_000).unwrap();
        assert_eq!(current_mode(home).unwrap(), 0o755);
        ex.undo_last().unwrap();
        assert_eq!(current_mode(home).unwrap(), 0o775);
    }

    #[test]
    fn home_chmod_refused_when_a_protected_path_sits_inside() {
        // A protected path under the home directory makes the home
        // directory an ancestor of a protected path, and chmod
        // validation refuses ancestors. The ssh-perms check reads
        // the same rule and offers no fix in that case; this test
        // pins the executor side of the contract.
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o775)).unwrap();

        let ex = Executor::for_home(home.to_path_buf(), vec![home.join("keep")])
            .with_runner(Box::new(FakeRunner::new()));
        let plan = FixPlan::new(
            "Remove group and other write access from the home directory",
            Safety::Safe,
            vec![FixStep::Chmod {
                path: home.to_path_buf(),
                mode: 0o755,
                sudo: false,
                description: "chmod 755 home".into(),
            }],
        );
        assert!(ex.apply(&plan, "ssh-home-perms", 1_700_000_000).is_err());
        assert_eq!(current_mode(home).unwrap(), 0o775);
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
    fn safe_irreversible_plan_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = test_executor(tmp.path());
        let plan = FixPlan::new(
            "Vacuum journal",
            Safety::Safe,
            vec![FixStep::Command {
                program: "journalctl".into(),
                args: vec!["--vacuum-size=500M".into()],
                sudo: true,
                description: "vacuum".into(),
                undo: None,
            }],
        );
        assert!(matches!(
            ex.apply(&plan, "journal-size", 0),
            Err(ExecError::Refused(_))
        ));
    }

    #[test]
    fn disallowed_program_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = test_executor(tmp.path());
        let plan = FixPlan::new(
            "Sneaky",
            Safety::Confirm,
            vec![FixStep::Command {
                program: "rm".into(),
                args: vec!["-rf".into(), "/".into()],
                sudo: false,
                description: "no".into(),
                undo: None,
            }],
        );
        assert!(matches!(
            ex.validate_plan(&plan),
            Err(ExecError::Refused(_))
        ));
    }

    #[test]
    fn partial_undo_keeps_remaining_actions() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let a = home.join("a.txt");
        let b = home.join("b.txt");
        std::fs::write(&a, "a").unwrap();
        std::fs::write(&b, "b").unwrap();
        for p in [&a, &b] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let ex = test_executor(home);
        let plan = FixPlan::new(
            "Tighten two files",
            Safety::Safe,
            vec![
                FixStep::Chmod {
                    path: a.clone(),
                    mode: 0o600,
                    sudo: false,
                    description: "chmod a".into(),
                },
                FixStep::Chmod {
                    path: b.clone(),
                    mode: 0o600,
                    sudo: false,
                    description: "chmod b".into(),
                },
            ],
        );
        ex.apply(&plan, "test", 1_700_000_000).unwrap();
        std::fs::remove_file(&b).unwrap();
        // Best effort: b cannot be restored, but a still is, and only
        // b's action stays in the log for the retry.
        assert!(matches!(
            ex.undo_last(),
            Err(ExecError::PartialUndo { failed: 1, .. })
        ));
        assert_eq!(current_mode(&a).unwrap(), 0o644);
        assert_eq!(ex.history().unwrap().len(), 1);
        assert_eq!(ex.history().unwrap()[0].actions.len(), 1);
        std::fs::write(&b, "b").unwrap();
        std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o600)).unwrap();
        ex.undo_last().unwrap();
        assert_eq!(current_mode(&a).unwrap(), 0o644);
        assert_eq!(current_mode(&b).unwrap(), 0o644);
        assert!(ex.history().unwrap().is_empty());
    }

    #[test]
    fn corrupt_log_line_does_not_brick_undo() {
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
        ex.apply(&plan, "cache-hogs", 1_700_000_000).unwrap();
        // Simulate a torn append from a crash.
        let log = home.join(".local/share/clinic/undo.jsonl");
        let mut content = std::fs::read_to_string(&log).unwrap();
        content.push_str("{\"id\":\"torn");
        std::fs::write(&log, content).unwrap();

        ex.undo_last().unwrap();
        assert!(cache.join("blob.bin").exists());
        // The torn line survives the rewrite instead of vanishing.
        let after = std::fs::read_to_string(&log).unwrap();
        assert!(after.contains("torn"));
        assert!(matches!(ex.undo_last(), Err(ExecError::NothingToUndo)));
    }

    #[test]
    fn trash_target_with_dotdot_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let ex = test_executor(home);
        let sneaky = home.join("..").join("etc");
        let plan = FixPlan::new(
            "Trash etc",
            Safety::Safe,
            vec![FixStep::Trash {
                paths: vec![sneaky],
                sudo: false,
                description: "trash it".into(),
            }],
        );
        assert!(ex.validate_plan(&plan).is_err());
        assert!(ex.apply(&plan, "test", 1_700_000_000).is_err());
    }

    #[test]
    fn snap_remove_plan_validates_and_unknown_programs_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = test_executor(tmp.path());
        let snap_plan = FixPlan::new(
            "Remove old snap revisions",
            Safety::Confirm,
            vec![FixStep::Command {
                program: "snap".into(),
                args: vec!["remove".into(), "firefox".into(), "--revision=4900".into()],
                sudo: true,
                description: "Remove old firefox revision 4900".into(),
                undo: None,
            }],
        )
        .with_warning("Old revisions are removed.");
        assert!(ex.validate_plan(&snap_plan).is_ok());

        let bad_plan = FixPlan::new(
            "Remove things",
            Safety::Confirm,
            vec![FixStep::Command {
                program: "rm".into(),
                args: vec!["-rf".into(), "/".into()],
                sudo: true,
                description: "Remove things".into(),
                undo: None,
            }],
        )
        .with_warning("Things are removed.");
        assert!(ex.validate_plan(&bad_plan).is_err());
    }

    #[test]
    fn timedatectl_ntp_plan_validates() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = test_executor(tmp.path());
        let plan = FixPlan::new(
            "Turn on network time synchronization",
            Safety::Confirm,
            vec![FixStep::Command {
                program: "timedatectl".into(),
                args: vec!["set-ntp".into(), "true".into()],
                sudo: true,
                description: "Enable NTP so the clock stays synchronized".into(),
                undo: Some(Box::new(FixStep::Command {
                    program: "timedatectl".into(),
                    args: vec!["set-ntp".into(), "false".into()],
                    sudo: true,
                    description: "Turn NTP back off".into(),
                    undo: None,
                })),
            }],
        )
        .with_warning("The first correction can step the clock.");
        assert!(ex.validate_plan(&plan).is_ok());
    }

    #[test]
    fn sysctl_plan_validates_only_for_judged_settings() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = test_executor(tmp.path());
        let sysctl_plan = |args: Vec<String>, undo_args: Option<Vec<String>>| {
            FixPlan::new(
                "Switch a kernel safety setting on",
                Safety::Confirm,
                vec![FixStep::Command {
                    program: "sysctl".into(),
                    args,
                    sudo: true,
                    description: "Write the safe value".into(),
                    undo: undo_args.map(|u| {
                        Box::new(FixStep::Command {
                            program: "sysctl".into(),
                            args: u,
                            sudo: true,
                            description: "Restore the old value".into(),
                            undo: None,
                        })
                    }),
                }],
            )
            .with_warning("The write lasts until the next reboot.")
        };
        let good = sysctl_plan(
            vec!["-w".into(), "kernel.dmesg_restrict=1".into()],
            Some(vec!["-w".into(), "kernel.dmesg_restrict=0".into()]),
        );
        assert!(ex.validate_plan(&good).is_ok());
        // A setting outside the judged set is refused, even
        // though sysctl itself is an allowed program.
        let other_key = sysctl_plan(vec!["-w".into(), "vm.swappiness=10".into()], None);
        assert!(ex.validate_plan(&other_key).is_err());
        // A value that is not a plain number is refused.
        let bad_value = sysctl_plan(
            vec!["-w".into(), "kernel.dmesg_restrict=1;reboot".into()],
            None,
        );
        assert!(ex.validate_plan(&bad_value).is_err());
        // Anything but one -w write is refused: no loading
        // files, no second assignment.
        let load_file = sysctl_plan(vec!["-p".into(), "/etc/sysctl.conf".into()], None);
        assert!(ex.validate_plan(&load_file).is_err());
        let two_writes = sysctl_plan(
            vec![
                "-w".into(),
                "kernel.dmesg_restrict=1".into(),
                "kernel.kptr_restrict=1".into(),
            ],
            None,
        );
        assert!(ex.validate_plan(&two_writes).is_err());
        // The undo is held to the same rule.
        let bad_undo = sysctl_plan(
            vec!["-w".into(), "fs.suid_dumpable=0".into()],
            Some(vec!["-w".into(), "kernel.sysrq=1".into()]),
        );
        assert!(ex.validate_plan(&bad_undo).is_err());
    }

    #[test]
    fn zypper_and_apk_cache_plans_validate() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = test_executor(tmp.path());
        for program in ["zypper", "apk"] {
            let plan = FixPlan::new(
                "Clean the package cache",
                Safety::Confirm,
                vec![FixStep::Command {
                    program: program.into(),
                    args: vec!["clean".into()],
                    sudo: true,
                    description: "Delete cached package files".into(),
                    undo: None,
                }],
            )
            .with_warning("Cached packages are deleted.");
            assert!(ex.validate_plan(&plan).is_ok(), "{}", program);
        }
    }

    #[test]
    fn trashinfo_date_round_trip() {
        let ts = 1_700_000_000u64;
        let s = format!("DeletionDate={}", sys::format_datetime(ts));
        assert_eq!(parse_trashinfo_date(&s), Some(ts));
    }
}
