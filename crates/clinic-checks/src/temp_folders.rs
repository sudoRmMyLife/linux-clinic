//! Shared temp folders: the folders every account writes to
//! must stop accounts deleting each other's files.
//!
//! A world-writable folder lets every local account create
//! files in it, which is exactly what a shared temp folder is
//! for. The sticky bit is the other half of that design: with
//! it set, only a file's owner (or root) can delete or rename
//! the file, so one account cannot clear out or replace
//! another account's temp files. Without it, any local
//! account can delete a file another program is about to
//! read, or replace it first, and the program that trusted
//! the path acts on the wrong bytes. The world-writable
//! check covers the home folder and treats the sticky model
//! as designed; nothing judged the system folders that model
//! exists for.
//!
//! Only provable states score: a folder counts only when it
//! exists, is a real directory (symbolic links are never
//! followed, so the folder a link points at is judged where
//! it lives), is writable by everyone, and lacks the sticky
//! bit. A folder with the sticky bit is the designed state
//! and stays quiet, as does a folder that is not writable by
//! everyone and a folder that does not exist. Contents are
//! never read; the mode bits alone decide.
//!
//! The fix adds the sticky bit and nothing else (1777 stays
//! 1777 in shape: every existing bit is kept). Undo restores
//! the old mode. The executor accepts this one widening of
//! its sudo chmod rule, a directory gaining only the sticky
//! bit while it is writable by everyone, because the bit
//! only ever restricts who can delete. Folders protected by
//! config are listed with the exact manual command instead.
//! Containers skip because the image owns these folders and
//! a mode change there dies with the container.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use clinic_core::firewall::in_container;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Safety,
    ScoreCategory, Severity,
};

pub struct TempFoldersCheck;

/// The shared temp folders every distribution ships. Fixed
/// paths only: a TMPDIR value belongs to one shell session,
/// not to the machine, so it is not judged here.
const SHARED_TEMP_FOLDERS: &[&str] = &["/tmp", "/var/tmp", "/dev/shm"];

struct Fault {
    path: PathBuf,
    mode: u32,
    fixable: bool,
}

impl Check for TempFoldersCheck {
    fn id(&self) -> &'static str {
        "temp-folders"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let paths: Vec<PathBuf> = SHARED_TEMP_FOLDERS.iter().map(PathBuf::from).collect();
        self.run_with(ctx, &paths, in_container())
    }
}

impl TempFoldersCheck {
    fn run_with(&self, ctx: &CheckContext, paths: &[PathBuf], container: bool) -> CheckOutcome {
        if container {
            return CheckOutcome::skipped(
                "running in a container; the container image owns the shared temp folders",
            );
        }
        let mut faults: Vec<Fault> = Vec::new();
        let mut examined = 0usize;
        for path in paths {
            let meta = match std::fs::symlink_metadata(path) {
                Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => meta,
                _ => continue,
            };
            examined += 1;
            let mode = meta.permissions().mode() & 0o7777;
            if mode & 0o002 == 0 || mode & 0o1000 != 0 {
                continue;
            }
            faults.push(Fault {
                path: path.clone(),
                mode,
                fixable: !ctx.config.is_protected(path),
            });
        }
        if faults.is_empty() {
            if examined == 0 {
                return CheckOutcome::skipped("no shared temp folders found on this machine");
            }
            return CheckOutcome::clean();
        }

        let points = (faults.len() as f32 * 3.0).min(6.0);
        let names: Vec<String> = faults
            .iter()
            .map(|f| format!("{} (mode {:o})", f.path.display(), f.mode))
            .collect();
        let title = if faults.len() == 1 {
            format!(
                "Shared temp folder {} lets any account delete other accounts' files",
                faults[0].path.display()
            )
        } else {
            format!(
                "{} shared temp folders let any account delete other accounts' files",
                faults.len()
            )
        };
        let mut explanation = format!(
            "These folders are writable by every local account, which is right for \
             shared temp space, but they are missing the sticky bit that completes \
             the design:\n{}\n\
             With the sticky bit set, only a file's owner can delete or rename it. \
             Without it, any local account can delete a temp file another program \
             is about to read, or replace it first so the program acts on the \
             wrong bytes. Programs that keep working files here, installers, \
             editors, and build tools among them, trust the path they created. \
             The fix adds the sticky bit and keeps every other permission as it \
             is, so creating files works exactly as before; only deleting other \
             accounts' files stops. Undo restores the old mode. To make the \
             change yourself, run `sudo chmod +t <folder>` for each folder above.",
            names.join("\n")
        );
        let steps: Vec<FixStep> = faults
            .iter()
            .filter(|f| f.fixable)
            .map(|f| FixStep::Chmod {
                path: f.path.clone(),
                mode: f.mode | 0o1000,
                sudo: true,
                description: format!(
                    "sudo chmod {:o} {} (add the sticky bit)",
                    f.mode | 0o1000,
                    f.path.display()
                ),
            })
            .collect();
        let manual: Vec<String> = faults
            .iter()
            .filter(|f| !f.fixable)
            .map(|f| {
                format!(
                    "sudo chmod +t {} (protected by config, left out of the automatic fix)",
                    f.path.display()
                )
            })
            .collect();
        if !manual.is_empty() {
            explanation.push_str(&format!(
                "\nThe automatic fix leaves these out, so run these yourself \
                 when ready:\n{}",
                manual.join("\n")
            ));
        }

        let mut finding = Finding::new(
            "temp-folders",
            self.id(),
            Family::Hygiene,
            title,
            explanation,
            Severity::High,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Hygiene,
            points,
            format!(
                "{} shared temp folder{} without the sticky bit",
                faults.len(),
                if faults.len() == 1 { "" } else { "s" }
            ),
        ));
        if !steps.is_empty() {
            finding = finding.with_fix(FixPlan::new(
                "Add the sticky bit to the shared temp folders",
                Safety::Safe,
                steps,
            ));
        }
        CheckOutcome::findings(vec![finding])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    use clinic_core::{Config, DistroInfo};

    fn ctx(home: &Path) -> CheckContext {
        CheckContext {
            home: home.to_path_buf(),
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: 1_700_000_000,
        }
    }

    fn folder(root: &Path, name: &str, mode: u32) -> PathBuf {
        let p = root.join(name);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    #[test]
    fn world_writable_without_sticky_scores_with_a_sticky_fix() {
        let tmp = tempfile::tempdir().unwrap();
        let shared = folder(tmp.path(), "shared", 0o777);
        let outcome =
            TempFoldersCheck.run_with(&ctx(tmp.path()), std::slice::from_ref(&shared), false);
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.deduction.as_ref().unwrap().points, 3.0);
        let fix = finding.fix.as_ref().expect("fix offered");
        assert_eq!(fix.safety, Safety::Safe);
        assert_eq!(fix.steps.len(), 1);
        match &fix.steps[0] {
            FixStep::Chmod {
                path, mode, sudo, ..
            } => {
                assert_eq!(path, &shared);
                assert_eq!(*mode, 0o1777);
                assert!(*sudo);
            }
            other => panic!("expected a chmod step, got {:?}", other),
        }
    }

    #[test]
    fn sticky_and_private_folders_stay_quiet() {
        let tmp = tempfile::tempdir().unwrap();
        let sticky = folder(tmp.path(), "sticky", 0o1777);
        let private = folder(tmp.path(), "private", 0o755);
        let outcome = TempFoldersCheck.run_with(&ctx(tmp.path()), &[sticky, private], false);
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.is_none());
    }

    #[test]
    fn points_grow_with_folders_and_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let paths: Vec<PathBuf> = ["a", "b", "c"]
            .iter()
            .map(|n| folder(tmp.path(), n, 0o777))
            .collect();
        let outcome = TempFoldersCheck.run_with(&ctx(tmp.path()), &paths, false);
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].deduction.as_ref().unwrap().points, 6.0);
        assert_eq!(outcome.findings[0].fix.as_ref().unwrap().steps.len(), 3);
    }

    #[test]
    fn missing_and_symlinked_folders_are_not_judged() {
        let tmp = tempfile::tempdir().unwrap();
        let target = folder(tmp.path(), "target", 0o777);
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let missing = tmp.path().join("missing");
        let outcome = TempFoldersCheck.run_with(&ctx(tmp.path()), &[link, missing], false);
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.unwrap().contains("no shared temp folders"));
    }

    #[test]
    fn protected_folder_is_listed_without_a_fix_step() {
        let tmp = tempfile::tempdir().unwrap();
        let shared = folder(tmp.path(), "shared", 0o777);
        let config = Config {
            protected_paths: vec![shared.clone()],
            ..Config::default()
        };
        let ctx = CheckContext {
            home: tmp.path().to_path_buf(),
            config,
            distro: DistroInfo::unknown(),
            now_unix: 1_700_000_000,
        };
        let outcome = TempFoldersCheck.run_with(&ctx, std::slice::from_ref(&shared), false);
        assert_eq!(outcome.findings.len(), 1);
        assert!(outcome.findings[0].fix.is_none());
        assert!(outcome.findings[0].explanation.contains("sudo chmod +t"));
    }

    #[test]
    fn containers_skip_with_the_reason_named() {
        let tmp = tempfile::tempdir().unwrap();
        let shared = folder(tmp.path(), "shared", 0o777);
        let outcome = TempFoldersCheck.run_with(&ctx(tmp.path()), &[shared], true);
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.unwrap().contains("container"));
    }
}
