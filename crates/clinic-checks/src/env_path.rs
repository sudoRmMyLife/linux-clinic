//! PATH hygiene: does command lookup search anywhere it
//! should not?
//!
//! Every command a user types is found through PATH, in
//! order, first match wins. Three entry shapes turn that
//! lookup into a trap. An empty entry (a leading, trailing,
//! or doubled colon) and a relative entry both search the
//! folder the user happens to be in, so a program planted
//! there runs under a trusted name. A folder writable by
//! everyone lets any local user plant such a program. The
//! env tool explains the whole path; this check scores only
//! those three cases, plus a PATH that is unset or empty.
//! Missing folders and duplicates are worth knowing about
//! but harmless, so they deduct nothing and stay in the
//! tool's read.
//!
//! The check judges the PATH the clinic was started with:
//! the shell's PATH from a terminal, the restricted PATH
//! under sudo, the service PATH under systemd. The findings
//! say so, because the honest scope is the environment the
//! evidence came from.
//!
//! Fixes stay narrow. Removing world-write from a folder in
//! the user's own home is a reversible chmod with an undo,
//! offered when every flagged folder qualifies. System
//! folders and PATH edits themselves belong to the user:
//! the finding names the exact commands instead of guessing
//! at startup files.

use std::path::{Path, PathBuf};

use clinic_core::env::{collect_path_analysis, PathAnalysis, PathEntry, PathEntryKind, PathState};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Safety,
    ScoreCategory, Severity,
};

pub struct EnvPathCheck;

impl Check for EnvPathCheck {
    fn id(&self) -> &'static str {
        "env-path"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let analysis = collect_path_analysis();
        decide(&analysis, &ctx.home)
    }
}

fn decide(analysis: &PathAnalysis, home: &Path) -> CheckOutcome {
    match analysis.state {
        PathState::Unset => {
            return CheckOutcome::findings(vec![Finding::new(
                "env-path-unset",
                "env-path",
                Family::Hygiene,
                "PATH is not set".to_string(),
                "The clinic was started without a PATH, so command lookup falls back to a built-in default that may not match your shell. Programs started the same way (services, cron jobs, scripts with a bare environment) inherit the same gap. Set PATH in your shell startup file, for example `export PATH=/usr/local/bin:/usr/bin:/bin:$HOME/.local/bin` in ~/.bashrc or ~/.zshrc; `clinic env` lists your startup files and shows the PATH each new terminal would get. The clinic does not edit startup files itself: which file your shell reads is your setup to choose.".to_string(),
                Severity::Low,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                2.0,
                "PATH is not set".to_string(),
            ))]);
        }
        PathState::Empty => {
            return CheckOutcome::findings(vec![Finding::new(
                "env-path-empty",
                "env-path",
                Family::Hygiene,
                "PATH is set but empty".to_string(),
                "An empty PATH makes the shell search only the current folder, so a program planted in the folder you happen to be in can run under a trusted command name, and installed commands are not found at all. Set PATH in your shell startup file, for example `export PATH=/usr/local/bin:/usr/bin:/bin:$HOME/.local/bin` in ~/.bashrc or ~/.zshrc; `clinic env` lists your startup files. The clinic does not edit startup files itself: which file your shell reads is your setup to choose.".to_string(),
                Severity::Low,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                2.0,
                "PATH is set but empty".to_string(),
            ))]);
        }
        PathState::Present => {}
    }

    let mut findings: Vec<Finding> = Vec::new();

    let current_dir: Vec<&PathEntry> = analysis
        .entries
        .iter()
        .filter(|e| e.kind != PathEntryKind::Absolute)
        .collect();
    if !current_dir.is_empty() {
        let named: Vec<String> = current_dir
            .iter()
            .take(4)
            .map(|e| match e.kind {
                PathEntryKind::Empty => format!("#{} (empty entry)", e.position),
                _ => format!("#{} ({})", e.position, e.entry),
            })
            .collect();
        let more = if current_dir.len() > 4 {
            format!(" and {} more", current_dir.len() - 4)
        } else {
            String::new()
        };
        findings.push(
            Finding::new(
                "env-path-current-dir",
                "env-path",
                Family::Hygiene,
                format!(
                    "PATH searches the current folder ({} entr{})",
                    current_dir.len(),
                    if current_dir.len() == 1 { "y" } else { "ies" }
                ),
                format!(
                    "Entries {}{} make the shell search the folder you happen to be in: an empty entry (a leading, trailing, or doubled colon in PATH) means the current folder, and a relative entry is resolved against it. A program planted in a downloaded or shared folder can then run under a trusted command name when you type it there. Remove the empty or relative entry from PATH in your shell startup file; `clinic env` shows the full PATH in order and lists your startup files. The clinic does not edit startup files itself: which file your shell reads is your setup to choose. This finding judges the PATH the clinic was started with, which is your shell's PATH from a terminal; sudo and cron use their own.",
                    named.join(", "),
                    more
                ),
                Severity::Medium,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                3.0,
                format!(
                    "PATH searches the current folder ({} entr{})",
                    current_dir.len(),
                    if current_dir.len() == 1 { "y" } else { "ies" }
                ),
            )),
        );
    }

    let writable: Vec<&PathEntry> = analysis
        .entries
        .iter()
        .filter(|e| e.world_writable == Some(true))
        .collect();
    if !writable.is_empty() {
        findings.push(writable_finding(&writable, home));
    }

    if findings.is_empty() {
        CheckOutcome::clean()
    } else {
        CheckOutcome::findings(findings)
    }
}

/// True when tightening this folder is a safe, reversible
/// chmod the executor can undo: a real folder (not a link)
/// inside the user's home, with known permissions.
fn fixable(entry: &PathEntry, canonical_home: &Path) -> Option<u32> {
    if entry.kind != PathEntryKind::Absolute || entry.symlink {
        return None;
    }
    if entry.is_directory != Some(true) || entry.world_writable != Some(true) {
        return None;
    }
    let canonical = entry.canonical.as_deref()?;
    if !Path::new(canonical).starts_with(canonical_home) {
        return None;
    }
    let mode = u32::from_str_radix(entry.mode.as_deref()?, 8).ok()?;
    Some(mode & !0o002 & 0o7777)
}

fn writable_finding(writable: &[&PathEntry], home: &Path) -> Finding {
    let canonical_home = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let named: Vec<String> = writable
        .iter()
        .take(4)
        .map(|e| {
            format!(
                "{} (#{}, {})",
                e.entry,
                e.position,
                e.mode.as_deref().unwrap_or("?")
            )
        })
        .collect();
    let more = if writable.len() > 4 {
        format!(" and {} more", writable.len() - 4)
    } else {
        String::new()
    };

    let fix_modes: Vec<Option<u32>> = writable
        .iter()
        .map(|e| fixable(e, &canonical_home))
        .collect();
    let all_fixable = fix_modes.iter().all(|m| m.is_some());

    let guidance = if all_fixable {
        "The fix removes write permission for others from each folder (chmod o-w) and records the old permissions, so `clinic undo` restores them. Taking a folder out of PATH in your startup file works too; `clinic env` shows the full PATH in order.".to_string()
    } else {
        let commands: Vec<String> = writable
            .iter()
            .take(3)
            .map(|e| {
                if fixable(e, &canonical_home).is_some() {
                    format!("`chmod o-w {}`", e.entry)
                } else {
                    format!("`sudo chmod o-w {}`", e.entry)
                }
            })
            .collect();
        format!(
            "To close the hole, remove write permission for others ({}), or take the folder out of PATH in your shell startup file. The clinic offers no automatic fix here: at least one folder sits outside your home, where changing permissions is an administrator decision. `clinic env` shows the full PATH in order.",
            commands.join(", ")
        )
    };

    let mut finding = Finding::new(
        "env-path-writable",
        "env-path",
        Family::Hygiene,
        format!(
            "{} PATH folder(s) writable by everyone",
            writable.len()
        ),
        format!(
            "Anyone can write into {}{}. A program planted in one of these folders runs when you type its name, as long as no earlier PATH folder provides that name, and the folder's position decides how much of your command set it can shadow. {} This finding judges the PATH the clinic was started with, which is your shell's PATH from a terminal; sudo and cron use their own.",
            named.join(", "),
            more,
            guidance
        ),
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        3.0,
        format!("{} PATH folder(s) writable by everyone", writable.len()),
    ));

    if all_fixable {
        let steps: Vec<FixStep> = writable
            .iter()
            .zip(fix_modes.iter())
            .map(|(e, mode)| {
                let mode = mode.unwrap_or(0o755);
                FixStep::Chmod {
                    path: PathBuf::from(e.entry.clone()),
                    mode,
                    sudo: false,
                    description: format!("chmod {:o} {} (remove write for others)", mode, e.entry),
                }
            })
            .collect();
        finding = finding.with_fix(FixPlan::new(
            "Remove write permission for others from PATH folders",
            Safety::Safe,
            steps,
        ));
    }
    finding
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::env::{analyze_path, DirProbe, EnvProbes};

    fn dir(mode: u32, canonical: &str) -> DirProbe {
        DirProbe {
            exists: true,
            is_directory: true,
            mode: Some(mode),
            symlink: false,
            canonical: Some(canonical.to_string()),
            executables: Vec::new(),
            truncated: false,
            readable: true,
        }
    }

    fn probes() -> EnvProbes<'static> {
        EnvProbes {
            probe_dir: &|path: &str, _scan: bool| match path {
                "/usr/bin" => dir(0o755, "/usr/bin"),
                "/home/mehdi/bin" => dir(0o777, "/home/mehdi/bin"),
                "/home/mehdi/tools" => dir(0o757, "/home/mehdi/tools"),
                "/opt/shared" => dir(0o777, "/opt/shared"),
                "/home/mehdi/linkbin" => DirProbe {
                    symlink: true,
                    ..dir(0o777, "/home/mehdi/bin")
                },
                _ => DirProbe::default(),
            },
            file_exists: &|_: &str| false,
            file_size: &|_: &str| None,
            dir_mode: &|_: &str| None,
        }
    }

    fn decide_path(path: Option<&str>) -> CheckOutcome {
        let analysis = analyze_path(path, 0, false, &probes());
        decide(&analysis, Path::new("/home/mehdi"))
    }

    fn findings_of(outcome: CheckOutcome) -> Vec<Finding> {
        assert!(
            outcome.skipped.is_none(),
            "unexpected skip: {:?}",
            outcome.skipped
        );
        assert!(!outcome.findings.is_empty(), "expected findings");
        outcome.findings
    }

    #[test]
    fn clean_path_is_clean() {
        let out = decide_path(Some("/usr/bin:/home/mehdi/bin2"));
        // /home/mehdi/bin2 is missing: harmless, no finding.
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_none());
    }

    #[test]
    fn unset_and_empty_path_are_low() {
        let f = findings_of(decide_path(None));
        assert_eq!(f[0].id, "env-path-unset");
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[0].deduction.as_ref().unwrap().points, 2.0);
        assert!(f[0].fix.is_none());

        let f = findings_of(decide_path(Some("")));
        assert_eq!(f[0].id, "env-path-empty");
        assert_eq!(f[0].severity, Severity::Low);
    }

    #[test]
    fn current_folder_entries_are_medium_report_only() {
        let f = findings_of(decide_path(Some("/usr/bin::bin")));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "env-path-current-dir");
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[0].deduction.as_ref().unwrap().points, 3.0);
        assert!(f[0].explanation.contains("#2 (empty entry)"));
        assert!(f[0].explanation.contains("#3 (bin)"));
        assert!(f[0].fix.is_none(), "PATH edits stay with the user");
    }

    #[test]
    fn writable_home_folders_get_a_chmod_fix() {
        let f = findings_of(decide_path(Some(
            "/home/mehdi/bin:/home/mehdi/tools:/usr/bin",
        )));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "env-path-writable");
        assert_eq!(f[0].severity, Severity::Medium);
        let fix = f[0].fix.as_ref().expect("home folders are fixable");
        assert_eq!(fix.safety, Safety::Safe);
        assert_eq!(fix.steps.len(), 2);
        match &fix.steps[0] {
            FixStep::Chmod { path, mode, .. } => {
                assert_eq!(path, &PathBuf::from("/home/mehdi/bin"));
                assert_eq!(*mode, 0o775);
            }
            other => panic!("expected chmod step, got {:?}", other),
        }
        match &fix.steps[1] {
            FixStep::Chmod { mode, .. } => assert_eq!(*mode, 0o755),
            other => panic!("expected chmod step, got {:?}", other),
        }
    }

    #[test]
    fn writable_system_folder_is_report_only_with_sudo_guidance() {
        let f = findings_of(decide_path(Some("/opt/shared:/usr/bin")));
        assert_eq!(f[0].id, "env-path-writable");
        assert!(f[0].fix.is_none());
        assert!(f[0].explanation.contains("sudo chmod o-w /opt/shared"));
    }

    #[test]
    fn mixed_writable_folders_get_no_partial_fix() {
        let f = findings_of(decide_path(Some("/home/mehdi/bin:/opt/shared")));
        assert!(
            f[0].fix.is_none(),
            "a partial fix would leave the hole half open"
        );
        assert!(f[0].explanation.contains("chmod o-w /home/mehdi/bin"));
        assert!(f[0].explanation.contains("sudo chmod o-w /opt/shared"));
    }

    #[test]
    fn symlinked_writable_folder_gets_no_fix() {
        let f = findings_of(decide_path(Some("/home/mehdi/linkbin")));
        assert_eq!(f[0].id, "env-path-writable");
        assert!(f[0].fix.is_none(), "the executor refuses chmod on links");
    }

    #[test]
    fn both_risks_report_together() {
        let f = findings_of(decide_path(Some(":/opt/shared")));
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].id, "env-path-current-dir");
        assert_eq!(f[1].id, "env-path-writable");
    }
}
