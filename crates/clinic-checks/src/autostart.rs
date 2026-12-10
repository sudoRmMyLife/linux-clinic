//! Autostart entries that start nothing: login programs whose
//! entry files name programs that no longer exist.
//!
//! The timers check scores schedules that will never fire, but
//! nothing scored the other silent no-show: a program set to
//! start at login whose entry file outlived the program. The
//! desktop reads the entry, finds no program, and says nothing,
//! at every login, forever. `clinic startup` already reads the
//! entries the way the desktops do and classifies each one; this
//! check weighs the broken ones, so the tool and the checkup
//! never disagree about what an entry does.
//!
//! Only proven dead entries score. An entry counts as broken
//! only when it would start in this desktop (not switched off,
//! not limited to another desktop, not replaced by a winning
//! copy) and its program, or the `TryExec` check program the
//! desktop consults first, provably does not exist. Entries
//! whose program path cannot be judged stay quiet.
//!
//! The fix moves a broken entry file from the user's own
//! autostart folder to the trash: reversible, with undo
//! restoring the file, and harmless today because the entry
//! already starts nothing. System entries apply to every
//! account and the clinic only trashes files inside the home
//! folder and its known junk areas, so those stay manual, with
//! the standard per-account off switch (a user copy marked
//! `Hidden=true`) named first.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use clinic_core::fix::shell_quote;
use clinic_core::startup::{
    collect_startup, StartupEntry, StartupOptions, StartupReport, StartupStatus,
};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Safety,
    ScoreCategory, Severity,
};

/// Broken entries given their own finding at most. Further
/// broken entries share one summary finding, so a folder full
/// of dead entries cannot flood the report.
const MAX_FINDINGS: usize = 10;

pub struct AutostartCheck;

impl Check for AutostartCheck {
    fn id(&self) -> &'static str {
        "autostart"
    }

    fn family(&self) -> Family {
        Family::Services
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        if clinic_core::firewall::in_container() {
            return CheckOutcome::skipped(
                "running in a container; login autostart belongs to the host desktop",
            );
        }
        let report = collect_startup(&StartupOptions);
        outcome_from_report(ctx, &report)
    }
}

fn outcome_from_report(ctx: &CheckContext, report: &StartupReport) -> CheckOutcome {
    if report.directories.iter().all(|d| !d.present) {
        return CheckOutcome::skipped("no autostart folders on this machine");
    }
    let broken: Vec<&StartupEntry> = report
        .entries
        .iter()
        .filter(|e| e.status == StartupStatus::Broken)
        .collect();
    let unreadable = report.directories.iter().find(|d| d.present && !d.readable);
    if broken.is_empty() {
        return match unreadable {
            Some(dir) => CheckOutcome::skipped(format!(
                "the autostart folder {} could not be read",
                dir.path
            )),
            None => CheckOutcome::clean(),
        };
    }

    let mut used_ids: HashSet<String> = HashSet::new();
    let mut findings: Vec<Finding> = broken
        .iter()
        .take(MAX_FINDINGS)
        .map(|entry| entry_finding(ctx, report, entry, &mut used_ids))
        .collect();
    if broken.len() > MAX_FINDINGS {
        findings.push(overflow_finding(&broken[MAX_FINDINGS..]));
    }
    if let (Some(dir), Some(first)) = (unreadable, findings.first_mut()) {
        first.explanation.push_str(&format!(
            " The autostart folder {} could not be read, so more broken entries may hide there.",
            dir.path
        ));
    }
    CheckOutcome::findings(findings)
}

/// How a broken entry can be dealt with. The trash route
/// mirrors the executor's rules, so no offered fix is refused
/// after consent.
enum Route {
    Trash(PathBuf),
    System,
    Protected(PathBuf),
    OutsideHome(PathBuf),
}

fn entry_finding(
    ctx: &CheckContext,
    report: &StartupReport,
    entry: &StartupEntry,
    used_ids: &mut HashSet<String>,
) -> Finding {
    let real = real_path(&entry.file, &ctx.home);
    let route = if entry.scope != "user" {
        Route::System
    } else if ctx.config.is_protected(&real) {
        Route::Protected(real.clone())
    } else if !under_home(&real, &ctx.home) {
        Route::OutsideHome(real.clone())
    } else {
        Route::Trash(real.clone())
    };

    let mut explanation = format!(
        "{} is set to start when you log in, from {}. {}",
        entry.name, entry.file, entry.reason
    );
    let fix = match &route {
        Route::Trash(path) => {
            explanation.push_str(
                " The fix moves the entry file to the trash, which ends the dead start. \
                 The program is already gone, so nothing that works today changes; if you \
                 reinstall the program later, `clinic undo` puts the entry back and it \
                 starts working again.",
            );
            Some(FixPlan::new(
                format!("Move {} to trash", entry.file),
                Safety::Confirm,
                vec![FixStep::Trash {
                    paths: vec![path.clone()],
                    sudo: false,
                    description: format!("Move {} to trash", entry.file),
                }],
            ))
        }
        Route::System => {
            let user_dir = report
                .directories
                .iter()
                .find(|d| d.scope == "user")
                .map(|d| d.path.as_str())
                .unwrap_or("~/.config/autostart");
            explanation.push_str(&format!(
                " This entry sits in a system folder, so it applies to every account on \
                 the machine. To switch it off for your account only, copy it into {} \
                 and add Hidden=true to the copy; desktops record the off switch that \
                 way, and deleting the copy switches the entry back on. To remove it \
                 for every account, delete the file with `sudo rm {}` once you are sure \
                 the program is gone for good. The clinic only trashes files inside \
                 your home folder and its known junk areas, so this one stays manual.",
                user_dir,
                shell_quote(&real.display().to_string())
            ));
            None
        }
        Route::Protected(path) => {
            explanation.push_str(&format!(
                " The entry file sits under a path your clinic config protects, so the \
                 fix leaves it alone. Remove the protection, or delete the file \
                 yourself with `rm {}`.",
                shell_quote(&path.display().to_string())
            ));
            None
        }
        Route::OutsideHome(path) => {
            explanation.push_str(&format!(
                " The entry file lives outside your home folder, and the clinic only \
                 trashes files inside it, so this one is yours to remove: `rm {}`. \
                 Keep a copy first if you might reinstall the program, because this \
                 removal has no undo.",
                shell_quote(&path.display().to_string())
            ));
            None
        }
    };

    let mut finding = Finding::new(
        unique_id(&entry.id, used_ids),
        "autostart",
        Family::Services,
        format!("{} never starts at login", entry.name),
        explanation,
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::FailedServices,
        2.0,
        format!("{} never starts at login", entry.name),
    ));
    if let Some(fix) = fix {
        finding = finding.with_fix(fix);
    }
    finding
}

fn overflow_finding(rest: &[&StartupEntry]) -> Finding {
    let names: Vec<&str> = rest.iter().take(10).map(|e| e.name.as_str()).collect();
    let mut listing = names.join(", ");
    if rest.len() > names.len() {
        listing.push_str(&format!(", and {} more", rest.len() - names.len()));
    }
    Finding::new(
        "autostart-more",
        "autostart",
        Family::Services,
        format!("{} more login programs never start", rest.len()),
        format!(
            "Beyond the entries above, {} more autostart entries name programs that do \
             not exist: {}. `clinic startup` lists every entry with its file and the \
             program it names. Removing the entry files of programs that are gone ends \
             the dead starts; the findings above cover the first {}.",
            rest.len(),
            listing,
            MAX_FINDINGS
        ),
        Severity::Low,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::FailedServices,
        1.0,
        format!("{} more login programs never start", rest.len()),
    ))
}

/// The real path behind an entry's display path. The startup
/// report shortens home paths to the ~ form; the fix needs the
/// path itself.
fn real_path(display: &str, home: &Path) -> PathBuf {
    match display.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => PathBuf::from(display),
    }
}

/// True when the path resolves inside the home folder, judged
/// the way the executor judges trash targets: symlinks in the
/// parent folders resolved, so a linked folder cannot smuggle
/// a system path in as a home path.
fn under_home(path: &Path, home: &Path) -> bool {
    let resolved = resolved_location(path);
    let home = resolved_location(home);
    resolved != home && resolved.starts_with(&home)
}

fn resolved_location(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    // The file may be gone by fix time; resolve the deepest
    // ancestor that exists and reattach the rest.
    let mut rest: Vec<&std::ffi::OsStr> = Vec::new();
    let mut current = path;
    while let Some(parent) = current.parent() {
        if let Ok(base) = std::fs::canonicalize(parent) {
            let mut resolved = base;
            for part in rest.iter().rev() {
                resolved.push(part);
            }
            if let Some(name) = current.file_name() {
                resolved.push(name);
            }
            return resolved;
        }
        match current.file_name() {
            Some(name) => rest.push(name),
            None => break,
        }
        current = parent;
    }
    path.to_path_buf()
}

/// A stable finding id from an entry id. Entry ids come from
/// file names, which can carry spaces and other characters a
/// `clinic fix <id>` argument should not need quoting for.
fn unique_id(entry_id: &str, used: &mut HashSet<String>) -> String {
    let slug: String = entry_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let slug = slug.trim_matches('-');
    let base = if slug.is_empty() {
        "autostart-entry".to_string()
    } else {
        format!("autostart-{}", slug)
    };
    if used.insert(base.clone()) {
        return base;
    }
    let mut n = 2;
    loop {
        let candidate = format!("{}-{}", base, n);
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::startup::{StartupDirectory, StartupSummary};
    use clinic_core::{Config, DistroInfo};

    fn ctx_for(home: &Path) -> CheckContext {
        CheckContext {
            home: home.to_path_buf(),
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: clinic_core::sys::now_unix(),
        }
    }

    fn entry(
        id: &str,
        name: &str,
        file: &str,
        scope: &str,
        status: StartupStatus,
        reason: &str,
    ) -> StartupEntry {
        StartupEntry {
            id: id.to_string(),
            name: name.to_string(),
            file: file.to_string(),
            scope: scope.to_string(),
            status,
            exec: Some("/usr/bin/gone".to_string()),
            program: Some("/usr/bin/gone".to_string()),
            program_found: Some(false),
            hidden: false,
            gnome_enabled: None,
            only_show_in: Vec::new(),
            not_show_in: Vec::new(),
            delay_seconds: None,
            shadowed_by: None,
            reason: reason.to_string(),
        }
    }

    fn broken(id: &str, name: &str, file: &str, scope: &str) -> StartupEntry {
        entry(
            id,
            name,
            file,
            scope,
            StartupStatus::Broken,
            "The program /usr/bin/gone does not exist, so this entry starts nothing at login. The program may have been uninstalled or moved; removing the entry file ends the dead start.",
        )
    }

    fn directory(path: &str, scope: &str, present: bool, readable: bool) -> StartupDirectory {
        StartupDirectory {
            path: path.to_string(),
            scope: scope.to_string(),
            present,
            readable,
            files: 0,
        }
    }

    fn report(entries: Vec<StartupEntry>, directories: Vec<StartupDirectory>) -> StartupReport {
        let count = |status: StartupStatus| entries.iter().filter(|e| e.status == status).count();
        StartupReport {
            schema_version: 1,
            generated_at_unix: 1_700_000_000,
            generated_at: "2023-11-14T22:13:20Z".to_string(),
            verdict: "Worth a look".to_string(),
            notes: Vec::new(),
            current_desktops: vec!["GNOME".to_string()],
            summary: StartupSummary {
                directories: directories.len(),
                files: entries.len(),
                starts: count(StartupStatus::Starts),
                broken: count(StartupStatus::Broken),
                disabled: count(StartupStatus::Disabled),
                other_desktop: count(StartupStatus::OtherDesktop),
                shadowed: count(StartupStatus::Shadowed),
                invalid: count(StartupStatus::Invalid),
            },
            directories,
            entries,
            hidden_entries: 0,
            unavailable: Vec::new(),
        }
    }

    fn user_dir() -> StartupDirectory {
        directory("~/.config/autostart", "user", true, true)
    }

    #[test]
    fn broken_user_entry_offers_a_trash_fix() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let file = home.join(".config/autostart/dead.desktop");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "[Desktop Entry]\n").unwrap();

        let report = report(
            vec![broken(
                "dead",
                "Dead App",
                "~/.config/autostart/dead.desktop",
                "user",
            )],
            vec![user_dir()],
        );
        let outcome = outcome_from_report(&ctx_for(home), &report);
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.id, "autostart-dead");
        assert_eq!(finding.severity, Severity::Medium);
        let deduction = finding.deduction.as_ref().unwrap();
        assert_eq!(deduction.category, ScoreCategory::FailedServices);
        assert_eq!(deduction.points, 2.0);
        let fix = finding.fix.as_ref().expect("fix offered");
        assert_eq!(fix.safety, Safety::Confirm);
        match &fix.steps[0] {
            FixStep::Trash { paths, sudo, .. } => {
                assert_eq!(paths, &vec![file.clone()]);
                assert!(!sudo);
            }
            other => panic!("expected a trash step, got {:?}", other),
        }
        assert!(fix.preview()[0].contains("dead.desktop"));
        assert!(finding.explanation.contains("clinic undo"));
    }

    #[test]
    fn fix_trashes_the_entry_and_undo_restores_it() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let file = home.join(".config/autostart/dead.desktop");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let bytes = "[Desktop Entry]\nName=Dead App\nExec=/usr/bin/gone\n";
        std::fs::write(&file, bytes).unwrap();

        let report = report(
            vec![broken(
                "dead",
                "Dead App",
                "~/.config/autostart/dead.desktop",
                "user",
            )],
            vec![user_dir()],
        );
        let outcome = outcome_from_report(&ctx_for(home), &report);
        let plan = outcome.findings[0].fix.clone().expect("fix offered");
        let executor = clinic_core::Executor::for_home(home.to_path_buf(), vec![]);
        executor.apply(&plan, "autostart", 1_700_000_000).unwrap();
        assert!(!file.exists(), "the entry file moved to trash");
        executor.undo_last().unwrap();
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            bytes,
            "undo restores the entry file byte for byte"
        );
    }

    #[test]
    fn broken_system_entry_stays_manual_with_the_off_switch_named() {
        let tmp = tempfile::tempdir().unwrap();
        let report = report(
            vec![broken(
                "dead",
                "Dead App",
                "/etc/xdg/autostart/dead.desktop",
                "system",
            )],
            vec![
                user_dir(),
                directory("/etc/xdg/autostart", "system", true, true),
            ],
        );
        let outcome = outcome_from_report(&ctx_for(tmp.path()), &report);
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert!(finding.fix.is_none(), "system entries get no trash fix");
        assert!(finding.explanation.contains("Hidden=true"));
        assert!(finding
            .explanation
            .contains("sudo rm /etc/xdg/autostart/dead.desktop"));
    }

    #[test]
    fn protected_user_entry_is_listed_but_left_out_of_the_fix() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let mut ctx = ctx_for(home);
        ctx.config.protected_paths = vec![home.join(".config/autostart")];
        let report = report(
            vec![broken(
                "dead",
                "Dead App",
                "~/.config/autostart/dead.desktop",
                "user",
            )],
            vec![user_dir()],
        );
        let outcome = outcome_from_report(&ctx, &report);
        let finding = &outcome.findings[0];
        assert!(finding.fix.is_none());
        assert!(finding.explanation.contains("protects"));
        assert!(finding.explanation.contains("rm "));
    }

    #[test]
    fn user_entry_outside_home_stays_manual() {
        let tmp = tempfile::tempdir().unwrap();
        let report = report(
            vec![broken(
                "dead",
                "Dead App",
                "/mnt/config/autostart/dead.desktop",
                "user",
            )],
            vec![directory("/mnt/config/autostart", "user", true, true)],
        );
        let outcome = outcome_from_report(&ctx_for(tmp.path()), &report);
        let finding = &outcome.findings[0];
        assert!(finding.fix.is_none());
        assert!(finding.explanation.contains("outside your home folder"));
        assert!(finding
            .explanation
            .contains("rm /mnt/config/autostart/dead.desktop"));
    }

    #[test]
    fn healthy_entries_stay_clean() {
        let tmp = tempfile::tempdir().unwrap();
        let mut starts = entry(
            "fine",
            "Fine App",
            "~/.config/autostart/fine.desktop",
            "user",
            StartupStatus::Starts,
            "Starts /usr/bin/fine at login.",
        );
        starts.program_found = Some(true);
        let disabled = entry(
            "off",
            "Off App",
            "~/.config/autostart/off.desktop",
            "user",
            StartupStatus::Disabled,
            "Switched off by your copy of this entry (Hidden=true).",
        );
        let other = entry(
            "kde",
            "KDE App",
            "/etc/xdg/autostart/kde.desktop",
            "system",
            StartupStatus::OtherDesktop,
            "Limited to KDE (OnlyShowIn), so it does not start in GNOME.",
        );
        let report = report(vec![starts, disabled, other], vec![user_dir()]);
        let outcome = outcome_from_report(&ctx_for(tmp.path()), &report);
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.is_none());
    }

    #[test]
    fn no_autostart_folders_skips() {
        let tmp = tempfile::tempdir().unwrap();
        let report = report(
            vec![],
            vec![
                directory("~/.config/autostart", "user", false, false),
                directory("/etc/xdg/autostart", "system", false, false),
            ],
        );
        let outcome = outcome_from_report(&ctx_for(tmp.path()), &report);
        assert!(outcome.skipped.unwrap().contains("no autostart folders"));
    }

    #[test]
    fn unreadable_folder_without_findings_skips_with_the_folder_named() {
        let tmp = tempfile::tempdir().unwrap();
        let report = report(
            vec![],
            vec![directory("~/.config/autostart", "user", true, false)],
        );
        let outcome = outcome_from_report(&ctx_for(tmp.path()), &report);
        let reason = outcome.skipped.unwrap();
        assert!(reason.contains("~/.config/autostart"), "{}", reason);
        assert!(reason.contains("could not be read"), "{}", reason);
    }

    #[test]
    fn unreadable_folder_does_not_hide_proven_findings() {
        let tmp = tempfile::tempdir().unwrap();
        let report = report(
            vec![broken(
                "dead",
                "Dead App",
                "/etc/xdg/autostart/dead.desktop",
                "system",
            )],
            vec![
                directory("~/.config/autostart", "user", true, false),
                directory("/etc/xdg/autostart", "system", true, true),
            ],
        );
        let outcome = outcome_from_report(&ctx_for(tmp.path()), &report);
        assert_eq!(outcome.findings.len(), 1);
        assert!(outcome.findings[0]
            .explanation
            .contains("more broken entries may hide there"));
    }

    #[test]
    fn tryexec_broken_entry_scores_on_its_status() {
        let tmp = tempfile::tempdir().unwrap();
        let mut e = entry(
            "guarded",
            "Guarded App",
            "~/.config/autostart/guarded.desktop",
            "user",
            StartupStatus::Broken,
            "Its check program /usr/bin/guard does not exist (TryExec), so the desktop silently skips this entry at every login.",
        );
        e.program = Some("/usr/bin/guarded".to_string());
        let report = report(vec![e], vec![user_dir()]);
        let outcome = outcome_from_report(&ctx_for(tmp.path()), &report);
        assert_eq!(outcome.findings.len(), 1);
        assert!(outcome.findings[0].explanation.contains("TryExec"));
    }

    #[test]
    fn overflow_entries_share_one_summary_finding() {
        let tmp = tempfile::tempdir().unwrap();
        let entries: Vec<StartupEntry> = (0..12)
            .map(|i| {
                broken(
                    &format!("dead{}", i),
                    &format!("Dead App {}", i),
                    &format!("~/.config/autostart/dead{}.desktop", i),
                    "user",
                )
            })
            .collect();
        let report = report(entries, vec![user_dir()]);
        let outcome = outcome_from_report(&ctx_for(tmp.path()), &report);
        assert_eq!(outcome.findings.len(), MAX_FINDINGS + 1);
        let last = outcome.findings.last().unwrap();
        assert_eq!(last.id, "autostart-more");
        assert!(last.title.contains("2 more"), "{}", last.title);
        assert!(last.fix.is_none());
    }

    #[test]
    fn finding_ids_are_unique_slugs() {
        let tmp = tempfile::tempdir().unwrap();
        let report = report(
            vec![
                broken(
                    "my app",
                    "My App",
                    "~/.config/autostart/my app.desktop",
                    "user",
                ),
                broken(
                    "my-app",
                    "My App Two",
                    "~/.config/autostart/my-app.desktop",
                    "user",
                ),
            ],
            vec![user_dir()],
        );
        let outcome = outcome_from_report(&ctx_for(tmp.path()), &report);
        assert_eq!(outcome.findings[0].id, "autostart-my-app");
        assert_eq!(outcome.findings[1].id, "autostart-my-app-2");
    }
}
