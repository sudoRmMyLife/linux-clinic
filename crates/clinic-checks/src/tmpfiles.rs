//! Temporary file rules: runtime folders that never
//! get made.
//!
//! systemd-tmpfiles creates and cleans the runtime
//! folders and files a machine needs (/run sockets
//! and locks, /tmp aging, log files with the right
//! owner) from the tmpfiles.d folders, at boot and
//! again on a cleanup timer. Each line names a
//! type, a path, and optionally a mode, an owner, a
//! group, and an age. The setup goes stale in
//! silence: a package is removed and its snippet
//! still names the user it created, a mode or age
//! is mistyped in an edit, a copy source moves.
//! systemd skips the line and the folder a service
//! needs is missing, or owned by the wrong account,
//! when the service starts, while the file still
//! looks right. A file in an admin tmpfiles.d
//! folder whose name does not end in `.conf` is
//! never read at all.
//!
//! The check scores the shared tmpfiles summary
//! (see clinic-core's tmpfiles module), which reads
//! the files the way systemd reads them: precedence
//! and masking across the tmpfiles.d folders,
//! /dev/null masks quiet, each line judged on its
//! type, path, mode, and age spelling and on
//! whether the user and group it names exist (the
//! local account files, sysusers.d definitions, and
//! the system account lookup), and a copy line
//! judged on whether its source file exists.
//! Adjust-only lines naming paths that do not exist,
//! symlink targets, specifier and glob paths, and
//! copy sources under runtime folders are stock
//! practice and stay quiet or unjudgeable, never
//! scored. States the evidence cannot prove (a
//! container, where the host owns the runtime
//! folders, or a config file that could not be
//! read) skip with the reason named, and a machine
//! with no tmpfiles configuration at all skips too.
//!
//! Report only, with the exact repair routes.
//! These files are mostly owned by packages, and
//! which side is wrong (the rule, or the account or
//! source it names) is the owner's call: a removed
//! package wants its snippet removed, a renamed
//! account wants the line pointed at the new name,
//! and a service that is still installed wants its
//! account restored. The clinic names each fault,
//! the routes to repair it, and how to prove the
//! result, and changes nothing.

use clinic_core::tmpfiles::{collect_tmpfiles, TmpfilesState, TmpfilesSummary};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct TmpfilesCheck;

impl Check for TmpfilesCheck {
    fn id(&self) -> &'static str {
        "tmpfiles"
    }

    fn family(&self) -> Family {
        Family::Boot
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        self.run_with(&collect_tmpfiles())
    }
}

impl TmpfilesCheck {
    fn run_with(&self, summary: &TmpfilesSummary) -> CheckOutcome {
        match summary.state {
            TmpfilesState::Unknown => CheckOutcome::skipped(summary.detail.clone()),
            TmpfilesState::Healthy if summary.files_checked == 0 => {
                CheckOutcome::skipped(summary.detail.clone())
            }
            TmpfilesState::Healthy => CheckOutcome::clean(),
            TmpfilesState::Broken => {
                let count = summary.fault_count();
                let points = (2.5 + 0.5 * (count.saturating_sub(1) as f32)).min(4.5);
                let title = format!(
                    "Runtime folders that never get made: {} tmpfiles {}",
                    count,
                    if count == 1 { "fault" } else { "faults" }
                );
                let mut lines: Vec<String> = summary
                    .faults
                    .iter()
                    .map(|f| {
                        let at = match f.line {
                            Some(line) => format!("{} line {}", f.file, line),
                            None => f.file.clone(),
                        };
                        format!("{}: {}", at, f.detail)
                    })
                    .collect();
                if summary.hidden_faults > 0 {
                    lines.push(format!(
                        "...and {} more in the same state.",
                        summary.hidden_faults
                    ));
                }
                let explanation = format!(
                    "{}\n{}\n\
                     What these rules do: systemd-tmpfiles reads the tmpfiles.d folders at boot and again on a cleanup timer, and each line creates or cleans a runtime folder or file, sets its mode and owner, or ages out old files. A fault above is a line systemd skips, or a file it never reads, so the folder, file, or cleanup that line promises does not happen, and a service that needs it starts without it or with the wrong owner.\n\
                     Repair routes, by kind: for a type systemd does not know, a line with no path, a path that is not absolute, or a mode or age systemd cannot read, open the file at that line and fix the spelling: the type is one letter (d makes a folder, f makes a file, L makes a link, z adjusts what exists), the path starts with /, the mode is three or four octal digits such as 0755, and the age is a time span such as 10d or 30min, or a dash for no cleanup. For a user or group that does not exist, decide which side is wrong: if the service is still installed, restore its account (reinstalling its package usually recreates it); if the account was renamed, point the line at the new name; if the service is gone for good, remove the line, or the whole snippet when nothing in it is needed. For a copy line whose source is gone, restore the source file, point the line at where the file lives now, or remove the line when the copy is no longer wanted. For a file systemd never reads, rename it to end in .conf when its rules should run, or remove it when they should not. Then prove the repair: `systemd-tmpfiles --cat-config` prints the configuration systemd actually reads, so the repaired line should appear there, and `sudo systemd-tmpfiles --create` applies the creation rules now (add `--clean` where an age matters, which runs the cleanup pass), so the folder or file should exist with the right owner afterward.\n\
                     These rules run at every boot and on the cleanup timer, so each fault above means the rule it names has not run, however long the file has sat there looking right. This is report only: the clinic does not edit these files itself, because they are mostly owned by packages and whether the rule or the account or source it names is the wrong side is your call, so it names each fault and the exact route and changes nothing. Run the repair above, then run the checkup again to confirm every line names a type, path, mode, age, and account systemd can apply.",
                    summary.detail,
                    lines.join("\n")
                );
                let reason = if count == 1 {
                    "1 tmpfiles rule that never runs".to_string()
                } else {
                    format!("{} tmpfiles faults", count)
                };
                let finding = Finding::new(
                    "tmpfiles",
                    self.id(),
                    Family::Boot,
                    title,
                    explanation,
                    Severity::Medium,
                )
                .with_deduction(Deduction::new(
                    ScoreCategory::Boot,
                    points,
                    reason,
                ));
                CheckOutcome::findings(vec![finding])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::tmpfiles::{TmpfilesFault, TmpfilesFaultKind};

    fn summary(state: TmpfilesState, faults: Vec<TmpfilesFault>) -> TmpfilesSummary {
        TmpfilesSummary {
            state,
            faults,
            hidden_faults: 0,
            entries_checked: 4,
            files_checked: 2,
            unjudgeable: 0,
            detail: "detail".to_string(),
        }
    }

    fn fault(kind: TmpfilesFaultKind) -> TmpfilesFault {
        TmpfilesFault {
            kind,
            file: "/etc/tmpfiles.d/app.conf".to_string(),
            line: Some(1),
            subject: Some("goneuser".to_string()),
            detail: "gives /run/app to the user goneuser, but no such user exists on this machine."
                .to_string(),
        }
    }

    #[test]
    fn healthy_configuration_is_clean_and_none_skips() {
        let check = TmpfilesCheck;
        let out = check.run_with(&summary(TmpfilesState::Healthy, vec![]));
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_none());

        let mut none = summary(TmpfilesState::Healthy, vec![]);
        none.files_checked = 0;
        let out = check.run_with(&none);
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_some());
    }

    #[test]
    fn unknown_skips_with_the_reason() {
        let out = TmpfilesCheck.run_with(&summary(TmpfilesState::Unknown, vec![]));
        assert!(out.findings.is_empty());
        assert_eq!(out.skipped.as_deref(), Some("detail"));
    }

    #[test]
    fn missing_user_is_medium_boot_report_only() {
        let out = TmpfilesCheck.run_with(&summary(
            TmpfilesState::Broken,
            vec![fault(TmpfilesFaultKind::MissingUser)],
        ));
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.family, Family::Boot);
        assert!(f.fix.is_none(), "report only, no fix plan");
        assert!(f.explanation.contains("systemd-tmpfiles --cat-config"));
        assert!(f.explanation.contains("sudo systemd-tmpfiles --create"));
        assert!(f.explanation.contains("--clean"));
        assert!(f.explanation.contains("does not edit these files"));
        let deduction = f.deduction.as_ref().unwrap();
        assert_eq!(deduction.category, ScoreCategory::Boot);
        assert_eq!(deduction.points, 2.5);
    }

    #[test]
    fn points_grow_capped() {
        let faults: Vec<TmpfilesFault> = (0..12)
            .map(|_| fault(TmpfilesFaultKind::MissingUser))
            .collect();
        let out = TmpfilesCheck.run_with(&summary(TmpfilesState::Broken, faults));
        assert_eq!(out.findings[0].deduction.as_ref().unwrap().points, 4.5);
    }
}
