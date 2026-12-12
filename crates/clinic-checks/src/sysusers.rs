//! System accounts: accounts that never get
//! created.
//!
//! systemd-sysusers creates the system users and
//! groups a machine needs from the sysusers.d
//! folders, at boot and when packages are installed.
//! Each line creates a user, a group, a membership,
//! or an id range. The setup goes stale in silence:
//! a package is removed and its snippet still adds
//! its user to a group that is gone, an id is
//! mistyped in an edit, a shell package is removed.
//! systemd skips the line or fails on it at every
//! boot, and the account a service needs is missing,
//! or carries a different id than the files on disk
//! expect, while the file still looks right. A file
//! in an admin sysusers.d folder whose name does
//! not end in `.conf` is never read at all.
//!
//! The check scores the shared sysusers summary
//! (see clinic-core's sysusers module), which reads
//! the files the way systemd reads them: precedence
//! and masking across the sysusers.d folders,
//! /dev/null masks quiet, each line judged on its
//! type, account names, id and range spelling,
//! whether a membership line names accounts that
//! exist (the local account files, the accounts the
//! configuration itself defines, and the system
//! account lookup), whether a fixed id agrees with
//! the account already on the machine, and whether
//! the login shell and any id copy path exist. A
//! missing home folder, a group a user line creates
//! with its user, and dash fields are stock
//! practice and stay quiet. States the evidence
//! cannot prove (a container, where the host owns
//! the system accounts, or a config file that could
//! not be read) skip with the reason named, and a
//! machine with no sysusers configuration at all
//! skips too.
//!
//! Report only, with the exact repair routes.
//! These files are mostly owned by packages, and
//! which side is wrong (the rule, or the account it
//! names) is the owner's call: a removed package
//! wants its snippet removed, a renamed account
//! wants the line pointed at the new name, and a
//! service that is still installed wants its account
//! restored. The clinic names each fault, the
//! routes to repair it, and how to prove the
//! result, and changes nothing.

use clinic_core::sysusers::{collect_sysusers, SysusersState, SysusersSummary};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct SysusersCheck;

impl Check for SysusersCheck {
    fn id(&self) -> &'static str {
        "sysusers"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        self.run_with(&collect_sysusers())
    }
}

impl SysusersCheck {
    fn run_with(&self, summary: &SysusersSummary) -> CheckOutcome {
        match summary.state {
            SysusersState::Unknown => CheckOutcome::skipped(summary.detail.clone()),
            SysusersState::Healthy if summary.files_checked == 0 => {
                CheckOutcome::skipped(summary.detail.clone())
            }
            SysusersState::Healthy => CheckOutcome::clean(),
            SysusersState::Broken => {
                let count = summary.fault_count();
                let points = (2.5 + 0.5 * (count.saturating_sub(1) as f32)).min(4.5);
                let title = format!(
                    "System accounts that never get created: {} sysusers {}",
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
                     What these rules do: systemd-sysusers reads the sysusers.d folders at boot and when packages are installed, and each line creates a system user or group, adds a user to a group, or reserves an id range. A fault above is a line systemd skips or fails on, or a file it never reads, so the account, group, or membership that line promises does not happen, and a service that needs it starts without its account or with the wrong id.\n\
                     Repair routes, by kind: for a type systemd does not know, a line missing its name or range, an account name systemd rejects, or an id or range systemd cannot read, open the file at that line and fix the spelling: the type is u for a user, g for a group, m for a membership, and r for an id range, a name is at most 32 characters of letters, digits, and _ . $ @ -, an id is a number, a dash for the next free id, an absolute path to copy ids from, or uid:gid or uid:groupname on a user line, and a range is one id such as 500 or a low and high id such as 400-499. For a user or group a membership line names that does not exist, decide which side is wrong: if the service is still installed, restore its account or group (reinstalling its package usually recreates it); if the account was renamed, point the line at the new name; if the service is gone for good, remove the line, or the whole snippet when nothing in it is needed. For an id that disagrees with the account already on the machine, align the written id with the existing account, or remove the fixed id and write a dash so the account keeps the id it has; changing the account's own id instead means re-owning every file it owns, so that is rarely the right side. For a login shell that does not exist, restore the package that provides the shell, or point the shell field at a shell that exists, such as /usr/sbin/nologin for an account that should never sign in. For an id copy path that is gone, restore that file, point the line at where it lives now, or write the numeric id directly. For a file systemd never reads, rename it to end in .conf when its rules should run, or remove it when they should not. Then prove the repair: `systemd-sysusers --cat-config` prints the configuration systemd actually reads, so the repaired line should appear there, and `sudo systemd-sysusers` applies the rules now, so the account or group should exist afterward (`getent passwd NAME` and `getent group NAME` show it).\n\
                     These rules run at every boot and at package installs, so each fault above means the account it names has not been created as written, however long the file has sat there looking right. This is report only: the clinic does not edit these files itself, because they are mostly owned by packages and whether the rule or the account it names is the wrong side is your call, so it names each fault and the exact route and changes nothing. Run the repair above, then run the checkup again to confirm every line names a type, account, id, and shell systemd can apply.",
                    summary.detail,
                    lines.join("\n")
                );
                let reason = if count == 1 {
                    "1 sysusers rule that never runs".to_string()
                } else {
                    format!("{} sysusers faults", count)
                };
                let finding = Finding::new(
                    "sysusers",
                    self.id(),
                    Family::Hygiene,
                    title,
                    explanation,
                    Severity::Medium,
                )
                .with_deduction(Deduction::new(
                    ScoreCategory::Hygiene,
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
    use clinic_core::sysusers::{SysusersFault, SysusersFaultKind};

    fn summary(state: SysusersState, faults: Vec<SysusersFault>) -> SysusersSummary {
        SysusersSummary {
            state,
            faults,
            hidden_faults: 0,
            entries_checked: 4,
            files_checked: 2,
            unjudgeable: 0,
            detail: "detail".to_string(),
        }
    }

    fn fault(kind: SysusersFaultKind) -> SysusersFault {
        SysusersFault {
            kind,
            file: "/etc/sysusers.d/app.conf".to_string(),
            line: Some(1),
            subject: Some("goneuser".to_string()),
            detail:
                "adds the user goneuser to the group adm, but no such user exists on this machine."
                    .to_string(),
        }
    }

    #[test]
    fn healthy_configuration_is_clean_and_none_skips() {
        let check = SysusersCheck;
        let out = check.run_with(&summary(SysusersState::Healthy, vec![]));
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_none());

        let mut none = summary(SysusersState::Healthy, vec![]);
        none.files_checked = 0;
        let out = check.run_with(&none);
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_some());
    }

    #[test]
    fn unknown_skips_with_the_reason() {
        let out = SysusersCheck.run_with(&summary(SysusersState::Unknown, vec![]));
        assert!(out.findings.is_empty());
        assert_eq!(out.skipped.as_deref(), Some("detail"));
    }

    #[test]
    fn missing_user_is_medium_hygiene_report_only() {
        let out = SysusersCheck.run_with(&summary(
            SysusersState::Broken,
            vec![fault(SysusersFaultKind::MissingUser)],
        ));
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.family, Family::Hygiene);
        assert!(f.fix.is_none(), "report only, no fix plan");
        assert!(f.explanation.contains("systemd-sysusers --cat-config"));
        assert!(f.explanation.contains("sudo systemd-sysusers"));
        assert!(f.explanation.contains("does not edit these files"));
        let deduction = f.deduction.as_ref().unwrap();
        assert_eq!(deduction.category, ScoreCategory::Hygiene);
        assert_eq!(deduction.points, 2.5);
    }

    #[test]
    fn points_grow_capped() {
        let faults: Vec<SysusersFault> = (0..12)
            .map(|_| fault(SysusersFaultKind::MissingUser))
            .collect();
        let out = SysusersCheck.run_with(&summary(SysusersState::Broken, faults));
        assert_eq!(out.findings[0].deduction.as_ref().unwrap().points, 4.5);
    }
}
