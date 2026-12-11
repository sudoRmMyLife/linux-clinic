//! Package state: the package manager left unable to work.
//!
//! A package operation that dies halfway, a power cut
//! during an upgrade, a killed install, a crashed
//! configuration script, leaves the package database in a
//! state where later updates fail or refuse to start. The
//! machine keeps running and the pending-update counts
//! keep reporting, so the checkup could score a machine
//! clean while its security updates had silently stopped
//! landing. The packages check counts what is waiting;
//! nothing judged whether the manager could still deliver
//! it.
//!
//! The check scores the shared package state summary (see
//! clinic-core's package_state module): dpkg's own audit
//! of packages in a bad state on the Debian family, a
//! pacman database lock with no pacman running on Arch,
//! and dnf's dependency audit on Fedora. Only proven
//! states score: a lock beside a running pacman is work
//! in progress, and a state that cannot be read skips
//! with the reason named instead of claiming clean.
//!
//! Report only, with the exact repair route per issue.
//! The repairs are the owner's to run at the moment they
//! choose: finishing an interrupted configuration can ask
//! which version of a configuration file to keep, removing
//! a lock is safe only at the moment no package operation
//! is running, and a dependency problem is repaired by
//! choosing between installing a requirement and removing
//! a package. The clinic names each state and its repair
//! and changes nothing.

use clinic_core::package_state::{PackageIssueKind, PackageStateKind, PackageStateSummary};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct PackageStateCheck;

impl Check for PackageStateCheck {
    fn id(&self) -> &'static str {
        "package-state"
    }

    fn family(&self) -> Family {
        Family::Packages
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let summary = clinic_core::package_state::collect_package_state(ctx.distro.family);
        self.run_with(&summary)
    }
}

impl PackageStateCheck {
    fn run_with(&self, summary: &PackageStateSummary) -> CheckOutcome {
        match summary.state {
            PackageStateKind::Healthy => CheckOutcome::clean(),
            PackageStateKind::Unknown => CheckOutcome::skipped(summary.detail.clone()),
            PackageStateKind::Broken => {
                let count = summary.issue_count();
                let has_dpkg = summary
                    .issues
                    .iter()
                    .any(|i| i.kind == PackageIssueKind::DpkgBadState);
                let has_lock = summary
                    .issues
                    .iter()
                    .any(|i| i.kind == PackageIssueKind::StaleLock);
                let (severity, points) = if has_dpkg {
                    (
                        Severity::High,
                        (4.0 + 0.5 * (count.saturating_sub(1) as f32)).min(6.0),
                    )
                } else if has_lock {
                    (Severity::High, 3.5)
                } else {
                    (
                        Severity::Medium,
                        (3.0 + 0.5 * (count.saturating_sub(1) as f32)).min(5.0),
                    )
                };

                let title = if has_lock {
                    "A leftover pacman lock blocks every package operation".to_string()
                } else if has_dpkg {
                    format!(
                        "dpkg lists {} {} in a bad state",
                        count,
                        if count == 1 { "package" } else { "packages" }
                    )
                } else {
                    format!(
                        "dnf check reports {} dependency {}",
                        count,
                        if count == 1 { "problem" } else { "problems" }
                    )
                };

                let mut lines: Vec<String> = summary
                    .issues
                    .iter()
                    .map(|i| format!("{}: {}\n  Repair: {}", i.subject, i.detail, i.repair))
                    .collect();
                if summary.hidden_issues > 0 {
                    lines.push(format!(
                        "...and {} more in the same state. The package manager's own audit lists them all.",
                        summary.hidden_issues
                    ));
                }

                let explanation = format!(
                    "{}\n{}\n\
                     A package operation that dies halfway, a power cut during an \
                     upgrade or a configuration script that crashes, leaves the \
                     package database in this state, and later updates fail or \
                     refuse to start while the machine otherwise looks fine. \
                     Security updates stop landing until the state is repaired, \
                     which is why this scores even though nothing is visibly \
                     broken yet. This is report only: finishing an interrupted \
                     configuration can ask which version of a configuration file \
                     to keep, removing a lock is safe only at the moment no \
                     package operation is running, and a dependency problem is \
                     repaired by choosing between installing a requirement and \
                     removing a package. Those choices are yours, so the clinic \
                     names each state and its exact repair and changes nothing. \
                     Run the repairs above, then run the checkup again to confirm \
                     the package manager is healthy.",
                    summary.detail,
                    lines.join("\n")
                );

                let reason = if has_lock {
                    "Leftover pacman database lock".to_string()
                } else if has_dpkg {
                    format!(
                        "{} {} in a bad dpkg state",
                        count,
                        if count == 1 { "package" } else { "packages" }
                    )
                } else {
                    format!(
                        "{} dependency {} in the installed set",
                        count,
                        if count == 1 { "problem" } else { "problems" }
                    )
                };

                let finding = Finding::new(
                    "package-state",
                    self.id(),
                    Family::Packages,
                    title,
                    explanation,
                    severity,
                )
                .with_deduction(Deduction::new(
                    ScoreCategory::PackageFreshness,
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
    use clinic_core::package_state::{PackageStateIssue, PackageStateSummary};

    fn summary(state: PackageStateKind, issues: Vec<PackageStateIssue>) -> PackageStateSummary {
        PackageStateSummary {
            state,
            issues,
            hidden_issues: 0,
            detail: "detail".to_string(),
        }
    }

    fn dpkg_issue(name: &str) -> PackageStateIssue {
        PackageStateIssue {
            kind: PackageIssueKind::DpkgBadState,
            subject: name.to_string(),
            detail: "dpkg lists this package as only half configured.".to_string(),
            repair: "Run `sudo dpkg --configure -a`.".to_string(),
        }
    }

    #[test]
    fn healthy_state_is_clean_and_unknown_skips_with_its_reason() {
        let clean = PackageStateCheck.run_with(&summary(PackageStateKind::Healthy, vec![]));
        assert!(clean.findings.is_empty());
        assert!(clean.skipped.is_none());

        let skipped = PackageStateCheck.run_with(&summary(PackageStateKind::Unknown, vec![]));
        assert!(skipped.findings.is_empty());
        assert_eq!(skipped.skipped.as_deref(), Some("detail"));
    }

    #[test]
    fn dpkg_bad_state_scores_high_report_only() {
        let outcome = PackageStateCheck.run_with(&summary(
            PackageStateKind::Broken,
            vec![dpkg_issue("foo:amd64"), dpkg_issue("bar")],
        ));
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.deduction.as_ref().unwrap().points, 4.5);
        assert_eq!(
            finding.deduction.as_ref().unwrap().category,
            ScoreCategory::PackageFreshness
        );
        assert!(finding.fix.is_none());
        assert!(finding.explanation.contains("sudo dpkg --configure -a"));
        assert!(finding.title.contains("2 packages"));
    }

    #[test]
    fn stale_lock_scores_high_with_the_removal_route() {
        let outcome = PackageStateCheck.run_with(&summary(
            PackageStateKind::Broken,
            vec![PackageStateIssue {
                kind: PackageIssueKind::StaleLock,
                subject: "/var/lib/pacman/db.lck".to_string(),
                detail: "The pacman database lock exists but no pacman process is running."
                    .to_string(),
                repair: "Remove the leftover lock with `sudo rm /var/lib/pacman/db.lck`."
                    .to_string(),
            }],
        ));
        let finding = &outcome.findings[0];
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.deduction.as_ref().unwrap().points, 3.5);
        assert!(finding.title.contains("leftover pacman lock"));
        assert!(finding
            .explanation
            .contains("sudo rm /var/lib/pacman/db.lck"));
    }

    #[test]
    fn dependency_problems_score_medium_and_points_cap() {
        let issues: Vec<PackageStateIssue> = (0..9)
            .map(|i| PackageStateIssue {
                kind: PackageIssueKind::DependencyProblem,
                subject: format!("pkg{}", i),
                detail: format!("pkg{} has missing requires of libx", i),
                repair: "Run `sudo dnf check`.".to_string(),
            })
            .collect();
        let outcome = PackageStateCheck.run_with(&summary(PackageStateKind::Broken, issues));
        let finding = &outcome.findings[0];
        assert_eq!(finding.severity, Severity::Medium);
        assert_eq!(finding.deduction.as_ref().unwrap().points, 5.0);
    }

    #[test]
    fn hidden_issues_are_named_in_the_explanation() {
        let mut s = summary(PackageStateKind::Broken, vec![dpkg_issue("foo")]);
        s.hidden_issues = 4;
        let outcome = PackageStateCheck.run_with(&s);
        assert!(outcome.findings[0].explanation.contains("...and 4 more"));
        assert_eq!(outcome.findings[0].deduction.as_ref().unwrap().points, 6.0);
    }
}
