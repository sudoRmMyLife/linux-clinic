//! Enabled services whose program is gone.
//!
//! The failed-units check reports services that
//! already failed, the timers check judges scheduled
//! starts, autostart judges login programs, and
//! dead-jobs judges cron commands, but nothing judged
//! the program an enabled service will run. When an
//! app is uninstalled or moved and its unit file
//! stays enabled, nothing complains right away: the
//! old process may keep running from memory, or the
//! service sits stopped, and the failure lands at the
//! next boot, login, or restart, when systemd tries
//! to run a program that is not there. An enable link
//! whose unit file was deleted with the app fails
//! the same quiet way.
//!
//! The check scores the shared enabled-program
//! summary (see clinic-core's unit_programs module),
//! which reads the enable links and unit files the
//! way systemd reads them: drop-ins layered, clears
//! honored, every listed command judged, masked
//! units and condition guards left quiet, and paths
//! built from variables or specifiers counted as
//! unjudgeable rather than guessed at. A system
//! service that cannot start scores High; user
//! services alone score Medium, because a broken
//! login service hurts one session, not the machine.
//! States the evidence cannot prove (a container, no
//! unit folders, no enabled services, nothing that
//! could be judged) skip with the reason named.
//!
//! Report only, with the exact repair routes. The
//! right repair depends on intent: reinstall or
//! restore the program, point the unit file at the
//! program that replaced it, or disable the service
//! when it is no longer wanted. Disabling a service
//! the owner still wants, or editing its command to
//! a guessed path, would trade a named fault for a
//! silent one, so the clinic names each fault and
//! the commands and changes nothing.

use clinic_core::unit_programs::{
    UnitProgramFaultKind, UnitProgramScope, UnitProgramsState, UnitProgramsSummary,
};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct UnitProgramsCheck;

impl Check for UnitProgramsCheck {
    fn id(&self) -> &'static str {
        "unit-programs"
    }

    fn family(&self) -> Family {
        Family::Services
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let summary = clinic_core::unit_programs::collect_unit_programs();
        self.run_with(&summary)
    }
}

impl UnitProgramsCheck {
    fn run_with(&self, summary: &UnitProgramsSummary) -> CheckOutcome {
        match summary.state {
            UnitProgramsState::Healthy => CheckOutcome::clean(),
            UnitProgramsState::Unknown => CheckOutcome::skipped(summary.detail.clone()),
            UnitProgramsState::Broken => {
                let count = summary.fault_count();
                // Faults list system services first, so
                // the listed system count is the whole
                // system count unless the list is full of
                // system faults, where the points have
                // already reached their cap.
                let system = summary
                    .faults
                    .iter()
                    .filter(|f| f.scope == UnitProgramScope::System)
                    .count();
                let user = count.saturating_sub(system);

                let (severity, points) = if system > 0 {
                    (
                        Severity::High,
                        (5.0 + 0.5 * (system.saturating_sub(1) as f32)).min(7.0),
                    )
                } else {
                    (
                        Severity::Medium,
                        (2.5 + 0.5 * (count.saturating_sub(1) as f32)).min(4.0),
                    )
                };

                let title = format!(
                    "Enabled services cannot start: {} proven {}",
                    count,
                    if count == 1 { "fault" } else { "faults" }
                );

                let mut lines: Vec<String> = summary
                    .faults
                    .iter()
                    .map(|f| {
                        let unit_file = match &f.unit_file {
                            Some(path) => format!(" (unit file {})", path),
                            None => String::new(),
                        };
                        format!(
                            "{} ({}): {}{}",
                            f.unit,
                            f.scope.label(),
                            f.detail,
                            unit_file
                        )
                    })
                    .collect();
                if summary.hidden_faults > 0 {
                    lines.push(format!(
                        "...and {} more in the same state.",
                        summary.hidden_faults
                    ));
                }

                let explanation = format!(
                    "{}\n{}\n{}\n\
                     An enabled service is one systemd starts at boot \
                     (or at login, for a user service) because an enable \
                     link names it. When the program its unit file names \
                     is gone or cannot run, systemd has nothing to start: \
                     the service fails at the next boot, login, or \
                     restart, and until then it can look perfectly quiet, \
                     still running from memory or simply stopped. That \
                     is why this scores now instead of waiting for the \
                     failed state the failed-units check would report \
                     after the fact. This is report only: the right \
                     repair depends on intent (the app may be coming \
                     back, may have moved, or may be gone on purpose), \
                     so the clinic names each fault and the exact routes \
                     and changes nothing. Run the repair above, then run \
                     the checkup again to confirm every enabled service \
                     names a program that exists.",
                    summary.detail,
                    lines.join("\n"),
                    repair(summary)
                );

                let reason = match (system, user) {
                    (0, _) => format!(
                        "{} enabled user service {}",
                        count,
                        if count == 1 { "fault" } else { "faults" }
                    ),
                    (_, 0) => format!(
                        "{} enabled service {}",
                        count,
                        if count == 1 { "fault" } else { "faults" }
                    ),
                    _ => format!(
                        "{} enabled service faults ({} system, {} user session)",
                        count, system, user
                    ),
                };

                let finding = Finding::new(
                    "unit-programs",
                    self.id(),
                    Family::Services,
                    title,
                    explanation,
                    severity,
                )
                .with_deduction(Deduction::new(
                    ScoreCategory::FailedServices,
                    points,
                    reason,
                ));
                CheckOutcome::findings(vec![finding])
            }
        }
    }
}

/// The repair routes, with the exact disable command
/// for every listed unit whose name is safe to print
/// as a command. A name that is not safe gets no
/// command: the fault is still named, and the owner
/// disables it by hand.
fn repair(summary: &UnitProgramsSummary) -> String {
    let has_program = summary.faults.iter().any(|f| {
        matches!(
            f.kind,
            UnitProgramFaultKind::ProgramMissing | UnitProgramFaultKind::ProgramNotExecutable
        )
    });
    let has_unit_file = summary
        .faults
        .iter()
        .any(|f| f.kind == UnitProgramFaultKind::UnitFileMissing);
    let has_not_executable = summary
        .faults
        .iter()
        .any(|f| f.kind == UnitProgramFaultKind::ProgramNotExecutable);

    let mut out = String::new();
    if has_program {
        out.push_str(
            "Repair: put the program back at the path named above (reinstall the package that provides it, or restore the file), or point the service at the program that replaced it with `sudo systemctl edit UNIT` for a system service or `systemctl --user edit UNIT` for a user service, writing an empty `ExecStart=` line first to clear the old command and then the new `ExecStart=` line. ",
        );
    }
    if has_not_executable {
        out.push_str(
            "Where the program is there but cannot run, restore its execute permission or reinstall it; a folder in its place means the path in the unit file is wrong. ",
        );
    }
    if has_unit_file {
        out.push_str(
            "Where the unit file itself is gone, reinstall the package that provided it, or disable the service below to remove the enable link that points at nothing. ",
        );
    }
    out.push_str(
        "If a service is no longer wanted, disable it so systemd stops trying to start it:\n",
    );

    let mut seen: Vec<(&str, UnitProgramScope)> = Vec::new();
    let mut unsafe_names = 0usize;
    for fault in &summary.faults {
        if seen.contains(&(fault.unit.as_str(), fault.scope)) {
            continue;
        }
        seen.push((fault.unit.as_str(), fault.scope));
        if crate::unit_arg_safe(&fault.unit) {
            out.push_str(&match fault.scope {
                UnitProgramScope::System => {
                    format!("  sudo systemctl disable {}\n", fault.unit)
                }
                UnitProgramScope::User => {
                    format!("  systemctl --user disable {}\n", fault.unit)
                }
            });
        } else {
            unsafe_names += 1;
        }
    }
    if unsafe_names > 0 {
        out.push_str(&format!(
            "  ({} unit {} not safe to print as a command; disable {} by hand with systemctl disable and the exact name.)\n",
            unsafe_names,
            if unsafe_names == 1 { "name is" } else { "names are" },
            if unsafe_names == 1 { "it" } else { "them" }
        ));
    }
    out.push_str(
        "After editing unit files by hand, run `sudo systemctl daemon-reload` (or `systemctl --user daemon-reload` for a user service) so systemd reads the change before the next start.",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::unit_programs::UnitProgramFault;

    fn summary(state: UnitProgramsState, faults: Vec<UnitProgramFault>) -> UnitProgramsSummary {
        UnitProgramsSummary {
            state,
            faults,
            hidden_faults: 0,
            container: false,
            detail: "detail".to_string(),
        }
    }

    fn fault(unit: &str, scope: UnitProgramScope) -> UnitProgramFault {
        UnitProgramFault {
            unit: unit.to_string(),
            scope,
            kind: UnitProgramFaultKind::ProgramMissing,
            program: Some("/opt/gone/run".to_string()),
            unit_file: Some(format!("/etc/systemd/system/{}", unit)),
            detail: "the program it runs, /opt/gone/run, does not exist, so systemd cannot start this service.".to_string(),
        }
    }

    #[test]
    fn healthy_state_is_clean_and_unknown_skips_with_its_reason() {
        let clean = UnitProgramsCheck.run_with(&summary(UnitProgramsState::Healthy, vec![]));
        assert!(clean.findings.is_empty());
        assert!(clean.skipped.is_none());

        let skipped = UnitProgramsCheck.run_with(&summary(UnitProgramsState::Unknown, vec![]));
        assert!(skipped.findings.is_empty());
        assert_eq!(skipped.skipped.as_deref(), Some("detail"));
    }

    #[test]
    fn one_system_fault_scores_high_with_the_repair_routes() {
        let out = UnitProgramsCheck.run_with(&summary(
            UnitProgramsState::Broken,
            vec![fault("backup.service", UnitProgramScope::System)],
        ));
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.family, Family::Services);
        assert_eq!(f.deduction.as_ref().unwrap().points, 5.0);
        assert_eq!(
            f.deduction.as_ref().unwrap().category,
            ScoreCategory::FailedServices
        );
        assert!(f.title.contains("1 proven fault"), "{}", f.title);
        assert!(
            f.explanation.contains("backup.service (system):"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation
                .contains("sudo systemctl disable backup.service"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("sudo systemctl edit UNIT"),
            "{}",
            f.explanation
        );
        assert!(f.explanation.contains("daemon-reload"), "{}", f.explanation);
        assert!(f.fix.is_none(), "report only: no fix plan");
    }

    #[test]
    fn system_points_grow_per_fault_and_cap() {
        let faults: Vec<UnitProgramFault> = (1..=9)
            .map(|n| fault(&format!("svc{}.service", n), UnitProgramScope::System))
            .collect();
        let out = UnitProgramsCheck.run_with(&summary(UnitProgramsState::Broken, faults));
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.deduction.as_ref().unwrap().points, 7.0);
        assert!(f.title.contains("9 proven faults"), "{}", f.title);
    }

    #[test]
    fn user_only_faults_score_medium_with_user_commands() {
        let out = UnitProgramsCheck.run_with(&summary(
            UnitProgramsState::Broken,
            vec![
                fault("sync.service", UnitProgramScope::User),
                fault("notes.service", UnitProgramScope::User),
            ],
        ));
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.deduction.as_ref().unwrap().points, 3.0);
        assert!(
            f.explanation
                .contains("systemctl --user disable sync.service"),
            "{}",
            f.explanation
        );
        assert!(
            !f.explanation.contains("sudo systemctl disable"),
            "{}",
            f.explanation
        );

        let faults: Vec<UnitProgramFault> = (1..=8)
            .map(|n| fault(&format!("svc{}.service", n), UnitProgramScope::User))
            .collect();
        let out = UnitProgramsCheck.run_with(&summary(UnitProgramsState::Broken, faults));
        assert_eq!(out.findings[0].deduction.as_ref().unwrap().points, 4.0);
    }

    #[test]
    fn mixed_scopes_score_as_system_and_list_both() {
        let out = UnitProgramsCheck.run_with(&summary(
            UnitProgramsState::Broken,
            vec![
                fault("backup.service", UnitProgramScope::System),
                fault("sync.service", UnitProgramScope::User),
                fault("notes.service", UnitProgramScope::User),
            ],
        ));
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::High);
        // One system fault: the system formula alone,
        // the user faults listed beside it.
        assert_eq!(f.deduction.as_ref().unwrap().points, 5.0);
        assert!(f.title.contains("3 proven faults"), "{}", f.title);
        assert!(
            f.explanation
                .contains("sudo systemctl disable backup.service"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation
                .contains("systemctl --user disable sync.service"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn hidden_faults_are_named_beside_the_listed_ones() {
        let mut s = summary(
            UnitProgramsState::Broken,
            vec![fault("backup.service", UnitProgramScope::System)],
        );
        s.hidden_faults = 4;
        let out = UnitProgramsCheck.run_with(&s);
        let f = &out.findings[0];
        assert!(f.title.contains("5 proven faults"), "{}", f.title);
        assert!(f.explanation.contains("...and 4 more"), "{}", f.explanation);
    }

    #[test]
    fn unsafe_unit_names_get_no_command() {
        let out = UnitProgramsCheck.run_with(&summary(
            UnitProgramsState::Broken,
            vec![fault("--force.service", UnitProgramScope::System)],
        ));
        let f = &out.findings[0];
        assert!(
            !f.explanation.contains("systemctl disable --force.service"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("not safe to print as a command"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn missing_unit_file_names_the_disable_route() {
        let mut missing = fault("backup.service", UnitProgramScope::System);
        missing.kind = UnitProgramFaultKind::UnitFileMissing;
        missing.program = None;
        missing.unit_file = None;
        missing.detail =
            "it is enabled, but its unit file does not exist anywhere systemd looks.".to_string();
        let out = UnitProgramsCheck.run_with(&summary(UnitProgramsState::Broken, vec![missing]));
        let f = &out.findings[0];
        assert!(
            f.explanation.contains("remove the enable link"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation
                .contains("sudo systemctl disable backup.service"),
            "{}",
            f.explanation
        );
    }
}
