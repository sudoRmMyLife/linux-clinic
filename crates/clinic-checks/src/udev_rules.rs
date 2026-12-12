//! Device rules: admin-written udev rules that
//! quietly never take effect.
//!
//! The hardware checks judge the parts themselves
//! (drive health, temperatures, memory errors), but
//! nothing judged the rules the owner wrote for the
//! devices. Those rules live in the admin udev
//! folders (/etc/udev/rules.d, /run/udev/rules.d,
//! and /usr/local/lib/udev/rules.d), where guides
//! tell owners to set device permissions, symlinks,
//! and renames. A rule can name a helper program:
//! `RUN+=` runs one when a device event matches,
//! `PROGRAM==` tests the device with one, and
//! `IMPORT{program}=` imports device properties
//! from one. Every way that can miss is silent: a
//! helper that was uninstalled or moved, a helper
//! that lost its execute permission, and a rule
//! file whose name does not end in `.rules`, which
//! the loader never reads at all. The device
//! appears, the file looks right, and the
//! permission, symlink, or rename the rule was for
//! simply never happens.
//!
//! The check scores the shared udev-rules summary
//! (see clinic-core's udev_rules module), which
//! reads the folders the way the loader reads them:
//! precedence and masking across the rules folders,
//! /dev/null masks quiet, the same real file judged
//! once. Only the admin folders are judged: vendor
//! rules in /usr/lib/udev/rules.d and
//! /lib/udev/rules.d ship for hardware and software
//! that may not be installed, so a missing vendor
//! helper is deliberate and never scores. A bare
//! helper name is resolved in /usr/lib/udev and
//! then /lib/udev, the folders udev searches.
//! Helpers written with substitutions or relative
//! paths count as unjudgeable, never as faults.
//! States the evidence cannot prove (a container,
//! where the host owns the devices, no udev rules
//! folders at all, an admin rule file that could
//! not be read) skip with the reason named.
//!
//! Report only, with the exact repair route.
//! Whether a missing helper means reinstalling it,
//! pointing the rule at its new path, or deleting a
//! rule that is no longer needed is the owner's
//! call, so the clinic names each fault, the routes
//! to repair it, and how to reload and test the
//! result, and changes nothing.

use clinic_core::udev_rules::{UdevRulesState, UdevRulesSummary};
use clinic_core::{Check, CheckContext, CheckOutcome, Deduction, Finding, ScoreCategory, Severity};

pub struct UdevRulesCheck;

impl Check for UdevRulesCheck {
    fn id(&self) -> &'static str {
        "udev-rules"
    }

    fn family(&self) -> clinic_core::Family {
        // There is no hardware family; device rules
        // are system configuration the owner wrote,
        // so they score in Hygiene beside the other
        // hardware-adjacent checks (hardware-heat,
        // memory-errors) and the other written-config
        // checks (sysctl-config).
        clinic_core::Family::Hygiene
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let summary = clinic_core::udev_rules::collect_udev_rules();
        self.run_with(&summary)
    }
}

impl UdevRulesCheck {
    fn run_with(&self, summary: &UdevRulesSummary) -> CheckOutcome {
        match summary.state {
            UdevRulesState::Healthy => CheckOutcome::clean(),
            UdevRulesState::Unknown => CheckOutcome::skipped(summary.detail.clone()),
            UdevRulesState::Broken => {
                let count = summary.fault_count();
                let points = (3.0 + 0.5 * (count.saturating_sub(1) as f32)).min(5.0);

                let title = format!(
                    "Device rules that never take effect: {} udev-rules {}",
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
                     Repair routes, by kind: for a helper program \
                     that does not exist, restore or reinstall the \
                     helper (the package or script the rule was \
                     written for), or edit the rule to point at the \
                     helper's new path when it only moved; a bare \
                     name must live in /usr/lib/udev or /lib/udev, \
                     the folders udev searches. A rule that is no \
                     longer needed can simply be removed. For a \
                     helper that exists but cannot run, make it \
                     executable with `sudo chmod +x <path>`; when \
                     the path is a folder or a dangling link, point \
                     the rule at the real program instead. For a \
                     file the loader never reads, rename it to end \
                     in .rules. Then reload the rules with \
                     `sudo udevadm control --reload-rules` and \
                     replay device events with `sudo udevadm \
                     trigger`, or simply replug the device, so the \
                     repaired rule takes effect now instead of at \
                     the next boot. To see what udev would do for \
                     one device without changing anything, run \
                     `udevadm test /sys/class/<subsystem>/<device>` \
                     and read the rule lines it prints.\n\
                     These rules are read at every device event, so \
                     each fault above means the device setup it \
                     describes has quietly never happened, however \
                     long the file has sat there looking right. \
                     This is report only: the clinic does not edit \
                     these files, because whether the helper should \
                     come back, the rule should point elsewhere, or \
                     the rule should go is the owner's call, so it \
                     names each fault and the exact route and \
                     changes nothing. Run the repair above, then \
                     run the checkup again to confirm every named \
                     helper exists and can run.",
                    summary.detail,
                    lines.join("\n")
                );

                let reason = if count == 1 {
                    "1 device rule that never takes effect".to_string()
                } else {
                    format!("{} device rule faults that never take effect", count)
                };

                let finding = Finding::new(
                    "udev-rules",
                    self.id(),
                    clinic_core::Family::Hygiene,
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
    use clinic_core::udev_rules::{UdevRulesFault, UdevRulesFaultKind};

    fn summary(state: UdevRulesState, faults: Vec<UdevRulesFault>) -> UdevRulesSummary {
        UdevRulesSummary {
            state,
            faults,
            hidden_faults: 0,
            helpers_checked: 0,
            files_checked: 0,
            unjudgeable: 0,
            detail: "detail".to_string(),
        }
    }

    fn missing(file: &str, line: u64, name: &str) -> UdevRulesFault {
        UdevRulesFault {
            kind: UdevRulesFaultKind::ProgramMissing,
            file: file.to_string(),
            line: Some(line),
            subject: Some(name.to_string()),
            detail: format!(
                "runs the helper program {}, but no such program exists, so the rule quietly does nothing.",
                name
            ),
        }
    }

    #[test]
    fn healthy_state_is_clean_and_unknown_skips_with_its_reason() {
        let clean = UdevRulesCheck.run_with(&summary(UdevRulesState::Healthy, vec![]));
        assert!(clean.findings.is_empty());
        assert!(clean.skipped.is_none());

        let skipped = UdevRulesCheck.run_with(&summary(UdevRulesState::Unknown, vec![]));
        assert!(skipped.findings.is_empty());
        assert_eq!(skipped.skipped.as_deref(), Some("detail"));
    }

    #[test]
    fn one_missing_helper_scores_medium_with_the_repair_routes() {
        let out = UdevRulesCheck.run_with(&summary(
            UdevRulesState::Broken,
            vec![missing(
                "/etc/udev/rules.d/99-device.rules",
                2,
                "/usr/local/bin/gone-helper",
            )],
        ));
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.family, clinic_core::Family::Hygiene);
        assert_eq!(f.deduction.as_ref().unwrap().points, 3.0);
        assert_eq!(
            f.deduction.as_ref().unwrap().reason,
            "1 device rule that never takes effect"
        );
        assert!(f.title.contains("1 udev-rules fault"), "{}", f.title);
        assert!(
            f.explanation
                .contains("/etc/udev/rules.d/99-device.rules line 2"),
            "{}",
            f.explanation
        );
        for route in [
            "restore or reinstall the helper",
            "point at the helper's new path",
            "sudo chmod +x <path>",
            "rename it to end in .rules",
            "sudo udevadm control --reload-rules",
            "sudo udevadm trigger",
            "replug the device",
            "udevadm test /sys/class/<subsystem>/<device>",
            "does not edit these files",
        ] {
            assert!(
                f.explanation.contains(route),
                "missing {route}: {}",
                f.explanation
            );
        }
        assert!(f.fix.is_none(), "report only: no fix plan");
    }

    #[test]
    fn points_grow_per_fault_and_cap() {
        let faults: Vec<UdevRulesFault> = (1..=8)
            .map(|n| {
                missing(
                    "/etc/udev/rules.d/99-device.rules",
                    n,
                    &format!("/usr/local/bin/gone-helper-{}", n),
                )
            })
            .collect();
        let out = UdevRulesCheck.run_with(&summary(UdevRulesState::Broken, faults));
        let f = &out.findings[0];
        assert_eq!(f.deduction.as_ref().unwrap().points, 5.0);
        assert!(f.title.contains("8 udev-rules faults"), "{}", f.title);

        let out = UdevRulesCheck.run_with(&summary(
            UdevRulesState::Broken,
            vec![
                missing("/etc/udev/rules.d/99-device.rules", 1, "/gone/a"),
                missing("/etc/udev/rules.d/99-device.rules", 2, "/gone/b"),
                missing("/etc/udev/rules.d/99-device.rules", 3, "/gone/c"),
            ],
        ));
        assert_eq!(out.findings[0].deduction.as_ref().unwrap().points, 4.0);
    }

    #[test]
    fn ignored_file_fault_is_listed_with_its_route() {
        let out = UdevRulesCheck.run_with(&summary(
            UdevRulesState::Broken,
            vec![UdevRulesFault {
                kind: UdevRulesFaultKind::IgnoredFile,
                file: "/etc/udev/rules.d/99-device".to_string(),
                line: Some(1),
                subject: Some("SUBSYSTEM".to_string()),
                detail: "this file sits in /etc/udev/rules.d but its name does not end in .rules, so the loader never reads it.".to_string(),
            }],
        ));
        let f = &out.findings[0];
        assert!(
            f.explanation.contains("/etc/udev/rules.d/99-device line 1"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("rename it to end in .rules"),
            "{}",
            f.explanation
        );
        assert!(f.fix.is_none(), "report only: no fix plan");
    }

    #[test]
    fn hidden_faults_are_named_beside_the_listed_ones() {
        let mut s = summary(
            UdevRulesState::Broken,
            vec![missing(
                "/etc/udev/rules.d/99-device.rules",
                1,
                "/usr/local/bin/gone-helper",
            )],
        );
        s.hidden_faults = 4;
        let out = UdevRulesCheck.run_with(&s);
        let f = &out.findings[0];
        assert!(f.title.contains("5 udev-rules faults"), "{}", f.title);
        assert!(f.explanation.contains("...and 4 more"), "{}", f.explanation);
        assert_eq!(f.deduction.as_ref().unwrap().points, 5.0);
    }
}
