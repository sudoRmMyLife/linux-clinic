//! Kernel settings: settings written for boot that
//! never take effect.
//!
//! The kernel-settings check scores the current values
//! of a handful of safety switches, but nothing judged
//! the files that write kernel settings at boot. Those
//! files (the sysctl.d folders and /etc/sysctl.conf)
//! are where tuning and hardening guides tell owners
//! to put their lines, and every way a line can miss
//! is silent: a key this kernel does not have (a typo,
//! a guide for another distro, a module or network
//! interface that is not present) is skipped, a line
//! without an `=` is skipped as invalid syntax, and a
//! file whose name does not end in `.conf` is never
//! read. The machine boots, the file looks right, and
//! the setting is simply not in force.
//!
//! The check scores the shared sysctl configuration
//! summary (see clinic-core's sysctl_config module),
//! which reads the files the way the loader reads
//! them: precedence and masking across the sysctl.d
//! folders, /dev/null masks quiet, a leading `-`
//! marking a setting optional, and each key judged
//! against the files under /proc/sys. Glob keys and
//! keys outside the plain key set count as
//! unjudgeable, never as faults, and duplicate keys
//! or a current value that differs from the file are
//! not judged, because runtime tuning is deliberate.
//! States the evidence cannot prove (a container,
//! where the host owns the kernel settings, no
//! /proc/sys folder, a config file that could not be
//! read) skip with the reason named.
//!
//! Report only, with the exact repair route. The
//! intended key and value are the owner's call: a
//! mistyped key might be a spelling fix, a setting
//! for a module that should be loaded, or a line to
//! delete, and a wrong value written to the right key
//! can break networking. So the clinic names each
//! fault, the routes to repair it, and how to apply
//! and verify the result, and changes nothing.

use clinic_core::sysctl_config::{SysctlConfigState, SysctlConfigSummary};
use clinic_core::{Check, CheckContext, CheckOutcome, Deduction, Finding, ScoreCategory, Severity};

pub struct SysctlConfigCheck;

impl Check for SysctlConfigCheck {
    fn id(&self) -> &'static str {
        "sysctl-config"
    }

    fn family(&self) -> clinic_core::Family {
        clinic_core::Family::Hygiene
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let summary = clinic_core::sysctl_config::collect_sysctl_config();
        self.run_with(&summary)
    }
}

impl SysctlConfigCheck {
    fn run_with(&self, summary: &SysctlConfigSummary) -> CheckOutcome {
        match summary.state {
            SysctlConfigState::Healthy => CheckOutcome::clean(),
            SysctlConfigState::Unknown => CheckOutcome::skipped(summary.detail.clone()),
            SysctlConfigState::Broken => {
                let count = summary.fault_count();
                let points = (2.5 + 0.5 * (count.saturating_sub(1) as f32)).min(4.5);

                let title = format!(
                    "Kernel settings that never take effect: {} sysctl {}",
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
                     Repair routes, by kind: for a setting this kernel \
                     does not have, check the spelling against the \
                     settings the kernel lists with `sysctl -a`; a key \
                     for a module or network interface that is not \
                     present yet either needs that piece loaded or a \
                     leading '-' on the line to mark it optional, so \
                     the loader ignores it until the piece exists. \
                     For a file the loader never reads, rename it to \
                     end in .conf. For a malformed line, fix it into \
                     the key = value shape or remove it. Then apply \
                     the files with `sudo sysctl --system` and verify \
                     each repaired setting with `sysctl <key>`, which \
                     prints the value now in force.\n\
                     These files are read at every boot, so each fault \
                     above means the value written for it has never \
                     been in force, however long the file has sat \
                     there looking right. This is report only: the \
                     clinic does not edit these files, because the \
                     intended key and value are the owner's call and \
                     a wrong value can break networking, so it names \
                     each fault and the exact route and changes \
                     nothing. Run the repair above, then run the \
                     checkup again to confirm every written setting \
                     names a key this kernel has.",
                    summary.detail,
                    lines.join("\n")
                );

                let reason = format!(
                    "{} sysctl {} that never take effect",
                    count,
                    if count == 1 { "fault" } else { "faults" }
                );

                let finding = Finding::new(
                    "sysctl-config",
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
    use clinic_core::sysctl_config::{SysctlFault, SysctlFaultKind};

    fn summary(state: SysctlConfigState, faults: Vec<SysctlFault>) -> SysctlConfigSummary {
        SysctlConfigSummary {
            state,
            faults,
            hidden_faults: 0,
            settings_checked: 0,
            files_checked: 0,
            unjudgeable: 0,
            detail: "detail".to_string(),
        }
    }

    fn unknown_key(file: &str, line: u64, key: &str) -> SysctlFault {
        SysctlFault {
            kind: SysctlFaultKind::UnknownKey,
            file: file.to_string(),
            line: Some(line),
            subject: Some(key.to_string()),
            detail: format!(
                "names the kernel setting {}, but this kernel has no such setting, so the loader skips the line at boot and the value never takes effect.",
                key
            ),
        }
    }

    #[test]
    fn healthy_state_is_clean_and_unknown_skips_with_its_reason() {
        let clean = SysctlConfigCheck.run_with(&summary(SysctlConfigState::Healthy, vec![]));
        assert!(clean.findings.is_empty());
        assert!(clean.skipped.is_none());

        let skipped = SysctlConfigCheck.run_with(&summary(SysctlConfigState::Unknown, vec![]));
        assert!(skipped.findings.is_empty());
        assert_eq!(skipped.skipped.as_deref(), Some("detail"));
    }

    #[test]
    fn one_unknown_key_scores_medium_with_the_repair_routes() {
        let out = SysctlConfigCheck.run_with(&summary(
            SysctlConfigState::Broken,
            vec![unknown_key(
                "/etc/sysctl.d/10-tuning.conf",
                3,
                "kernel.hostnme",
            )],
        ));
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.deduction.as_ref().unwrap().points, 2.5);
        assert_eq!(
            f.deduction.as_ref().unwrap().reason,
            "1 sysctl fault that never take effect"
        );
        assert!(f.title.contains("1 sysctl fault"), "{}", f.title);
        assert!(
            f.explanation
                .contains("/etc/sysctl.d/10-tuning.conf line 3"),
            "{}",
            f.explanation
        );
        for route in [
            "sysctl -a",
            "leading '-'",
            "rename it to end in .conf",
            "sudo sysctl --system",
            "sysctl <key>",
            "does not edit these files",
            "break networking",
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
        let faults: Vec<SysctlFault> = (1..=8)
            .map(|n| unknown_key("/etc/sysctl.conf", n, &format!("kernel.missing_{}", n)))
            .collect();
        let out = SysctlConfigCheck.run_with(&summary(SysctlConfigState::Broken, faults));
        let f = &out.findings[0];
        assert_eq!(f.deduction.as_ref().unwrap().points, 4.5);
        assert!(f.title.contains("8 sysctl faults"), "{}", f.title);

        let out = SysctlConfigCheck.run_with(&summary(
            SysctlConfigState::Broken,
            vec![
                unknown_key("/etc/sysctl.conf", 1, "kernel.a"),
                unknown_key("/etc/sysctl.conf", 2, "kernel.b"),
                unknown_key("/etc/sysctl.conf", 3, "kernel.c"),
            ],
        ));
        assert_eq!(out.findings[0].deduction.as_ref().unwrap().points, 3.5);
    }

    #[test]
    fn every_fault_kind_is_listed_with_its_route() {
        let out = SysctlConfigCheck.run_with(&summary(
            SysctlConfigState::Broken,
            vec![
                SysctlFault {
                    kind: SysctlFaultKind::IgnoredFile,
                    file: "/etc/sysctl.d/10-tuning".to_string(),
                    line: Some(1),
                    subject: Some("kernel.hostname".to_string()),
                    detail: "this file sits in /etc/sysctl.d but its name does not end in .conf, so the loader never reads it.".to_string(),
                },
                SysctlFault {
                    kind: SysctlFaultKind::MalformedLine,
                    file: "/etc/sysctl.conf".to_string(),
                    line: Some(4),
                    subject: None,
                    detail: "this line has no '=', so the loader reports invalid syntax and skips it.".to_string(),
                },
            ],
        ));
        let f = &out.findings[0];
        assert!(
            f.explanation.contains("/etc/sysctl.d/10-tuning line 1"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("/etc/sysctl.conf line 4"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("malformed line"),
            "{}",
            f.explanation
        );
        assert!(f.fix.is_none(), "report only: no fix plan");
    }

    #[test]
    fn hidden_faults_are_named_beside_the_listed_ones() {
        let mut s = summary(
            SysctlConfigState::Broken,
            vec![unknown_key("/etc/sysctl.conf", 1, "kernel.hostnme")],
        );
        s.hidden_faults = 4;
        let out = SysctlConfigCheck.run_with(&s);
        let f = &out.findings[0];
        assert!(f.title.contains("5 sysctl faults"), "{}", f.title);
        assert!(f.explanation.contains("...and 4 more"), "{}", f.explanation);
        assert_eq!(f.deduction.as_ref().unwrap().points, 4.5);
    }
}
