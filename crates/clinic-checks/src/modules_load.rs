//! Boot module requests: modules requested at boot
//! that never load.
//!
//! The kernel-modules check judges whether the
//! drivers the machine needs can load for the
//! kernels it can boot, but nothing judged the
//! modules the machine asks for by name. Those
//! requests live in the modules-load.d folders and
//! /etc/modules, where guides tell owners to force
//! a driver, a filesystem, or a virtualization
//! module at boot. Every way a request can miss is
//! silent: a name this kernel does not have (a typo,
//! a guide for another distro, a driver renamed or
//! dropped in a newer kernel, an out-of-tree build
//! that never landed for this kernel) fails at
//! every boot, and a file whose name does not end
//! in `.conf` is never read at all. The machine
//! boots, the file looks right, and the device or
//! feature the module was for is simply not there.
//!
//! The check scores the shared modules-load summary
//! (see clinic-core's modules_load module), which
//! reads the files the way the loader reads them:
//! precedence and masking across the modules-load.d
//! folders, /dev/null masks quiet, /etc/modules
//! judged once, and each requested name judged
//! against the running kernel's own module index
//! (loadable modules, built-in modules, aliases,
//! already loaded modules). A name is proven
//! missing only when the index is complete; with a
//! piece of it missing, an unresolved name counts
//! as unjudgeable, never as a fault. Blacklist and
//! options lines are not judged, because both are
//! routinely written for modules a machine may not
//! have. States the evidence cannot prove (a
//! container, where the host owns the kernel, no
//! module folder or index for the running kernel, a
//! config file that could not be read) skip with
//! the reason named.
//!
//! Report only, with the exact repair route. Whether
//! a missing module means installing the package
//! that provides it, rebuilding an out-of-tree
//! driver, using the name a newer kernel gave it,
//! or deleting a request that is no longer needed
//! is the owner's call, and loading a module
//! changes the running kernel, so the clinic names
//! each fault, the routes to repair it, and how to
//! test the result, and changes nothing.

use clinic_core::modules_load::{ModulesLoadState, ModulesLoadSummary};
use clinic_core::{Check, CheckContext, CheckOutcome, Deduction, Finding, ScoreCategory, Severity};

pub struct ModulesLoadCheck;

impl Check for ModulesLoadCheck {
    fn id(&self) -> &'static str {
        "modules-load"
    }

    fn family(&self) -> clinic_core::Family {
        clinic_core::Family::Boot
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let summary = clinic_core::modules_load::collect_modules_load();
        self.run_with(&summary)
    }
}

impl ModulesLoadCheck {
    fn run_with(&self, summary: &ModulesLoadSummary) -> CheckOutcome {
        match summary.state {
            ModulesLoadState::Healthy => CheckOutcome::clean(),
            ModulesLoadState::Unknown => CheckOutcome::skipped(summary.detail.clone()),
            ModulesLoadState::Broken => {
                let count = summary.fault_count();
                let points = (3.0 + 0.5 * (count.saturating_sub(1) as f32)).min(5.0);

                let title = format!(
                    "Kernel modules that never load: {} modules-load {}",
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
                     Repair routes, by kind: for a module this kernel \
                     does not have, check the spelling with \
                     `modinfo <name>`, which prints the module's \
                     details when it exists and fails when it does \
                     not. A driver that came from a package needs \
                     that package installed for the running kernel; \
                     an out-of-tree driver built by DKMS shows its \
                     builds with `dkms status` and rebuilds for the \
                     running kernel with `sudo dkms autoinstall`, \
                     which needs the kernel headers package first. A \
                     module renamed or merged in a newer kernel \
                     loads under its new name, and a request that is \
                     no longer needed can simply be removed from \
                     the file. If a newer kernel is installed and \
                     waiting, rebooting into it can also be the \
                     repair, because the module may exist there. \
                     For a file the loader never reads, rename it \
                     to end in .conf. Then test each repaired \
                     request now with `sudo modprobe <name>` and \
                     confirm it loaded with `lsmod | grep <name>`, \
                     so the next boot holds no surprise.\n\
                     These files are read at every boot, so each \
                     fault above means the module it requests has \
                     never loaded, however long the file has sat \
                     there looking right. This is report only: the \
                     clinic does not edit these files or load \
                     modules, because whether the driver should be \
                     installed, rebuilt, renamed, or dropped is the \
                     owner's call and loading a module changes the \
                     running kernel, so it names each fault and the \
                     exact route and changes nothing. Run the repair \
                     above, then run the checkup again to confirm \
                     every requested module exists for this kernel.",
                    summary.detail,
                    lines.join("\n")
                );

                let reason = if count == 1 {
                    "1 boot module request that never loads".to_string()
                } else {
                    format!("{} boot module faults that never load", count)
                };

                let finding = Finding::new(
                    "modules-load",
                    self.id(),
                    clinic_core::Family::Boot,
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
    use clinic_core::modules_load::{ModulesLoadFault, ModulesLoadFaultKind};

    fn summary(state: ModulesLoadState, faults: Vec<ModulesLoadFault>) -> ModulesLoadSummary {
        ModulesLoadSummary {
            state,
            faults,
            hidden_faults: 0,
            modules_checked: 0,
            files_checked: 0,
            unjudgeable: 0,
            kernel_release: Some("6.12.1-test".to_string()),
            detail: "detail".to_string(),
        }
    }

    fn unknown_module(file: &str, line: u64, name: &str) -> ModulesLoadFault {
        ModulesLoadFault {
            kind: ModulesLoadFaultKind::UnknownModule,
            file: file.to_string(),
            line: Some(line),
            subject: Some(name.to_string()),
            detail: format!(
                "requests the kernel module {}, but the running kernel 6.12.1-test has no such module, so the request fails at every boot.",
                name
            ),
        }
    }

    #[test]
    fn healthy_state_is_clean_and_unknown_skips_with_its_reason() {
        let clean = ModulesLoadCheck.run_with(&summary(ModulesLoadState::Healthy, vec![]));
        assert!(clean.findings.is_empty());
        assert!(clean.skipped.is_none());

        let skipped = ModulesLoadCheck.run_with(&summary(ModulesLoadState::Unknown, vec![]));
        assert!(skipped.findings.is_empty());
        assert_eq!(skipped.skipped.as_deref(), Some("detail"));
    }

    #[test]
    fn one_unknown_module_scores_medium_with_the_repair_routes() {
        let out = ModulesLoadCheck.run_with(&summary(
            ModulesLoadState::Broken,
            vec![unknown_module(
                "/etc/modules-load.d/10-net.conf",
                2,
                "wiregaurd",
            )],
        ));
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.deduction.as_ref().unwrap().points, 3.0);
        assert_eq!(
            f.deduction.as_ref().unwrap().reason,
            "1 boot module request that never loads"
        );
        assert!(f.title.contains("1 modules-load fault"), "{}", f.title);
        assert!(
            f.explanation
                .contains("/etc/modules-load.d/10-net.conf line 2"),
            "{}",
            f.explanation
        );
        for route in [
            "modinfo <name>",
            "dkms status",
            "sudo dkms autoinstall",
            "rename it to end in .conf",
            "sudo modprobe <name>",
            "lsmod | grep <name>",
            "does not edit these files or load modules",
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
        let faults: Vec<ModulesLoadFault> = (1..=8)
            .map(|n| unknown_module("/etc/modules", n, &format!("gone_module_{}", n)))
            .collect();
        let out = ModulesLoadCheck.run_with(&summary(ModulesLoadState::Broken, faults));
        let f = &out.findings[0];
        assert_eq!(f.deduction.as_ref().unwrap().points, 5.0);
        assert!(f.title.contains("8 modules-load faults"), "{}", f.title);

        let out = ModulesLoadCheck.run_with(&summary(
            ModulesLoadState::Broken,
            vec![
                unknown_module("/etc/modules", 1, "gone_a"),
                unknown_module("/etc/modules", 2, "gone_b"),
                unknown_module("/etc/modules", 3, "gone_c"),
            ],
        ));
        assert_eq!(out.findings[0].deduction.as_ref().unwrap().points, 4.0);
    }

    #[test]
    fn ignored_file_fault_is_listed_with_its_route() {
        let out = ModulesLoadCheck.run_with(&summary(
            ModulesLoadState::Broken,
            vec![ModulesLoadFault {
                kind: ModulesLoadFaultKind::IgnoredFile,
                file: "/etc/modules-load.d/10-net".to_string(),
                line: Some(1),
                subject: Some("wireguard".to_string()),
                detail: "this file sits in /etc/modules-load.d but its name does not end in .conf, so the loader never reads it.".to_string(),
            }],
        ));
        let f = &out.findings[0];
        assert!(
            f.explanation.contains("/etc/modules-load.d/10-net line 1"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("rename it to end in .conf"),
            "{}",
            f.explanation
        );
        assert!(f.fix.is_none(), "report only: no fix plan");
    }

    #[test]
    fn hidden_faults_are_named_beside_the_listed_ones() {
        let mut s = summary(
            ModulesLoadState::Broken,
            vec![unknown_module("/etc/modules", 1, "gone_module")],
        );
        s.hidden_faults = 4;
        let out = ModulesLoadCheck.run_with(&s);
        let f = &out.findings[0];
        assert!(f.title.contains("5 modules-load faults"), "{}", f.title);
        assert!(f.explanation.contains("...and 4 more"), "{}", f.explanation);
        assert_eq!(f.deduction.as_ref().unwrap().points, 5.0);
    }
}
