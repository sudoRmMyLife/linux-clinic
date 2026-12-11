//! PAM configuration: sign-in stacks that name missing
//! pieces.
//!
//! The accounts check scores what the account files say
//! and the sudo-config check scores whether sudo
//! accepts its rules, but nothing judged the stacks
//! every sign-in runs through. PAM reads /etc/pam.d
//! before each console login, SSH connection, sudo
//! command, and display-manager sign-in. When a stack
//! names a module that no longer exists (a package
//! removed, a module renamed by an upgrade, a line
//! copied from a guide written for another distro), a
//! `required` step fails every time: the password is
//! correct, the account is fine, and sign-in still
//! refuses. An included file that does not exist, such
//! as the common-* files Debian-family services
//! include, breaks the stack the same way. Whoever is
//! already signed in notices nothing, so the breakage
//! hides until the next sign-in or reboot.
//!
//! The check scores the shared PAM configuration
//! summary (see clinic-core's pam_config module),
//! which reads the stacks the way PAM reads them: the
//! core sign-in files and everything they include,
//! module names resolved against the module folders,
//! and a missing module counted only when its control
//! makes the failure count. A missing optional module
//! is logged and stepped over, so it stays quiet, and
//! a leftover file for a service that is not installed
//! is not judged. States the evidence cannot prove (no
//! module folder to resolve names against, a file that
//! could not be read, an include cycle) skip with the
//! reason named.
//!
//! Report only, with the exact repair route. The right
//! repair depends on intent: reinstall the package
//! that provides the module, or remove the line when
//! the module was uninstalled on purpose. Editing PAM
//! stacks is the other edit that can lock out every
//! sign-in path at once, so the clinic names each
//! fault, the package route per distro family, and the
//! keep-a-root-shell-open test, and changes nothing.

use clinic_core::firewall::in_container;
use clinic_core::pam_config::{PamConfigState, PamConfigSummary, PamFaultKind};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, DistroFamily, Finding, ScoreCategory, Severity,
};

pub struct PamConfigCheck;

impl Check for PamConfigCheck {
    fn id(&self) -> &'static str {
        "pam-config"
    }

    fn family(&self) -> clinic_core::Family {
        clinic_core::Family::Hygiene
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        if in_container() {
            return CheckOutcome::skipped(
                "running in a container; the container image owns the sign-in rules",
            );
        }
        let summary = clinic_core::pam_config::collect_pam_config();
        self.run_with(&summary, ctx.distro.family)
    }
}

impl PamConfigCheck {
    fn run_with(&self, summary: &PamConfigSummary, family: DistroFamily) -> CheckOutcome {
        match summary.state {
            PamConfigState::Healthy => CheckOutcome::clean(),
            PamConfigState::Unknown => CheckOutcome::skipped(summary.detail.clone()),
            PamConfigState::Broken => {
                let count = summary.fault_count();
                let has_module = summary
                    .faults
                    .iter()
                    .any(|f| f.kind == PamFaultKind::MissingModule);
                let has_include = summary
                    .faults
                    .iter()
                    .any(|f| f.kind == PamFaultKind::MissingInclude);
                let has_empty = summary
                    .faults
                    .iter()
                    .any(|f| f.kind == PamFaultKind::EmptyStack);

                let points = (5.0 + 0.5 * (count.saturating_sub(1) as f32)).min(6.0);

                let title = format!(
                    "Sign-in will fail: {} PAM {} in the sign-in rules",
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

                let mut repair = String::new();
                if has_module || has_empty {
                    repair.push_str(&module_repair(family));
                    repair.push('\n');
                }
                if has_include {
                    repair.push_str(
                        "For a missing included file: recreate it by reinstalling the package that provides it (on Debian-family systems `sudo pam-auth-update` regenerates the common-* files), or remove the include line if the file was dropped on purpose.\n",
                    );
                }
                repair.push_str(
                    "Whichever repair fits, keep a root shell open while you make it and test sign-in in a second terminal (a new SSH connection or a console login) before closing the first: a wrong PAM edit can lock out every sign-in path at once. If sign-in already fails, get a root shell first: `su -` with the root password where one is set, the provider's console on a rented server, or a recovery boot on a machine you can touch.",
                );

                let explanation = format!(
                    "{}\n{}\n{}\n\
                     PAM runs these stacks before every sign-in: console \
                     logins, SSH connections, sudo, and the display \
                     manager all read /etc/pam.d first. A required module \
                     that does not exist fails its step every time, and \
                     a stack with no module left that could pass fails \
                     the whole sign-in, even with a correct password. \
                     Nothing else on the machine has to look wrong: \
                     accounts, services, and updates keep reporting as \
                     usual, and whoever is already signed in stays \
                     signed in, so this scores even though the lock \
                     only shows at the next sign-in. This is report \
                     only: the right repair depends on intent \
                     (reinstall the module, or remove the line when \
                     the module was uninstalled on purpose), and \
                     editing PAM stacks can lock out sign-in itself, \
                     so the clinic names each fault and the exact \
                     route and changes nothing. Run the repair above, \
                     then run the checkup again to confirm every \
                     module the stacks name is installed.",
                    summary.detail,
                    lines.join("\n"),
                    repair
                );

                let reason = if has_module && !has_include && !has_empty {
                    format!(
                        "{} missing PAM {} in the sign-in rules",
                        count,
                        if count == 1 { "module" } else { "modules" }
                    )
                } else {
                    format!(
                        "{} PAM {} in the sign-in rules",
                        count,
                        if count == 1 { "fault" } else { "faults" }
                    )
                };

                let finding = Finding::new(
                    "pam-config",
                    self.id(),
                    clinic_core::Family::Hygiene,
                    title,
                    explanation,
                    Severity::High,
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

/// The reinstall route for a missing module, per distro
/// family: how to name the providing package and put
/// its files back.
fn module_repair(family: DistroFamily) -> String {
    match family {
        DistroFamily::Debian => "Repair for a missing module: reinstall the package that provides it with `sudo apt install --reinstall PACKAGE`. `dpkg -S MODULE` names the providing package when it is installed, and the standard sign-in modules (pam_unix, pam_limits, pam_env) live in libpam-modules. If the module was uninstalled on purpose, remove its line from the file named above instead.".to_string(),
        DistroFamily::Fedora => "Repair for a missing module: reinstall the package that provides it with `sudo dnf reinstall PACKAGE`. `dnf provides '*/MODULE'` names the providing package, and the standard sign-in modules live in pam. If the module was uninstalled on purpose, remove its line from the file named above instead.".to_string(),
        DistroFamily::Arch => "Repair for a missing module: reinstall the package that provides it with `sudo pacman -S PACKAGE`. `pacman -F MODULE` names the providing package, and the standard sign-in modules live in pam. If the module was uninstalled on purpose, remove its line from the file named above instead.".to_string(),
        DistroFamily::Suse => "Repair for a missing module: reinstall the package that provides it with `sudo zypper install --force PACKAGE`. `zypper search -f MODULE` names the providing package, and the standard sign-in modules live in pam. If the module was uninstalled on purpose, remove its line from the file named above instead.".to_string(),
        DistroFamily::Alpine => "Repair for a missing module: reinstall the package that provides it with `sudo apk add --force PACKAGE`. The standard sign-in modules live in linux-pam. If the module was uninstalled on purpose, remove its line from the file named above instead.".to_string(),
        DistroFamily::Unknown => "Repair for a missing module: reinstall the package that provides it with the package manager, or remove its line from the file named above if the module was uninstalled on purpose.".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::pam_config::PamFault;

    fn summary(state: PamConfigState, faults: Vec<PamFault>) -> PamConfigSummary {
        PamConfigSummary {
            state,
            faults,
            hidden_faults: 0,
            detail: "detail".to_string(),
        }
    }

    fn missing_module(file: &str, line: u64, module: &str) -> PamFault {
        PamFault {
            kind: PamFaultKind::MissingModule,
            file: file.to_string(),
            line: Some(line),
            subject: module.to_string(),
            detail: format!(
                "the auth step names {} as required, but the module file does not exist, so PAM fails this step whenever it runs.",
                module
            ),
        }
    }

    #[test]
    fn healthy_state_is_clean_and_unknown_skips_with_its_reason() {
        let clean = PamConfigCheck.run_with(
            &summary(PamConfigState::Healthy, vec![]),
            DistroFamily::Debian,
        );
        assert!(clean.findings.is_empty());
        assert!(clean.skipped.is_none());

        let skipped = PamConfigCheck.run_with(
            &summary(PamConfigState::Unknown, vec![]),
            DistroFamily::Debian,
        );
        assert!(skipped.findings.is_empty());
        assert_eq!(skipped.skipped.as_deref(), Some("detail"));
    }

    #[test]
    fn one_missing_module_scores_high_with_the_repair_route() {
        let out = PamConfigCheck.run_with(
            &summary(
                PamConfigState::Broken,
                vec![missing_module("/etc/pam.d/sshd", 3, "pam_missing.so")],
            ),
            DistroFamily::Debian,
        );
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.deduction.as_ref().unwrap().points, 5.0);
        assert!(f.title.contains("1 PAM fault"), "{}", f.title);
        assert!(
            f.explanation.contains("/etc/pam.d/sshd line 3"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("apt install --reinstall"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("keep a root shell open"),
            "{}",
            f.explanation
        );
        assert!(f.fix.is_none(), "report only: no fix plan");
    }

    #[test]
    fn points_grow_per_fault_and_cap() {
        let out = PamConfigCheck.run_with(
            &summary(
                PamConfigState::Broken,
                vec![
                    missing_module("/etc/pam.d/sshd", 3, "pam_a.so"),
                    missing_module("/etc/pam.d/login", 5, "pam_b.so"),
                    missing_module("/etc/pam.d/sudo", 2, "pam_c.so"),
                ],
            ),
            DistroFamily::Arch,
        );
        let f = &out.findings[0];
        assert_eq!(f.deduction.as_ref().unwrap().points, 6.0);
        assert!(f.title.contains("3 PAM faults"), "{}", f.title);
        assert!(f.explanation.contains("pacman -S"), "{}", f.explanation);
    }

    #[test]
    fn missing_include_names_the_recreate_route() {
        let out = PamConfigCheck.run_with(
            &summary(
                PamConfigState::Broken,
                vec![PamFault {
                    kind: PamFaultKind::MissingInclude,
                    file: "/etc/pam.d/sshd".to_string(),
                    line: Some(1),
                    subject: "common-auth".to_string(),
                    detail: "includes common-auth, but /etc/pam.d/common-auth does not exist, so PAM cannot load this part of the sign-in rules.".to_string(),
                }],
            ),
            DistroFamily::Debian,
        );
        let f = &out.findings[0];
        assert_eq!(f.deduction.as_ref().unwrap().points, 5.0);
        assert!(
            f.explanation.contains("pam-auth-update"),
            "{}",
            f.explanation
        );
        assert!(
            !f.explanation.contains("apt install --reinstall"),
            "no module fault, so no module repair: {}",
            f.explanation
        );
    }

    #[test]
    fn empty_stack_gets_the_module_repair() {
        let out = PamConfigCheck.run_with(
            &summary(
                PamConfigState::Broken,
                vec![PamFault {
                    kind: PamFaultKind::EmptyStack,
                    file: "/etc/pam.d/login".to_string(),
                    line: None,
                    subject: "auth".to_string(),
                    detail: "every module in the auth stack for login is missing (pam_missing.so), so no module is left that could pass this sign-in step.".to_string(),
                }],
            ),
            DistroFamily::Fedora,
        );
        let f = &out.findings[0];
        assert!(f.explanation.contains("dnf reinstall"), "{}", f.explanation);
        assert!(
            f.explanation.contains("/etc/pam.d/login: every module"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn hidden_faults_are_named_beside_the_listed_ones() {
        let mut s = summary(
            PamConfigState::Broken,
            vec![missing_module("/etc/pam.d/sshd", 3, "pam_missing.so")],
        );
        s.hidden_faults = 4;
        let out = PamConfigCheck.run_with(&s, DistroFamily::Debian);
        let f = &out.findings[0];
        assert!(f.title.contains("5 PAM faults"), "{}", f.title);
        assert!(f.explanation.contains("...and 4 more"), "{}", f.explanation);
    }
}
