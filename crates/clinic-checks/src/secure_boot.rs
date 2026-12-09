//! Secure Boot: does the firmware check the boot chain?
//!
//! The security checks guard the files, accounts, and
//! kernel switches of a running system, but nothing read
//! the one guard that runs before all of them. On a UEFI
//! machine, Secure Boot makes the firmware verify a
//! signature chain before any boot code runs: the
//! firmware checks the first boot loader (on Linux
//! usually the small signed shim), the shim checks the
//! boot manager, and the boot manager checks the kernel.
//! A boot loader replaced by malware that gained disk
//! access fails that check and does not run. With Secure
//! Boot off, the firmware runs whatever boot code it
//! finds, and a machine can score clean with that door
//! wide open.
//!
//! clinic-core's secure_boot module reads the two
//! firmware variables that carry the state (SecureBoot
//! and SetupMode) and claims only what they prove. This
//! check scores the two unenforced states in Hygiene:
//! switched off, and setup mode, where no keys are
//! enrolled so nothing is enforced whatever the switch
//! says. A machine without UEFI firmware skips, because
//! Secure Boot does not apply to it; an unreadable
//! variable store skips with the reason named.
//!
//! Report only, on purpose. The switch lives in the
//! firmware setup screens, which only the person at the
//! machine can operate, and enrolling keys is a
//! deliberate act with a confirmation at the next boot.
//! The clinic names the exact route and the verification
//! command, and writes no firmware variables itself.

use clinic_core::secure_boot::{collect_secure_boot, SecureBootState, SecureBootSummary};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct SecureBootCheck;

impl Check for SecureBootCheck {
    fn id(&self) -> &'static str {
        "secure-boot"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let summary = collect_secure_boot();
        decide(&summary)
    }
}

fn decide(summary: &SecureBootSummary) -> CheckOutcome {
    match summary.state {
        SecureBootState::Enforcing => CheckOutcome::clean(),
        SecureBootState::Off => CheckOutcome::findings(vec![off_finding()]),
        SecureBootState::SetupMode => CheckOutcome::findings(vec![setup_mode_finding()]),
        SecureBootState::NotUefi | SecureBootState::Unknown => {
            CheckOutcome::skipped(summary.detail.clone())
        }
    }
}

/// The shared tail of both findings: what Secure Boot
/// does and does not cover, so neither finding oversells
/// it.
const HONEST_LIMITS: &str = "Secure Boot checks boot code signatures only: it does not encrypt the disk, does not stop a thief from reading an unencrypted drive, and does not protect a running system. What it closes is the replaced-boot-loader path, where modified boot code runs before the operating system and its scanners start. The clinic does not change firmware settings itself: the switch lives in the firmware setup, which only the person at the machine can operate.";

fn off_finding() -> Finding {
    Finding::new(
        "secure-boot-off",
        "secure-boot",
        Family::Hygiene,
        "Secure Boot is switched off".to_string(),
        format!(
            "This machine boots with UEFI firmware, but Secure Boot is off, so the firmware runs whatever boot code it finds on the disk without checking its signature. With Secure Boot on, the firmware verifies a chain before anything runs: it checks the first boot loader (on Linux usually the small signed shim), the shim checks the boot manager, and the boot manager checks the kernel. A boot loader replaced by malware that gained disk access, or swapped during brief physical access, fails that check and does not run; with the check off, it runs first and can hide below the operating system. To turn it on, enter the firmware setup at power-on (often Del, F2, F12, or Esc) and enable Secure Boot in the security or boot section. Most distributions install a signed shim, so a normal install keeps booting; a self-built kernel or an out-of-tree module (some graphics and virtualization setups) needs its signing key enrolled once with `sudo mokutil --import <key.der>`, confirmed on the enrollment screen at the next boot. Verify afterwards with `mokutil --sb-state`. If you switched it off deliberately, for example for an unsigned kernel, add \"secure-boot\" to the ignored checks in the clinic config instead. {}",
            HONEST_LIMITS
        ),
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        3.0,
        "Secure Boot is off, so the firmware does not verify the boot chain".to_string(),
    ))
}

fn setup_mode_finding() -> Finding {
    Finding::new(
        "secure-boot-setup-mode",
        "secure-boot",
        Family::Hygiene,
        "Secure Boot is in setup mode, so it is not enforcing anything".to_string(),
        format!(
            "The firmware reports setup mode: no Secure Boot keys are enrolled, so boot signatures are not enforced whatever the Secure Boot switch says. Setup mode is the state a firmware reset or a key clearing leaves behind, and it is also the first step of enrolling your own keys, so if you cleared the keys on purpose, this finding is the unfinished half of that job. Until keys are enrolled, the exposure is the same as Secure Boot off: a boot loader replaced by malware that gained disk access runs unchecked, before the operating system and its scanners start. To finish, enter the firmware setup at power-on (often Del, F2, F12, or Esc) and either restore the factory keys (often labeled \"restore factory keys\" or \"install default Secure Boot keys\"), which brings back the standard set most distributions boot with, or enroll your own signing key with `sudo mokutil --import <key.der>` and confirm it on the enrollment screen at the next boot. Verify afterwards with `mokutil --sb-state`: it should report SecureBoot enabled and not setup mode. If you keep the machine in setup mode deliberately, add \"secure-boot\" to the ignored checks in the clinic config instead. {}",
            HONEST_LIMITS
        ),
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        3.0,
        "Secure Boot is in setup mode with no keys enrolled, so the boot chain is not verified"
            .to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::secure_boot::NOT_COLLECTED;

    fn summary(state: SecureBootState, detail: &str) -> SecureBootSummary {
        SecureBootSummary {
            state,
            secure_boot_enabled: None,
            setup_mode: None,
            container: false,
            detail: detail.to_string(),
        }
    }

    fn findings(outcome: CheckOutcome) -> Vec<Finding> {
        assert!(outcome.skipped.is_none(), "skipped: {:?}", outcome.skipped);
        outcome.findings
    }

    #[test]
    fn enforcing_is_clean() {
        let out = decide(&summary(SecureBootState::Enforcing, "on"));
        assert!(out.skipped.is_none());
        assert!(out.findings.is_empty());
    }

    #[test]
    fn off_scores_medium_hygiene_report_only() {
        let f = findings(decide(&summary(SecureBootState::Off, "off")));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "secure-boot-off");
        assert_eq!(f[0].severity, Severity::Medium);
        assert!(f[0].fix.is_none(), "firmware setup is not automatable");
        let d = f[0].deduction.as_ref().expect("deduction");
        assert_eq!(d.category, ScoreCategory::Hygiene);
        assert_eq!(d.points, 3.0);
        assert!(f[0].explanation.contains("mokutil --sb-state"));
        assert!(f[0].explanation.contains("does not encrypt the disk"));
    }

    #[test]
    fn setup_mode_scores_medium_hygiene_report_only() {
        let f = findings(decide(&summary(SecureBootState::SetupMode, "setup")));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "secure-boot-setup-mode");
        assert_eq!(f[0].severity, Severity::Medium);
        assert!(f[0].fix.is_none());
        let d = f[0].deduction.as_ref().expect("deduction");
        assert_eq!(d.category, ScoreCategory::Hygiene);
        assert_eq!(d.points, 3.0);
        assert!(f[0].explanation.contains("restore the factory keys"));
    }

    #[test]
    fn not_uefi_and_unknown_skip_with_the_reason() {
        let out = decide(&summary(
            SecureBootState::NotUefi,
            "this machine does not boot with UEFI firmware",
        ));
        let reason = out.skipped.expect("skipped");
        assert!(reason.contains("UEFI"), "reason: {}", reason);
        assert!(out.findings.is_empty());
        let out = decide(&summary(SecureBootState::Unknown, NOT_COLLECTED));
        assert!(out.skipped.is_some());
    }
}
