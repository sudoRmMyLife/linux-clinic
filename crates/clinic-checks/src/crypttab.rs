//! Encrypted drives set to unlock at boot: will the
//! next boot find them, and the keys that open them?
//!
//! The fstab check judges the mounts the boot
//! promises; this check judges the unlock step that
//! runs before them. /etc/crypttab lists the
//! encrypted devices the machine unlocks while
//! booting, and it goes stale quietly: a drive is
//! replaced and its UUID changes, a key file is
//! deleted, a detached header moves. The machine
//! runs fine until the next boot, when the unlock
//! waits for a device that will never appear, stops
//! at a passphrase prompt for a drive that was meant
//! to open itself, or fails outright. clinic-core's
//! crypttab module reads the list and judges every
//! line against the devices and files that exist;
//! this check scores the provable faults in the Boot
//! category, because the next boot is where they
//! land.
//!
//! Report only, on purpose. The repairs are one-line
//! edits to /etc/crypttab or restoring a key file,
//! and a wrong edit there can leave a drive locked
//! at boot. The clinic names the exact line, the
//! exact values to look up, and the test commands,
//! and leaves the edit to the human who owns the
//! boot. Key file contents are never read.

use clinic_core::crypttab::{collect_crypttab, CrypttabState, CrypttabSummary};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct CrypttabCheck;

impl Check for CrypttabCheck {
    fn id(&self) -> &'static str {
        "crypttab"
    }

    fn family(&self) -> Family {
        Family::Boot
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        self.run_with(&collect_crypttab())
    }
}

impl CrypttabCheck {
    fn run_with(&self, summary: &CrypttabSummary) -> CheckOutcome {
        match summary.state {
            CrypttabState::Unknown => CheckOutcome::skipped(summary.detail.clone()),
            CrypttabState::Healthy if summary.entries_total == 0 => {
                CheckOutcome::skipped(summary.detail.clone())
            }
            CrypttabState::Healthy => CheckOutcome::clean(),
            CrypttabState::Degraded | CrypttabState::Broken => {
                let count = summary.fault_count();
                let broken = summary.state == CrypttabState::Broken;
                let points = if broken {
                    (4.0 + 0.5 * (count.saturating_sub(1) as f32)).min(6.5)
                } else {
                    (2.5 + 0.5 * (count.saturating_sub(1) as f32)).min(4.5)
                };
                let title = format!(
                    "Encrypted drives that will not unlock as written: {} crypttab {}",
                    count,
                    if count == 1 { "fault" } else { "faults" }
                );
                let mut lines: Vec<String> = summary
                    .faults
                    .iter()
                    .map(|f| format!("Line {}: {}", f.line, f.detail))
                    .collect();
                if summary.hidden_faults > 0 {
                    lines.push(format!(
                        "...and {} more in the same state.",
                        summary.hidden_faults
                    ));
                }
                let explanation = format!(
                    "{}\n{}\n\
                     Repair routes, by kind: for a missing device, compare the line against reality with `lsblk -f`, which lists every drive with its current UUID and label, and with `sudo cryptsetup luksUUID <device>` for the LUKS identifier itself: either correct the identifier on the line, or, if the drive is removable and often absent, add `nofail` (or `noauto`, to unlock it only by hand) to the line's options so the boot no longer waits for it. For a missing key file, restore the file from wherever it was backed up, or point the line at its new path; if the passphrase prompt is acceptable after all, set the key field to `none` so the prompt is the plan instead of the surprise. A key file that is gone for good cannot be recreated from the drive: the passphrase, or another enrolled key, is what opens it then. For a missing detached header, restore the header file from its backup and point `header=` at it: without the header, no passphrase opens the drive. For a missing script, restore the script or point the option at its new path. For a duplicate target name, keep the line naming the drive that should get that name and delete the other. For an unreadable line, open /etc/crypttab at that line and give it the shape target, device, key file, options. After editing, `sudo cryptdisks_start <target>` on Debian-family systems, or `sudo systemctl start systemd-cryptsetup@<target>.service` where systemd manages the unlock, tests one line without rebooting, and `sudo cryptsetup open --test-passphrase <device>` proves a passphrase or key file still opens the drive without changing anything.\n\
                     These lines run at every boot before the filesystems on the drives can mount, so each fault above is a boot that stalls, prompts, or fails however long the file has sat there looking right. This is report only: the clinic does not edit /etc/crypttab itself, because a wrong edit there can leave a drive locked at boot, so it names each fault and the exact route and changes nothing. Run the repair above, then run the checkup again to confirm every listed drive and key path exists.",
                    summary.detail,
                    lines.join("\n")
                );
                let reason = if count == 1 {
                    "1 encrypted drive that will not unlock as written".to_string()
                } else {
                    format!("{} encrypted-drive unlock faults in /etc/crypttab", count)
                };
                let finding = Finding::new(
                    "crypttab",
                    self.id(),
                    Family::Boot,
                    title,
                    explanation,
                    if broken {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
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
    use clinic_core::crypttab::{CrypttabFault, CrypttabFaultKind};

    fn summary(state: CrypttabState, faults: Vec<CrypttabFault>) -> CrypttabSummary {
        CrypttabSummary {
            state,
            faults,
            hidden_faults: 0,
            entries_total: 1,
            entries_checked: 1,
            entries_may_be_absent: 0,
            unjudgeable: 0,
            detail: "detail".to_string(),
        }
    }

    fn fault(kind: CrypttabFaultKind) -> CrypttabFault {
        CrypttabFault {
            kind,
            line: 1,
            target: Some("data".to_string()),
            subject: Some("UUID=9999-zzzz".to_string()),
            detail: "Line 1 unlocks UUID=9999-zzzz as data, but that device is not present."
                .to_string(),
        }
    }

    #[test]
    fn healthy_list_is_clean_and_no_list_skips() {
        let check = CrypttabCheck;
        let out = check.run_with(&summary(CrypttabState::Healthy, vec![]));
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_none());

        let mut empty = summary(CrypttabState::Healthy, vec![]);
        empty.entries_total = 0;
        let out = check.run_with(&empty);
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_some());
    }

    #[test]
    fn unknown_skips_with_the_reason() {
        let out = CrypttabCheck.run_with(&summary(CrypttabState::Unknown, vec![]));
        assert!(out.findings.is_empty());
        assert_eq!(out.skipped.as_deref(), Some("detail"));
    }

    #[test]
    fn missing_device_is_high_boot_report_only() {
        let out = CrypttabCheck.run_with(&summary(
            CrypttabState::Broken,
            vec![fault(CrypttabFaultKind::MissingDevice)],
        ));
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.family, Family::Boot);
        assert!(f.fix.is_none(), "report only, no fix plan");
        assert!(f.explanation.contains("lsblk -f"));
        assert!(f.explanation.contains("does not edit /etc/crypttab"));
        let deduction = f.deduction.as_ref().unwrap();
        assert_eq!(deduction.category, ScoreCategory::Boot);
        assert_eq!(deduction.points, 4.0);
    }

    #[test]
    fn degraded_is_medium_and_points_grow_capped() {
        let faults: Vec<CrypttabFault> = (0..12)
            .map(|_| fault(CrypttabFaultKind::DuplicateTarget))
            .collect();
        let out = CrypttabCheck.run_with(&summary(CrypttabState::Degraded, faults));
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.deduction.as_ref().unwrap().points, 4.5);
    }

    #[test]
    fn broken_points_grow_capped() {
        let faults: Vec<CrypttabFault> = (0..12)
            .map(|_| fault(CrypttabFaultKind::MissingKeyFile))
            .collect();
        let out = CrypttabCheck.run_with(&summary(CrypttabState::Broken, faults));
        assert_eq!(out.findings[0].deduction.as_ref().unwrap().points, 6.5);
    }
}
