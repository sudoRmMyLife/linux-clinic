//! Firmware boot entries: will the next power-on find
//! a boot loader?
//!
//! The fstab check guards the mounts the next boot
//! promises, and the secure-boot check guards whether
//! the firmware verifies the boot chain. Neither reads
//! the list the firmware actually starts from: the
//! boot entries in its own variables, each naming a
//! partition and a boot loader file on it. That list
//! goes stale quietly: a distro is removed but its
//! entry stays, the EFI system partition is
//! reformatted, a folder under EFI is deleted. Nothing
//! complains while the machine runs. At the next
//! power-on the firmware tries a file that is not
//! there and falls through to another system, or, when
//! no entry points at a loader that exists, lands in
//! the firmware setup with no explanation.
//!
//! clinic-core's boot_entries module judges only what
//! the evidence proves: an active entry in the boot
//! order whose partition GUID matches an EFI system
//! partition mounted right now, with the loader file
//! looked for on that very partition. Entries on
//! unmounted disks, network entries, and inactive
//! entries never score. This check scores the provable
//! faults in the Boot category: no working entry at
//! all is High, a dead first entry the firmware falls
//! through is Medium, later dead entries and dangling
//! boot order references are Low.
//!
//! Report only, on purpose. The repairs write firmware
//! variables (efibootmgr) or reinstall a boot loader
//! onto the EFI system partition, and a wrong move in
//! either place can strand a machine that currently
//! boots. The clinic names the exact commands and
//! leaves the edit to the human who owns the boot.

use clinic_core::boot_entries::{
    collect_boot_entries, BootEntriesState, BootEntriesSummary, BootEntry, BootEntryStatus,
};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct BootEntriesCheck;

impl Check for BootEntriesCheck {
    fn id(&self) -> &'static str {
        "boot-entries"
    }

    fn family(&self) -> Family {
        Family::Boot
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let summary = collect_boot_entries();
        decide(&summary)
    }
}

fn decide(summary: &BootEntriesSummary) -> CheckOutcome {
    match summary.state {
        BootEntriesState::Sound => CheckOutcome::clean(),
        BootEntriesState::Broken => CheckOutcome::findings(vec![broken_finding(summary)]),
        BootEntriesState::Degraded => {
            let findings: Vec<Finding> = summary.entries.iter().filter_map(finding_for).collect();
            if findings.is_empty() {
                CheckOutcome::clean()
            } else {
                CheckOutcome::findings(findings)
            }
        }
        BootEntriesState::NotUefi | BootEntriesState::Unknown => {
            CheckOutcome::skipped(summary.detail.clone())
        }
    }
}

/// The shared repair tail: how boot entries are fixed
/// by hand, so no finding has to oversell an automatic
/// repair the clinic will not make.
const REPAIR_ROUTE: &str = "Boot entries are managed with `efibootmgr`: `efibootmgr -v` lists every entry with its loader path, `sudo efibootmgr -b XXXX -B` deletes entry XXXX, and `sudo efibootmgr --create --disk /dev/<disk> --part <n> --loader '\\EFI\\<distro>\\shimx64.efi' --label \"<name>\"` adds one. When the loader file itself is gone, reinstalling the boot loader restores it and usually the entry with it: `sudo grub-install` on GRUB systems, `sudo bootctl install` on systemd-boot systems, or the distribution's repair route. The clinic does not write firmware variables or boot loader files itself: a wrong move in either place can strand a machine that currently boots, so the edit stays with the human who owns the boot. Entries the clinic could not judge (a disk that is not mounted, a network boot entry) are never scored; if you keep a dead entry deliberately, add \"boot-entries\" to the ignored checks in the clinic config.";

fn broken_finding(summary: &BootEntriesSummary) -> Finding {
    let dead: Vec<String> = summary
        .entries
        .iter()
        .filter(|e| e.status == BootEntryStatus::Missing)
        .map(|e| {
            format!(
                "Boot{:04X} ({}) -> {}",
                e.number,
                e.description.as_deref().unwrap_or("unnamed"),
                e.loader_path.as_deref().unwrap_or("no loader path")
            )
        })
        .collect();
    Finding::new(
        "boot-entries-none-work",
        "boot-entries",
        Family::Boot,
        "No firmware boot entry points at a boot loader that exists".to_string(),
        format!(
            "Every boot entry the firmware would try at power-on points at a loader file that is not on its EFI system partition: {}. At the next power-on the firmware tries each in order, finds nothing to start, and lands in the firmware setup or a boot menu with no working choice. This usually follows a removed distribution, a reformatted EFI system partition, or a deleted folder under EFI. Fix it before rebooting: reinstall the boot loader from the running system (which restores the loader file and usually its entry), or create an entry for a loader that exists. {}",
            dead.join("; "),
            REPAIR_ROUTE
        ),
        Severity::High,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Boot,
        5.0,
        "no firmware boot entry points at a boot loader that exists".to_string(),
    ))
}

fn finding_for(entry: &BootEntry) -> Option<Finding> {
    match entry.status {
        BootEntryStatus::Missing => {
            let first = entry.order_position == Some(1);
            let (severity, points) = if first {
                (Severity::Medium, 2.0)
            } else {
                (Severity::Low, 1.0)
            };
            Some(
                Finding::new(
                    format!("boot-entries-missing-{:04x}", entry.number),
                    "boot-entries",
                    Family::Boot,
                    format!(
                        "A boot entry points at a missing boot loader: {}",
                        entry.description.as_deref().unwrap_or("unnamed")
                    ),
                    format!(
                        "{} At power-on the firmware tries this entry, finds no loader file, and moves on: {} The usual cause is a distribution that was removed while its entry stayed, a reformatted EFI system partition, or a folder under EFI deleted during cleanup. Either remove the dead entry, or restore the loader it names by reinstalling that system's boot loader. {}",
                        entry.detail,
                        if first {
                            "because this is the first entry, the machine starts whatever comes next instead, which on a dual-boot machine can be the other operating system."
                        } else {
                            "the machine still starts from an entry that works, so this is cleanup rather than an emergency, but the dead entry will confuse every future boot menu."
                        },
                        REPAIR_ROUTE
                    ),
                    severity,
                )
                .with_deduction(Deduction::new(
                    ScoreCategory::Boot,
                    points,
                    format!(
                        "boot entry {} points at a missing boot loader",
                        entry.description.as_deref().unwrap_or("unnamed")
                    ),
                )),
            )
        }
        BootEntryStatus::Dangling => Some(
            Finding::new(
                format!("boot-entries-dangling-{:04x}", entry.number),
                "boot-entries",
                Family::Boot,
                "The boot order names a boot entry that does not exist".to_string(),
                format!(
                    "{} The firmware skips the missing number and tries the next entry, so the machine still boots; the reference is leftover from an entry that was deleted without cleaning the order. Removing it is one command: `sudo efibootmgr -o <order>` sets the order to the entries that exist (list them with `efibootmgr -v` first). {}",
                    entry.detail, REPAIR_ROUTE
                ),
                Severity::Low,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Boot,
                1.0,
                "the boot order names a boot entry that does not exist".to_string(),
            )),
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        number: u16,
        position: usize,
        status: BootEntryStatus,
        description: Option<&str>,
    ) -> BootEntry {
        BootEntry {
            number,
            description: description.map(|d| d.to_string()),
            active: status != BootEntryStatus::Dangling,
            order_position: Some(position),
            loader_path: Some("\\EFI\\x\\shimx64.efi".to_string()),
            status,
            detail: format!("entry {} detail", number),
        }
    }

    fn summary(state: BootEntriesState, entries: Vec<BootEntry>) -> BootEntriesSummary {
        BootEntriesSummary {
            state,
            entries_total: entries.len(),
            entries_in_order: entries.len(),
            entries_checked: 2,
            entries_unverifiable: 0,
            entries,
            entries_hidden: 0,
            container: false,
            detail: "detail".to_string(),
        }
    }

    fn findings(outcome: CheckOutcome) -> Vec<Finding> {
        assert!(outcome.skipped.is_none(), "skipped: {:?}", outcome.skipped);
        outcome.findings
    }

    #[test]
    fn sound_is_clean() {
        let out = decide(&summary(
            BootEntriesState::Sound,
            vec![entry(0, 1, BootEntryStatus::Ok, Some("ubuntu"))],
        ));
        assert!(out.skipped.is_none());
        assert!(out.findings.is_empty());
    }

    #[test]
    fn broken_scores_one_high_report_only_finding() {
        let f = findings(decide(&summary(
            BootEntriesState::Broken,
            vec![
                entry(0, 1, BootEntryStatus::Missing, Some("ubuntu")),
                entry(1, 2, BootEntryStatus::Missing, Some("old")),
            ],
        )));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "boot-entries-none-work");
        assert_eq!(f[0].severity, Severity::High);
        assert!(f[0].fix.is_none(), "firmware writes are not automatable");
        let d = f[0].deduction.as_ref().expect("deduction");
        assert_eq!(d.category, ScoreCategory::Boot);
        assert_eq!(d.points, 5.0);
        assert!(f[0].explanation.contains("efibootmgr -v"));
        assert!(f[0].explanation.contains("Boot0000"));
    }

    #[test]
    fn degraded_scores_by_position() {
        let f = findings(decide(&summary(
            BootEntriesState::Degraded,
            vec![
                entry(0, 1, BootEntryStatus::Missing, Some("ubuntu")),
                entry(1, 2, BootEntryStatus::Ok, Some("windows")),
                entry(2, 3, BootEntryStatus::Missing, Some("old")),
                entry(9, 4, BootEntryStatus::Dangling, None),
            ],
        )));
        assert_eq!(f.len(), 3);
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[0].deduction.as_ref().unwrap().points, 2.0);
        assert!(f[0].explanation.contains("dual-boot"));
        assert_eq!(f[1].severity, Severity::Low);
        assert_eq!(f[1].deduction.as_ref().unwrap().points, 1.0);
        assert_eq!(f[2].id, "boot-entries-dangling-0009");
        assert!(f.iter().all(|x| x.fix.is_none()));
    }

    #[test]
    fn not_uefi_and_unknown_skip_with_the_reason() {
        let mut s = summary(BootEntriesState::NotUefi, vec![]);
        s.detail = "this machine does not boot with UEFI firmware".to_string();
        let out = decide(&s);
        assert!(out.skipped.expect("skipped").contains("UEFI"));
        assert!(out.findings.is_empty());

        let mut s = summary(BootEntriesState::Unknown, vec![]);
        s.detail = "the EFI system partition is not mounted".to_string();
        let out = decide(&s);
        assert!(out.skipped.expect("skipped").contains("not mounted"));
    }
}
