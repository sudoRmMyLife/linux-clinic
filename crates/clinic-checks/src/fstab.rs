//! Startup mount list: will the next boot find its drives?
//!
//! /etc/fstab goes stale quietly: a drive is replaced and
//! its UUID changes, a mount folder is deleted, a swap
//! partition is repurposed. Nothing complains until the
//! next boot, when systemd waits for a device that will
//! never appear and the mount fails, sometimes into
//! emergency mode. clinic-core's mount_table module reads
//! the list and judges every line against the devices and
//! folders that exist; this check scores the provable
//! faults in the Boot category, because the next boot is
//! where they land.
//!
//! Report only, on purpose. The repairs are one-line edits
//! to /etc/fstab (a corrected UUID, a `nofail` on a
//! removable drive, a created folder), and a wrong edit to
//! that file can stop a machine from booting. The clinic
//! names the exact line, the exact replacement values to
//! look up, and the test command, and leaves the edit to
//! the human who owns the boot.

use clinic_core::mount_table::{
    collect_mount_table, MountProblem, MountProblemKind, MountTableState, MountTableSummary,
};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct FstabCheck;

impl Check for FstabCheck {
    fn id(&self) -> &'static str {
        "fstab"
    }

    fn family(&self) -> Family {
        Family::Boot
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let summary = collect_mount_table();
        decide(&summary)
    }
}

fn decide(summary: &MountTableSummary) -> CheckOutcome {
    if summary.container {
        return CheckOutcome::skipped(
            "running in a container; the container runtime owns the mounts",
        );
    }
    if summary.state == MountTableState::Unknown {
        return CheckOutcome::skipped(summary.detail.clone());
    }

    let findings: Vec<Finding> = summary.problems.iter().map(finding_for).collect();
    if findings.is_empty() {
        CheckOutcome::clean()
    } else {
        CheckOutcome::findings(findings)
    }
}

fn finding_for(problem: &MountProblem) -> Finding {
    match problem.kind {
        MountProblemKind::MissingDevice => Finding::new(
            format!("fstab-missing-device-{}", problem.line),
            "fstab",
            Family::Boot,
            format!(
                "A drive in the startup mount list is missing: {}",
                problem.mount_point
            ),
            format!(
                "{} The usual cause is a drive that was replaced, reformatted, or renamed after the line was written, so the identifier in /etc/fstab no longer matches any drive on this machine. At the next boot systemd waits about 90 seconds for the device, the mount fails, and a mount the boot depends on can drop the machine into emergency mode. Compare the line against reality with `lsblk -f`, which lists every drive with its current UUID and label: either correct the identifier on line {}, or, if the drive is removable and often absent, add `nofail` to the line's options so the boot no longer waits for it. After editing, `sudo mount -a` tests the whole list without rebooting. The clinic does not edit /etc/fstab itself: a wrong edit there can stop the machine from booting, so the edit stays with the human who owns the boot.",
                problem.detail, problem.line
            ),
            Severity::High,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Boot,
            4.0,
            format!(
                "startup mount {} names a missing drive",
                problem.mount_point
            ),
        )),
        MountProblemKind::MissingSwap => Finding::new(
            format!("fstab-missing-swap-{}", problem.line),
            "fstab",
            Family::Boot,
            "The startup mount list sets up swap that is not there".to_string(),
            format!(
                "{} Swap is the overflow space programs spill into when memory fills; without it, a memory spike closes programs instead. The boot also waits for the missing device before giving up. If the swap partition or file was deliberately removed, delete line {} from /etc/fstab. If the swap should exist, recreate it: for a swap file, `sudo fallocate -l 4G /swapfile`, `sudo chmod 600 /swapfile`, `sudo mkswap /swapfile`, `sudo swapon /swapfile`; for a partition, `sudo mkswap` on the partition meant for swap only, since mkswap overwrites what is on it. `lsblk -f` shows the current layout. The clinic does not edit /etc/fstab itself: a wrong edit there can stop the machine from booting.",
                problem.detail, problem.line
            ),
            Severity::Medium,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Boot,
            2.0,
            "startup swap device is missing".to_string(),
        )),
        MountProblemKind::MissingMountPoint => Finding::new(
            format!("fstab-missing-mount-point-{}", problem.line),
            "fstab",
            Family::Boot,
            format!("A startup mount folder does not exist: {}", problem.mount_point),
            format!(
                "{} A filesystem can only mount onto a folder that exists, so at boot this mount fails and whatever expected files at {} finds an empty or missing place instead. Create the folder with `sudo mkdir -p {}`, then test the list with `sudo mount -a`. If the mount itself is no longer wanted, remove line {} from /etc/fstab instead. The clinic does not create system folders or edit /etc/fstab itself: both are one-command jobs that belong to the machine's owner.",
                problem.detail, problem.mount_point, problem.mount_point, problem.line
            ),
            Severity::Medium,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Boot,
            2.0,
            format!("mount folder {} does not exist", problem.mount_point),
        )),
        MountProblemKind::MissingBindSource => Finding::new(
            format!("fstab-missing-bind-source-{}", problem.line),
            "fstab",
            Family::Boot,
            format!(
                "A bind mount's source folder is gone: {}",
                problem.device
            ),
            format!(
                "{} A bind mount makes one folder appear at another path; with the source gone, the mount fails and {} stays empty, which can quietly break whatever reads through it. Recreate the source folder (`sudo mkdir -p {}`) if it should exist, correct the path on line {} if the folder moved, or remove the line if the bind is no longer wanted. Test with `sudo mount -a` after the change. The clinic does not edit /etc/fstab itself: a wrong edit there can stop the machine from booting.",
                problem.detail, problem.mount_point, problem.device, problem.line
            ),
            Severity::Medium,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Boot,
            2.0,
            format!("bind mount source {} does not exist", problem.device),
        )),
        MountProblemKind::DuplicateMountPoint => Finding::new(
            format!("fstab-duplicate-mount-point-{}", problem.line),
            "fstab",
            Family::Boot,
            format!(
                "Two startup mounts claim the same folder: {}",
                problem.mount_point
            ),
            format!(
                "{} systemd turns each line into a mount unit for the same folder, so one line silently wins and the other drive never appears where its line promises. This usually means a drive was replaced and the old line was left behind. Compare both lines against `lsblk -f`, keep the one naming the drive that should live at {}, and delete the other. Test with `sudo mount -a` after editing. The clinic does not edit /etc/fstab itself: a wrong edit there can stop the machine from booting.",
                problem.detail, problem.mount_point
            ),
            Severity::Low,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Boot,
            1.0,
            format!("duplicate startup mount for {}", problem.mount_point),
        )),
        MountProblemKind::UnreadableLine => Finding::new(
            format!("fstab-unreadable-line-{}", problem.line),
            "fstab",
            Family::Boot,
            format!(
                "Line {} of the startup mount list cannot be read",
                problem.line
            ),
            format!(
                "{} A readable line carries six fields: device, mount point, filesystem type, options, and two optional numbers (dump and pass), separated by spaces or tabs. A space inside a path must be written as \\040 or it breaks the fields. Open /etc/fstab at line {}, compare it with a working line, and fix the shape; `sudo mount -a` then proves the list reads cleanly. The clinic does not edit /etc/fstab itself: a wrong edit there can stop the machine from booting.",
                problem.detail, problem.line
            ),
            Severity::Low,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Boot,
            1.0,
            "unreadable line in /etc/fstab".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::mount_table::{classify, FstabEvidence, MountTableEvidence};

    fn summary_with(fstab: &str) -> MountTableSummary {
        let ev = MountTableEvidence {
            container: false,
            fstab: FstabEvidence::Present(fstab.to_string()),
            by_uuid: ["1111-aaaa".to_string()].into_iter().collect(),
            by_partuuid: Default::default(),
            by_label: Default::default(),
            by_partlabel: Default::default(),
            existing_paths: ["/".to_string(), "/mnt/data".to_string()]
                .into_iter()
                .collect(),
            mounted_points: ["/".to_string()].into_iter().collect(),
        };
        classify(&ev)
    }

    fn findings_of(outcome: CheckOutcome) -> Vec<Finding> {
        assert!(
            outcome.skipped.is_none(),
            "unexpected skip: {:?}",
            outcome.skipped
        );
        outcome.findings
    }

    #[test]
    fn sound_list_is_clean() {
        let out = decide(&summary_with("UUID=1111-aaaa / ext4 defaults 0 1\n"));
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_none());
    }

    #[test]
    fn missing_device_is_high_report_only() {
        let f = findings_of(decide(&summary_with(
            "UUID=2222-bbbb /mnt/data ext4 defaults 0 2\n",
        )));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "fstab-missing-device-1");
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].deduction.as_ref().unwrap().points, 4.0);
        assert!(f[0].fix.is_none(), "fstab edits stay human");
        assert!(f[0].explanation.contains("lsblk -f"));
        assert!(f[0].explanation.contains("nofail"));
    }

    #[test]
    fn swap_and_mount_point_are_medium() {
        let f = findings_of(decide(&summary_with(
            "UUID=9999-zzzz none swap sw 0 0\nUUID=1111-aaaa /mnt/gone ext4 defaults 0 2\n",
        )));
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].id, "fstab-missing-swap-1");
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[1].id, "fstab-missing-mount-point-2");
        assert!(f[1].explanation.contains("mkdir -p /mnt/gone"));
    }

    #[test]
    fn duplicate_and_unreadable_are_low() {
        let f = findings_of(decide(&summary_with(
            "UUID=1111-aaaa /mnt/data ext4 defaults 0 2\nUUID=1111-aaaa /mnt/data ext4 defaults 0 2\nbroken line\n",
        )));
        let ids: Vec<&str> = f.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["fstab-duplicate-mount-point-2", "fstab-unreadable-line-3"]
        );
        assert!(f.iter().all(|x| x.severity == Severity::Low));
    }

    #[test]
    fn container_and_missing_fstab_skip() {
        let ev = MountTableEvidence {
            container: true,
            ..MountTableEvidence::default()
        };
        let out = decide(&classify(&ev));
        assert!(out.skipped.unwrap().contains("container"));

        let ev = MountTableEvidence {
            fstab: FstabEvidence::Missing,
            ..MountTableEvidence::default()
        };
        let out = decide(&classify(&ev));
        assert!(out.skipped.unwrap().contains("No /etc/fstab"));
    }
}
