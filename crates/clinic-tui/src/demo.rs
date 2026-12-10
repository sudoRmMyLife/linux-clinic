//! Demo data: a fabricated checkup for screenshots, GIFs, and machines
//! without systemd. Applying fixes in demo mode is simulated: findings
//! disappear and the score climbs, but nothing on disk changes.

use clinic_core::snapshot::PreviousScore;
use clinic_core::{
    Deduction, DistroFamily, DistroInfo, Family, Finding, FixPlan, FixStep, Impact, Report, Safety,
    ScoreCategory, ScoreReport, ScoreTrend, Severity, SkippedCheck,
};

const GB: u64 = 1024 * 1024 * 1024;
const MB: u64 = 1024 * 1024;

/// The demo machine's trash directory. Demo fix previews name this
/// destination, never the real machine's home: demo data is fabricated
/// end to end, so a screenshot or GIF shows only the demo user.
pub fn demo_trash_dir() -> std::path::PathBuf {
    std::path::PathBuf::from("/home/me/.local/share/Trash")
}

/// The demo machine's recorded scores before the demo
/// checkup. The last one matches the change line the demo
/// report carries (51 on 2026-11-27, then 54 now), so the
/// header trend and the change lines tell one story.
pub fn demo_trend() -> ScoreTrend {
    ScoreTrend {
        earlier: vec![18, 34, 29, 51],
        previous: Some(PreviousScore {
            score: 51,
            taken_at_unix: 1_795_795_200,
        }),
    }
}

pub fn demo_report() -> Report {
    let findings = vec![
        Finding::new(
            "disk-pressure-root-filesystem",
            "disk-pressure",
            Family::Disk,
            "Root filesystem is 87% full",
            "412 GB of 475 GB used. Filesystems get slower and more fragile as they \
             fill; past 90% many programs start failing in odd ways. The disk findings \
             below are the fastest way back to breathing room.",
            Severity::Medium,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::DiskPressure,
            10.0,
            "Root filesystem 87% full",
        )),
        Finding::new(
            "journal-size",
            "journal-size",
            Family::Disk,
            "System journal is 4.2 GB",
            "systemd keeps logs of everything your system does. Yours has grown to \
             4.2 GB. Old logs are rarely useful; vacuuming to 500 MB keeps recent \
             history and frees the rest.",
            Severity::Medium,
        )
        .with_impact(Impact::bytes(4 * GB - 500 * MB))
        .with_deduction(Deduction::new(
            ScoreCategory::ReclaimableJunk,
            6.0,
            "Journal is 4.2 GB (cap 500 MB)",
        ))
        .with_fix(
            FixPlan::new(
                "Vacuum journal to 500 MB",
                Safety::Confirm,
                vec![FixStep::Command {
                    program: "journalctl".into(),
                    args: vec!["--vacuum-size=500M".into()],
                    sudo: true,
                    description: "Delete archived journal entries beyond the cap".into(),
                    undo: None,
                }],
            )
            .with_warning("Vacuuming deletes archived logs permanently. Recent logs are kept."),
        ),
        Finding::new(
            "docker-prunable",
            "docker-space",
            Family::Disk,
            "Docker holds 11.2 GB of prunable space",
            "Dangling images account for 6.1 GB and the build cache for 5.1 GB. \
             Pruning removes untagged images and cached build layers; your tagged \
             images, containers and volumes are untouched.",
            Severity::Low,
        )
        .with_impact(Impact::bytes(11 * GB))
        .with_deduction(Deduction::new(
            ScoreCategory::ReclaimableJunk,
            5.0,
            "Docker prunable space 11.2 GB",
        ))
        .with_fix(FixPlan::new(
            "Prune Docker images and build cache",
            Safety::Confirm,
            vec![
                FixStep::Command {
                    program: "docker".into(),
                    args: vec!["image".into(), "prune".into(), "-f".into()],
                    sudo: false,
                    description: "Remove dangling (untagged) images".into(),
                    undo: None,
                },
                FixStep::Command {
                    program: "docker".into(),
                    args: vec!["builder".into(), "prune".into(), "-f".into()],
                    sudo: false,
                    description: "Clear the build cache".into(),
                    undo: None,
                },
            ],
        )),
        Finding::new(
            "artifact-home-me-projects-shop-node-modules",
            "dev-artifacts",
            Family::Disk,
            "node_modules in shop takes 2.8 GB",
            "The project at /home/me/projects/shop has not been touched in 214 days. \
             Its node_modules directory is fully rebuildable (dependencies reinstall \
             on demand), so it is safe to send to the trash. Restore it any time \
             with `clinic undo`.",
            Severity::Low,
        )
        .with_impact(Impact::bytes(28 * GB / 10))
        .with_deduction(Deduction::new(
            ScoreCategory::ReclaimableJunk,
            2.0,
            "Idle node_modules in shop (2.8 GB)",
        ))
        .with_fix(FixPlan::new(
            "Trash node_modules in shop",
            Safety::Safe,
            vec![FixStep::Trash {
                paths: vec!["/home/me/projects/shop/node_modules".into()],
                sudo: false,
                description: "Move node_modules to trash".into(),
            }],
        )),
        Finding::new(
            "artifact-home-me-projects-rusttoy-target",
            "dev-artifacts",
            Family::Disk,
            "target in rust-toy takes 6.4 GB",
            "The project at /home/me/projects/rust-toy has not been touched in 167 \
             days. Its target directory is fully rebuildable with `cargo build`, so \
             it is safe to send to the trash.",
            Severity::Low,
        )
        .with_impact(Impact::bytes(64 * GB / 10))
        .with_deduction(Deduction::new(
            ScoreCategory::ReclaimableJunk,
            3.0,
            "Idle target in rust-toy (6.4 GB)",
        ))
        .with_fix(FixPlan::new(
            "Trash target in rust-toy",
            Safety::Safe,
            vec![FixStep::Trash {
                paths: vec!["/home/me/projects/rust-toy/target".into()],
                sudo: false,
                description: "Move target to trash".into(),
            }],
        )),
        Finding::new(
            "cache-hog-google-chrome",
            "cache-hogs",
            Family::Disk,
            "google-chrome cache is 1.9 GB",
            "The google-chrome cache under ~/.cache has grown to 1.9 GB. Caches \
             rebuild themselves as needed; clearing this one frees the space now \
             and costs at most a slower first launch.",
            Severity::Low,
        )
        .with_impact(Impact::bytes(19 * GB / 10))
        .with_deduction(Deduction::new(
            ScoreCategory::ReclaimableJunk,
            1.1,
            "google-chrome cache 1.9 GB",
        ))
        .with_fix(FixPlan::new(
            "Trash the google-chrome cache",
            Safety::Safe,
            vec![FixStep::Trash {
                paths: vec!["/home/me/.cache/google-chrome".into()],
                sudo: false,
                description: "Move ~/.cache/google-chrome to trash".into(),
            }],
        )),
        Finding::new(
            "boot-blame-NetworkManager-wait-online.service",
            "boot-blame",
            Family::Boot,
            "NetworkManager-wait-online.service adds 8.4s to boot",
            "NetworkManager-wait-online.service is waiting for the network before \
             finishing boot. It is safe to disable if nothing at boot needs the \
             network immediately (true for most desktops). Disabling is fully \
             reversible: `clinic undo` re-enables it.",
            Severity::Medium,
        )
        .with_impact(Impact::seconds(8.4))
        .with_deduction(Deduction::new(
            ScoreCategory::Boot,
            3.4,
            "NetworkManager-wait-online.service adds 8.4s to boot",
        ))
        .with_fix(disable_fix("NetworkManager-wait-online.service")),
        Finding::new(
            "boot-blame-cups.service",
            "boot-blame",
            Family::Boot,
            "cups.service adds 6.1s to boot",
            "cups.service is the printing system. It is safe to disable if you have \
             no printer. Disabling is fully reversible: `clinic undo` re-enables it.",
            Severity::Medium,
        )
        .with_impact(Impact::seconds(6.1))
        .with_deduction(Deduction::new(
            ScoreCategory::Boot,
            2.4,
            "cups.service adds 6.1s to boot",
        ))
        .with_fix(disable_fix("cups.service")),
        Finding::new(
            "boot-blame-ModemManager.service",
            "boot-blame",
            Family::Boot,
            "ModemManager.service adds 3.2s to boot",
            "ModemManager.service is mobile broadband modem support. It is safe to \
             disable if you have no 3G/4G modem (most desktops and laptops).",
            Severity::Low,
        )
        .with_impact(Impact::seconds(3.2))
        .with_deduction(Deduction::new(
            ScoreCategory::Boot,
            1.1,
            "ModemManager.service adds 3.2s to boot",
        ))
        .with_fix(disable_fix("ModemManager.service")),
        Finding::new(
            "boot-total",
            "boot-blame",
            Family::Boot,
            "Boot takes 52.0s",
            "Your system needs 52.0s to finish booting. The slowest units are: \
             NetworkManager-wait-online.service (8.4s), cups.service (6.1s), \
             ModemManager.service (3.2s), systemd-journal-flush.service (2.8s), \
             dev-sda2.device (2.1s).",
            Severity::Medium,
        )
        .with_impact(Impact::seconds(52.0))
        .with_deduction(Deduction::new(ScoreCategory::Boot, 1.1, "Boot takes 52.0s")),
        Finding::new(
            "failed-backup.service",
            "failed-units",
            Family::Services,
            "backup.service has failed",
            "backup.service is in a failed state. Its last log line: \"Failed to \
             mount /mnt/backup: special device /dev/sdb1 does not exist\". Mount \
             failures usually mean a drive in /etc/fstab is missing, renamed, or \
             not unlocked yet. Check the device exists (`lsblk`) and that the \
             fstab entry still matches it.",
            Severity::High,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::FailedServices,
            4.0,
            "backup.service is in a failed state",
        ))
        .with_fix(FixPlan::new(
            "Restart backup.service",
            Safety::Confirm,
            vec![FixStep::Command {
                program: "systemctl".into(),
                args: vec!["restart".into(), "backup.service".into()],
                sudo: true,
                description: "Restart backup.service".into(),
                undo: None,
            }],
        )),
        Finding::new(
            "ssh-perms",
            "ssh-perms",
            Family::Hygiene,
            "2 SSH permission problem(s)",
            "SSH refuses to use keys that other users can read, and for good \
             reason: a readable private key is a copied private key. Found:\n\
             /home/me/.ssh/id_ed25519 is 644, should be 600 (a private key)\n\
             /home/me/.ssh/config is 664, should be 600 (SSH config/authorized_keys)",
            Severity::Medium,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Hygiene,
            4.0,
            "2 SSH files with loose permissions",
        ))
        .with_fix(FixPlan::new(
            "Tighten SSH permissions",
            Safety::Safe,
            vec![
                FixStep::Chmod {
                    path: "/home/me/.ssh/id_ed25519".into(),
                    mode: 0o600,
                    sudo: false,
                    description: "chmod 600 id_ed25519".into(),
                },
                FixStep::Chmod {
                    path: "/home/me/.ssh/config".into(),
                    mode: 0o600,
                    sudo: false,
                    description: "chmod 600 config".into(),
                },
            ],
        )),
        Finding::new(
            "pending-updates",
            "packages",
            Family::Packages,
            "63 package updates pending",
            "Your package database lists 63 updates waiting. The clinic does not \
             update your system for you (that deserves your full attention), but \
             running `sudo pacman -Syu` soon is a good idea.",
            Severity::Medium,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::PackageFreshness,
            5.0,
            "63 pending updates",
        )),
    ];

    let score = ScoreReport::compute(&findings);
    Report {
        schema_version: 1,
        generated_at_unix: 1_796_400_000,
        generated_at: "2026-12-04T18:00:00Z".to_string(),
        distro: DistroInfo {
            id: "arch".into(),
            name: "Arch Linux".into(),
            version_id: String::new(),
            family: DistroFamily::Arch,
            support_end: None,
        },
        score,
        findings,
        skipped: vec![SkippedCheck {
            check_id: "core-dumps".into(),
            reason: "demo data".into(),
        }],
        changes: vec![
            "Health score 51 -> 54 (+3) since 2026-11-27".into(),
            "~.cache grew by 1.2 GB (now 3.4 GB)".into(),
        ],
    }
}

fn disable_fix(unit: &str) -> FixPlan {
    FixPlan::new(
        format!("Disable {}", unit),
        Safety::Confirm,
        vec![FixStep::Command {
            program: "systemctl".into(),
            args: vec!["disable".into(), "--now".into(), unit.into()],
            sudo: true,
            description: format!("Disable and stop {}", unit),
            undo: Some(Box::new(FixStep::Command {
                program: "systemctl".into(),
                args: vec!["enable".into(), "--now".into(), unit.into()],
                sudo: true,
                description: format!("Re-enable {}", unit),
                undo: None,
            })),
        }],
    )
}
