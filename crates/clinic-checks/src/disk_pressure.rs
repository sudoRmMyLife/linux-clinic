//! Disk pressure: filesystem fullness and inode exhaustion.
//!
//! The root and home filesystems always report under their plain
//! names. Every other writable local filesystem from /proc/mounts
//! reports too: a full /var or data drive breaks programs exactly
//! like a full root, and the checkup used to walk past it.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

/// Findings from this check stay readable: the primaries first,
/// then the hottest other filesystems.
const MAX_FINDINGS: usize = 8;
/// Mounts examined beyond the primaries, so a machine with dozens
/// of mounts cannot slow the checkup down.
const MAX_FILESYSTEMS: usize = 24;
/// Tiny tmpfs mounts (secrets, credentials) sit near full by
/// design. Only memory filesystems big enough to matter report.
const TMPFS_MIN_TOTAL: u64 = 256 * 1024 * 1024;
const MOUNTS_CAP: u64 = 1 << 20;

/// Filesystem types that never carry local disk pressure: kernel
/// and runtime plumbing, read-only-by-design images, and network
/// mounts whose fullness is not this machine's to fix.
const SKIPPED_TYPES: &[&str] = &[
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "devpts",
    "devtmpfs",
    "mqueue",
    "hugetlbfs",
    "debugfs",
    "tracefs",
    "securityfs",
    "pstore",
    "bpf",
    "configfs",
    "fusectl",
    "ramfs",
    "squashfs",
    "iso9660",
    "erofs",
    "autofs",
    "binfmt_misc",
    "rpc_pipefs",
    "nsfs",
    "efivarfs",
    "selinuxfs",
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "fuse",
    "fuseblk",
    "9p",
    "ceph",
    "glusterfs",
];

pub struct DiskPressureCheck;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Mount {
    source: String,
    point: PathBuf,
    fstype: String,
}

impl Check for DiskPressureCheck {
    fn id(&self) -> &'static str {
        "disk-pressure"
    }

    fn family(&self) -> Family {
        Family::Disk
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        use std::os::unix::fs::MetadataExt;

        let mut findings = Vec::new();
        let mut primary_devs: Vec<u64> = Vec::new();

        for (label, path) in [
            ("root filesystem", Path::new("/")),
            ("home filesystem", ctx.home.as_path()),
        ] {
            let device = std::fs::metadata(path).map(|m| m.dev()).unwrap_or(0);
            if device != 0 && primary_devs.contains(&device) {
                continue; // same filesystem as before
            }
            primary_devs.push(device);
            let (total, used, pct) = match sys::fs_usage(path) {
                Some(v) => v,
                None => continue,
            };
            // Inode pressure is independent of space pressure: a
            // filesystem can run out of inodes with gigabytes free.
            if let Some((itotal, iused, ipct)) = sys::inode_counts(path) {
                if itotal > 0 && ipct >= 80.0 {
                    findings.push(inode_finding(
                        format!("inode-pressure-{}", label.replace(' ', "-")),
                        label,
                        ipct,
                        Some((itotal, iused)),
                    ));
                }
            }
            if pct >= 70.0 {
                findings.push(byte_finding(
                    format!("disk-pressure-{}", label.replace(' ', "-")),
                    label,
                    pct,
                    used,
                    total,
                    None,
                ));
            }
        }

        // Every other writable local filesystem. A full /var, a
        // data drive out of inodes, a memory-backed /tmp at the
        // brim: same "no space left" pain, same report.
        let mounts = sys::read_capped(Path::new("/proc/mounts"), MOUNTS_CAP)
            .map(|text| select_mounts(&text))
            .unwrap_or_default();
        let extras = plan_extras(&mounts, &primary_devs, &|point| {
            std::fs::metadata(point).map(|m| m.dev()).unwrap_or(0)
        });
        let mut scored: Vec<(f64, Finding)> = Vec::new();
        for mount in extras {
            let (total, used, pct) = match sys::fs_usage(&mount.point) {
                Some(v) => v,
                None => continue,
            };
            let tmpfs = mount.fstype == "tmpfs";
            if tmpfs && total < TMPFS_MIN_TOTAL {
                continue;
            }
            let label = format!("filesystem at {}", mount.point.display());
            let slug = slug_for(&mount.point);
            if let Some((itotal, iused, ipct)) = sys::inode_counts(&mount.point) {
                if itotal > 0 && ipct >= 80.0 {
                    scored.push((
                        ipct,
                        inode_finding(
                            format!("inode-pressure-{slug}"),
                            &label,
                            ipct,
                            Some((itotal, iused)),
                        ),
                    ));
                }
            }
            if pct >= 70.0 {
                scored.push((
                    pct,
                    byte_finding(
                        format!("disk-pressure-{slug}"),
                        &label,
                        pct,
                        used,
                        total,
                        Some((&mount.point, tmpfs)),
                    ),
                ));
            }
        }
        scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        for (_, finding) in scored {
            if findings.len() >= MAX_FINDINGS {
                break;
            }
            findings.push(finding);
        }

        if findings.is_empty() {
            CheckOutcome::clean()
        } else {
            CheckOutcome::findings(findings)
        }
    }
}

/// Writable local mounts from /proc/mounts text, in mount order.
/// Read-only mounts never report: a snap image sits at 100% by
/// design, and a read-only data mount cannot fill further.
/// Container overlay roots stay (the root primary covers them);
/// overlay mounts elsewhere (container layers) are one underlying
/// filesystem seen many times, so they stay out.
fn select_mounts(text: &str) -> Vec<Mount> {
    let mut mounts = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let options: Vec<&str> = fields[3].split(',').collect();
        if !options.contains(&"rw") {
            continue;
        }
        let fstype = fields[2];
        if SKIPPED_TYPES.contains(&fstype) {
            continue;
        }
        let point = PathBuf::from(unescape_mount_field(fields[1]));
        if fstype == "overlay" && point != Path::new("/") {
            continue;
        }
        mounts.push(Mount {
            source: fields[0].to_string(),
            point,
            fstype: fstype.to_string(),
        });
    }
    // Mounts stack: when one point appears twice, the later mount
    // covers the earlier one and is the filesystem programs see.
    // Keep only the top mount per point.
    let mut seen_points: HashSet<PathBuf> = HashSet::new();
    let mut top: Vec<Mount> = Vec::new();
    for mount in mounts.into_iter().rev() {
        if seen_points.insert(mount.point.clone()) {
            top.push(mount);
        }
    }
    top.reverse();
    top
}

/// The mounts worth examining beyond the primaries, deduplicated
/// so one filesystem reports once however many ways it is mounted:
/// bind mounts share a device, btrfs subvolumes share a source
/// device while their mount points stat as different devices.
fn plan_extras(
    mounts: &[Mount],
    primary_devs: &[u64],
    dev_of: &dyn Fn(&Path) -> u64,
) -> Vec<Mount> {
    let mut seen_devs: HashSet<u64> = primary_devs.iter().copied().filter(|d| *d != 0).collect();
    let mut seen_sources: HashSet<&str> = HashSet::new();
    // First pass: sources already covered by a primary, so a
    // subvolume mount listed before its root mount still dedupes.
    for mount in mounts {
        let dev = dev_of(&mount.point);
        if dev != 0 && seen_devs.contains(&dev) {
            seen_sources.insert(mount.source.as_str());
        }
    }
    let mut extras = Vec::new();
    for mount in mounts {
        if extras.len() >= MAX_FILESYSTEMS {
            break;
        }
        let dev = dev_of(&mount.point);
        if dev == 0 {
            continue; // mount point gone or unreadable
        }
        let device_source = mount.source.starts_with("/dev/");
        if seen_devs.contains(&dev)
            || (device_source && seen_sources.contains(mount.source.as_str()))
        {
            seen_devs.insert(dev);
            seen_sources.insert(mount.source.as_str());
            continue;
        }
        seen_devs.insert(dev);
        seen_sources.insert(mount.source.as_str());
        extras.push(mount.clone());
    }
    extras
}

/// Finding-id slug for a mount point: "/var/log" becomes
/// "var-log". Ids never carry a raw path.
fn slug_for(point: &Path) -> String {
    let slug: String = point
        .to_string_lossy()
        .trim_start_matches('/')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let slug = slug.trim_matches('-');
    if slug.is_empty() {
        "root".to_string()
    } else {
        slug.to_string()
    }
}

/// Thousands-grouped count for inode figures: 1234567 reads as
/// "1,234,567".
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn byte_finding(
    id: String,
    label: &str,
    pct: f64,
    used: u64,
    total: u64,
    extra: Option<(&Path, bool)>,
) -> Finding {
    let severity = if pct >= 95.0 {
        Severity::Critical
    } else if pct >= 90.0 {
        Severity::High
    } else if pct >= 85.0 {
        Severity::Medium
    } else {
        Severity::Low
    };
    let (middle, guidance) = match extra {
        Some((point, tmpfs)) => {
            let middle = if tmpfs {
                "This filesystem lives in memory (tmpfs), so its files compete \
                 with programs for RAM, and a full one fails writes the same \
                 way a full disk does."
            } else {
                "Filesystems get slower and more fragile as they fill; past \
                 90% many programs start failing in odd ways."
            };
            let guidance = format!(
                "Freeing space on this filesystem is the fix: the biggest folders \
                 here are the place to start, and `clinic space {}` shows where \
                 the bytes went.",
                point.display()
            );
            (middle, guidance)
        }
        None => (
            "Filesystems get slower and more fragile as they fill; past 90% \
             many programs start failing in odd ways.",
            "The disk findings in this report (journal, caches, artifacts, \
             Docker) are the fastest way back to breathing room."
                .to_string(),
        ),
    };
    Finding::new(
        id,
        "disk-pressure",
        Family::Disk,
        format!("{} is {:.0}% full", label, pct),
        format!(
            "{} of {} used. {} {}",
            sys::human_bytes(used),
            sys::human_bytes(total),
            middle,
            guidance
        ),
        severity,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::DiskPressure,
        points_for_pct(pct),
        format!("{} {:.0}% full", label, pct),
    ))
}

fn inode_finding(id: String, label: &str, ipct: f64, counts: Option<(u64, u64)>) -> Finding {
    let counts_sentence = match counts {
        Some((total, used)) => format!(
            " {} of {} file slots are used.",
            grouped(used),
            grouped(total)
        ),
        None => String::new(),
    };
    Finding::new(
        id,
        "disk-pressure",
        Family::Disk,
        format!("{} inodes are {:.0}% used", label, ipct),
        format!(
            "Inodes are the filesystem's file slots. Running out of inodes \
             means \"no space left\" errors even with gigabytes free.{} The \
             usual culprit is millions of tiny files (caches, node_modules, \
             mail spools). `clinic space` shows the biggest places by size; \
             the junk findings in this report clean several of the usual \
             inode hogs with previews.",
            counts_sentence
        ),
        if ipct >= 95.0 {
            Severity::High
        } else {
            Severity::Medium
        },
    )
    .with_deduction(Deduction::new(
        ScoreCategory::DiskPressure,
        if ipct >= 95.0 { 8.0 } else { 4.0 },
        format!("{} inodes {:.0}% used", label, ipct),
    ))
}

fn points_for_pct(pct: f64) -> f32 {
    if pct >= 95.0 {
        20.0
    } else if pct >= 90.0 {
        15.0
    } else if pct >= 85.0 {
        10.0
    } else if pct >= 80.0 {
        6.0
    } else if pct >= 75.0 {
        3.0
    } else {
        1.0
    }
}

/// /proc/mounts escapes spaces, tabs, newlines, and backslashes in
/// path fields as octal (\040 and friends).
fn unescape_mount_field(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let octal = &field[i + 1..i + 4];
            if let Ok(value) = u8::from_str_radix(octal, 8) {
                out.push(value);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn points_scale() {
        assert_eq!(points_for_pct(96.0), 20.0);
        assert_eq!(points_for_pct(91.0), 15.0);
        assert_eq!(points_for_pct(86.0), 10.0);
        assert_eq!(points_for_pct(81.0), 6.0);
        assert_eq!(points_for_pct(76.0), 3.0);
        assert_eq!(points_for_pct(71.0), 1.0);
    }

    const MOUNTS: &str = "\
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
/dev/nvme0n1p2 / btrfs rw,relatime,subvol=/@ 0 0
/dev/nvme0n1p2 /home btrfs rw,relatime,subvol=/@home 0 0
/dev/nvme0n1p2 /var/log btrfs rw,relatime,subvol=/@log 0 0
/dev/sda1 /data ext4 rw,relatime 0 0
/dev/sdb1 /backup ext4 ro,relatime 0 0
/dev/loop0 /snap/core squashfs ro,nodev,relatime 0 0
server:/share /mnt/share nfs4 rw,relatime 0 0
overlay /var/lib/docker/overlay2/abc/merged overlay rw,relatime 0 0
tmpfs /run/user/1000 tmpfs rw,nosuid,nodev,relatime,size=1638400k 0 0
/dev/sdc1 /mnt/my\\040disk ext4 rw,relatime 0 0
";

    #[test]
    fn selection_keeps_writable_local_mounts_only() {
        let mounts = select_mounts(MOUNTS);
        let points: Vec<String> = mounts
            .iter()
            .map(|m| m.point.display().to_string())
            .collect();
        assert_eq!(
            points,
            [
                "/",
                "/home",
                "/var/log",
                "/data",
                "/run/user/1000",
                "/mnt/my disk"
            ]
        );
    }

    #[test]
    fn selection_keeps_the_top_of_a_stacked_mount_point() {
        // A btrfs mount over a tmpfs mount on the same point: the
        // btrfs is the filesystem programs see, so it is the one
        // that must report (and must not be called memory-backed).
        let mounts = select_mounts(
            "tmpfs /data tmpfs rw,nosuid,nodev 0 0\n\
             /dev/mapper/rv /data btrfs rw,noatime,subvol=/data 0 0\n",
        );
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].fstype, "btrfs");
        assert_eq!(mounts[0].source, "/dev/mapper/rv");
    }

    #[test]
    fn selection_keeps_container_overlay_root() {
        let mounts = select_mounts("overlay / overlay rw,relatime 0 0\n");
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].point, Path::new("/"));
    }

    #[test]
    fn extras_dedupe_subvolumes_and_binds() {
        let mounts = select_mounts(MOUNTS);
        // Primaries: / (dev 10) and /home (dev 11, a btrfs
        // subvolume with its own device number). /var/log shares
        // the source device, so it is the same filesystem.
        let dev_of = |point: &Path| match point.to_str() {
            Some("/") => 10,
            Some("/home") => 11,
            Some("/var/log") => 12,
            Some("/data") => 20,
            Some("/run/user/1000") => 30,
            Some("/mnt/my disk") => 40,
            _ => 0,
        };
        let extras = plan_extras(&mounts, &[10, 11], &dev_of);
        let points: Vec<String> = extras
            .iter()
            .map(|m| m.point.display().to_string())
            .collect();
        assert_eq!(points, ["/data", "/run/user/1000", "/mnt/my disk"]);
    }

    #[test]
    fn extras_skip_unstatable_mount_points() {
        let mounts = select_mounts(MOUNTS);
        let extras = plan_extras(&mounts, &[10], &|_| 0);
        assert!(extras.is_empty());
    }

    #[test]
    fn slugs_are_id_safe() {
        assert_eq!(slug_for(Path::new("/var/log")), "var-log");
        assert_eq!(slug_for(Path::new("/mnt/my disk")), "mnt-my-disk");
        assert_eq!(slug_for(Path::new("/")), "root");
        assert_eq!(slug_for(Path::new("/Data")), "data");
    }

    #[test]
    fn counts_group_by_thousands() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1000), "1,000");
        assert_eq!(grouped(1234567), "1,234,567");
    }

    #[test]
    fn inode_finding_names_the_counts() {
        let finding = inode_finding(
            "inode-pressure-var".to_string(),
            "filesystem at /var",
            96.0,
            Some((1_000_000, 960_000)),
        );
        assert_eq!(finding.id, "inode-pressure-var");
        assert!(finding
            .explanation
            .contains("960,000 of 1,000,000 file slots"));
        assert_eq!(finding.severity, Severity::High);
    }

    #[test]
    fn extra_byte_finding_points_at_space() {
        let finding = byte_finding(
            "disk-pressure-data".to_string(),
            "filesystem at /data",
            93.0,
            93,
            100,
            Some((Path::new("/data"), false)),
        );
        assert!(finding.explanation.contains("clinic space /data"));
        assert_eq!(finding.severity, Severity::High);
    }

    #[test]
    fn tmpfs_finding_says_it_lives_in_memory() {
        let finding = byte_finding(
            "disk-pressure-tmp".to_string(),
            "filesystem at /tmp",
            97.0,
            97,
            100,
            Some((Path::new("/tmp"), true)),
        );
        assert!(finding.explanation.contains("lives in memory (tmpfs)"));
        assert_eq!(finding.severity, Severity::Critical);
    }

    #[test]
    fn primary_byte_finding_keeps_legacy_guidance() {
        let finding = byte_finding(
            "disk-pressure-root-filesystem".to_string(),
            "root filesystem",
            72.0,
            72,
            100,
            None,
        );
        assert!(finding.explanation.contains("journal, caches, artifacts"));
        assert_eq!(finding.severity, Severity::Low);
    }
}
