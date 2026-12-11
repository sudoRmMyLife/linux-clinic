//! Filesystem error records: whether a filesystem itself has
//! recorded errors that no repair has cleared.
//!
//! The drive health check judges the drive's own report, and
//! the RAID check judges array redundancy, but nothing read
//! the error records filesystems keep about themselves. When
//! the ext4 driver finds corruption or cannot complete IO on
//! filesystem structures, it records the error in the
//! filesystem's own superblock: a count, with the first and
//! most recent times. That record stays until a repair with
//! e2fsck clears it, so a nonzero count means errors the
//! kernel found and no repair has answered yet. The machine
//! keeps running, often with the filesystem quietly
//! remounted read-only or carrying on past damage, and it
//! scored clean.
//!
//! btrfs keeps a running record per device instead: failed
//! writes, reads, and flushes, blocks whose checksum did not
//! match (corruption), and blocks from the wrong generation.
//! The counters persist on the device and do not clear
//! themselves, so the finding says plainly that they are a
//! running record, and names the reset that clears them
//! after a clean scrub so new errors stand out. A device the
//! filesystem lists as missing is judged too: the filesystem
//! is mounted without one of its devices, so its redundancy
//! is thinner than the owner set up, or data on the missing
//! device is unavailable.
//!
//! Evidence comes from the kernel's own files under /sys/fs:
//! `ext4/<device>/errors_count` with its first and last
//! error times, and `btrfs/<uuid>/devinfo/<devid>/error_stats`
//! with the `missing` marker beside it. Filesystem names in
//! findings come from the mount table: an ext4 device is
//! matched to its mount point by device name, and a btrfs
//! filesystem by the device names it lists. A filesystem
//! whose record cannot be read is named as not judged
//! rather than counted clean. Report only: an ext4 repair
//! runs unmounted and can ask questions or discard damaged
//! files, and a btrfs scrub is a long, IO-heavy job whose
//! timing belongs to the owner, so the findings print the
//! exact route and the clinic changes nothing. Containers
//! skip because /sys/fs there can show the host machine's
//! filesystems.

use std::collections::HashSet;
use std::path::Path;

use clinic_core::firewall::in_container;
use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct FsErrorsCheck;

/// At most this many ext4 filesystems are examined, so a
/// machine with many mounts stays fast. Filesystems past
/// the cap are named as not judged rather than counted
/// clean.
const MAX_EXT4: usize = 32;

/// At most this many btrfs filesystems, and this many
/// devices per filesystem, are examined.
const MAX_BTRFS_FS: usize = 16;
const MAX_BTRFS_DEVICES: usize = 32;

/// At most this many filesystems or devices get their own
/// finding; further faulty ones share one summary finding.
const MAX_FINDINGS: usize = 5;

/// An ext4 error record this recent counts as fresh damage
/// rather than an old, possibly settled record.
const RECENT_SECONDS: u64 = 30 * 24 * 60 * 60;

#[derive(Clone)]
struct Ext4Fs {
    device: String,
    errors: Option<u64>,
    first_error: Option<u64>,
    last_error: Option<u64>,
}

#[derive(Clone, Default)]
struct BtrfsStats {
    write: u64,
    read: u64,
    flush: u64,
    corruption: u64,
    generation: u64,
}

impl BtrfsStats {
    fn io_errors(&self) -> u64 {
        self.write + self.read + self.flush
    }

    fn corruption_errors(&self) -> u64 {
        self.corruption + self.generation
    }
}

#[derive(Clone)]
struct BtrfsDevice {
    devid: String,
    missing: bool,
    stats: Option<BtrfsStats>,
}

#[derive(Clone)]
struct BtrfsFs {
    label: Option<String>,
    devices: Vec<String>,
    members: Vec<BtrfsDevice>,
}

#[derive(Clone)]
struct MountInfo {
    device: String,
    mount_point: String,
    fstype: String,
    read_only: bool,
}

enum Fault {
    Ext4 {
        fs: Ext4Fs,
        mount: Option<MountInfo>,
        high: bool,
    },
    BtrfsMissing {
        fs: BtrfsFs,
        member: BtrfsDevice,
        mounts: Vec<MountInfo>,
    },
    BtrfsCorruption {
        fs: BtrfsFs,
        member: BtrfsDevice,
        mounts: Vec<MountInfo>,
    },
    BtrfsIo {
        fs: BtrfsFs,
        member: BtrfsDevice,
        mounts: Vec<MountInfo>,
    },
}

impl Fault {
    fn severity_rank(&self) -> u8 {
        match self {
            Fault::BtrfsMissing { .. } => 4,
            Fault::Ext4 { high: true, .. } | Fault::BtrfsCorruption { .. } => 3,
            Fault::Ext4 { high: false, .. } | Fault::BtrfsIo { .. } => 2,
        }
    }

    fn sort_key(&self) -> String {
        match self {
            Fault::Ext4 { fs, .. } => fs.device.clone(),
            Fault::BtrfsMissing { fs, member, .. }
            | Fault::BtrfsCorruption { fs, member, .. }
            | Fault::BtrfsIo { fs, member, .. } => {
                format!("{}-{}", btrfs_fs_key(fs), member.devid)
            }
        }
    }
}

impl Check for FsErrorsCheck {
    fn id(&self) -> &'static str {
        "fs-errors"
    }

    fn family(&self) -> Family {
        Family::Disk
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let mounts_text = sys::read_capped(Path::new("/proc/mounts"), 1024 * 1024);
        let mounts = mounts_text.as_deref().map(parse_mounts).unwrap_or_default();
        self.run_with(
            &read_ext4(),
            &read_btrfs(),
            &mounts,
            in_container(),
            sys::now_unix(),
        )
    }
}

impl FsErrorsCheck {
    fn run_with(
        &self,
        ext4: &[Ext4Fs],
        btrfs: &[BtrfsFs],
        mounts: &[MountInfo],
        container: bool,
        now: u64,
    ) -> CheckOutcome {
        if container {
            return CheckOutcome::skipped(
                "running in a container; /sys/fs there can show the host \
                 machine's filesystems, so filesystem error records were \
                 not judged",
            );
        }
        if ext4.is_empty() && btrfs.is_empty() {
            return CheckOutcome::skipped(
                "no ext4 or btrfs filesystems found on this machine, so \
                 filesystem error records were not judged",
            );
        }

        let mut faults: Vec<Fault> = Vec::new();
        let mut unjudged: Vec<String> = Vec::new();
        let mut judged = 0usize;

        for fs in ext4.iter().take(MAX_EXT4) {
            match fs.errors {
                None => unjudged.push(ext4_display(fs, mounts)),
                Some(0) => judged += 1,
                Some(count) => {
                    judged += 1;
                    let recent = fs
                        .last_error
                        .is_some_and(|t| t <= now && now - t <= RECENT_SECONDS);
                    faults.push(Fault::Ext4 {
                        fs: fs.clone(),
                        mount: ext4_mount(fs, mounts),
                        high: count >= 5 || recent,
                    });
                }
            }
        }
        for fs in ext4.iter().skip(MAX_EXT4) {
            unjudged.push(ext4_display(fs, mounts));
        }

        for fs in btrfs.iter().take(MAX_BTRFS_FS) {
            let fs_mounts = btrfs_mounts(fs, mounts);
            for member in fs.members.iter().take(MAX_BTRFS_DEVICES) {
                if member.missing {
                    judged += 1;
                    faults.push(Fault::BtrfsMissing {
                        fs: fs.clone(),
                        member: member.clone(),
                        mounts: fs_mounts.clone(),
                    });
                    continue;
                }
                match &member.stats {
                    None => unjudged.push(btrfs_device_display(fs, member, &fs_mounts)),
                    Some(stats) if stats.corruption_errors() > 0 => {
                        judged += 1;
                        faults.push(Fault::BtrfsCorruption {
                            fs: fs.clone(),
                            member: member.clone(),
                            mounts: fs_mounts.clone(),
                        });
                    }
                    Some(stats) if stats.io_errors() > 0 => {
                        judged += 1;
                        faults.push(Fault::BtrfsIo {
                            fs: fs.clone(),
                            member: member.clone(),
                            mounts: fs_mounts.clone(),
                        });
                    }
                    Some(_) => judged += 1,
                }
            }
            for member in fs.members.iter().skip(MAX_BTRFS_DEVICES) {
                unjudged.push(btrfs_device_display(fs, member, &fs_mounts));
            }
            if fs.members.is_empty() {
                unjudged.push(btrfs_fs_display(fs, &fs_mounts));
            }
        }
        for fs in btrfs.iter().skip(MAX_BTRFS_FS) {
            unjudged.push(btrfs_fs_display(fs, &btrfs_mounts(fs, mounts)));
        }

        if faults.is_empty() {
            if unjudged.is_empty() {
                return CheckOutcome::clean();
            }
            let names = unjudged.join(", ");
            let reason = if judged == 0 {
                format!(
                    "filesystems are present ({}) but their error records \
                     could not be read, so their health was not judged",
                    names
                )
            } else {
                format!(
                    "{} filesystem(s) could not be judged ({}), so their \
                     error records were not judged",
                    unjudged.len(),
                    names
                )
            };
            return CheckOutcome::skipped(reason);
        }

        faults.sort_by(|a, b| {
            b.severity_rank()
                .cmp(&a.severity_rank())
                .then_with(|| a.sort_key().cmp(&b.sort_key()))
        });

        let mut used_ids: HashSet<String> = HashSet::new();
        let mut findings: Vec<Finding> = faults
            .iter()
            .take(MAX_FINDINGS)
            .map(|fault| fault_finding(fault, &mut used_ids))
            .collect();
        if faults.len() > MAX_FINDINGS {
            findings.push(overflow_finding(&faults[MAX_FINDINGS..]));
        }
        if !unjudged.is_empty() {
            if let Some(first) = findings.first_mut() {
                first.explanation.push_str(&format!(
                    "\nNot judged: these filesystems' error records could \
                     not be read here, so their health was not judged: {}",
                    unjudged.join(", ")
                ));
            }
        }
        CheckOutcome::findings(findings)
    }
}

fn fault_finding(fault: &Fault, used_ids: &mut HashSet<String>) -> Finding {
    match fault {
        Fault::Ext4 { fs, mount, high } => ext4_finding(fs, mount.as_ref(), *high, used_ids),
        Fault::BtrfsMissing { fs, member, mounts } => {
            btrfs_missing_finding(fs, member, mounts, used_ids)
        }
        Fault::BtrfsCorruption { fs, member, mounts } => {
            btrfs_corruption_finding(fs, member, mounts, used_ids)
        }
        Fault::BtrfsIo { fs, member, mounts } => btrfs_io_finding(fs, member, mounts, used_ids),
    }
}

fn ext4_finding(
    fs: &Ext4Fs,
    mount: Option<&MountInfo>,
    high: bool,
    used_ids: &mut HashSet<String>,
) -> Finding {
    let count = fs.errors.unwrap_or(0);
    let device = device_display(&fs.device);
    let subject = ext4_subject(fs, mount);
    let id = unique_id(&format!("fs-errors-ext4-{}", slug(&fs.device)), used_ids);

    let dates_note = match (fs.first_error, fs.last_error) {
        (Some(first), Some(last)) if first != last => format!(
            " The first error was recorded on {} and the most recent on {}.",
            sys::format_date(first),
            sys::format_date(last)
        ),
        (_, Some(last)) => format!(
            " The most recent error was recorded on {}.",
            sys::format_date(last)
        ),
        (Some(first), None) => format!(
            " The first error was recorded on {}.",
            sys::format_date(first)
        ),
        (None, None) => String::new(),
    };
    let read_only_note = match mount {
        Some(m) if m.read_only => " The filesystem is mounted read-only now; that can be the \
             kernel protecting it after an error, or a deliberate \
             read-only mount."
            .to_string(),
        _ => String::new(),
    };
    let repair_route = if path_safe_name(&fs.device) {
        format!(
            "look at what the kernel recorded with `sudo journalctl -k | \
             grep -i \"EXT4-fs error\"`, check the drive's own health with \
             `sudo smartctl -H -A {device}`, and then repair the \
             filesystem while it is unmounted: a read-only scan that \
             changes nothing is `sudo e2fsck -fn {device}`, and the \
             repair itself is `sudo e2fsck -f {device}`. For the system \
             filesystem, run the repair from a recovery boot or a live \
             USB, because the root filesystem cannot be unmounted while \
             the machine runs from it",
            device = device
        )
    } else {
        "look at what the kernel recorded with `sudo journalctl -k | \
         grep -i \"EXT4-fs error\"`, check the drive's own health with \
         `sudo smartctl -H -A` on its device, and then repair the \
         filesystem while it is unmounted: a read-only scan that \
         changes nothing is `sudo e2fsck -fn` on the device, and the \
         repair itself is `sudo e2fsck -f`. For the system filesystem, \
         run the repair from a recovery boot or a live USB, because \
         the root filesystem cannot be unmounted while the machine \
         runs from it"
            .to_string()
    };
    let explanation = format!(
        "{subject} has recorded {count} filesystem error{plural} since \
         its last repair. When the ext4 driver finds corruption or \
         cannot read or write filesystem structures, it writes the \
         error into the filesystem itself, with the time it happened; \
         the record stays until a repair with e2fsck clears it. A \
         nonzero count therefore means the kernel found damage or \
         failing IO that no repair has answered yet, and carrying on \
         past it risks losing more data.{dates_note}{read_only_note} \
         Back up anything important on this filesystem first. Then \
         {repair_route}. The clinic does not run the repair itself, \
         because it must happen unmounted and can ask questions or \
         discard damaged files, which is the owner's call.",
        subject = subject,
        count = count,
        plural = if count == 1 { "" } else { "s" },
        dates_note = dates_note,
        read_only_note = read_only_note,
        repair_route = repair_route,
    );
    let (severity, points) = if high {
        (Severity::High, 5.0)
    } else {
        (Severity::Medium, 3.0)
    };
    Finding::new(
        id,
        "fs-errors",
        Family::Disk,
        format!(
            "{} recorded {} error{} since its last repair",
            ext4_title_subject(fs, mount),
            count,
            if count == 1 { "" } else { "s" }
        ),
        explanation,
        severity,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::DiskPressure,
        points,
        format!(
            "ext4 filesystem on {} recorded {} errors since its last repair",
            device, count
        ),
    ))
}

fn btrfs_missing_finding(
    fs: &BtrfsFs,
    member: &BtrfsDevice,
    mounts: &[MountInfo],
    used_ids: &mut HashSet<String>,
) -> Finding {
    let id = unique_id(
        &format!(
            "fs-errors-btrfs-{}-{}",
            slug(&btrfs_fs_key(fs)),
            slug(&member.devid)
        ),
        used_ids,
    );
    let subject = btrfs_subject(fs, mounts);
    let device = btrfs_device_phrase(member);
    let mount_arg = btrfs_mount_arg(mounts);
    let stats_note = match &member.stats {
        Some(stats) if stats.corruption_errors() > 0 || stats.io_errors() > 0 => format!(
            " Its error counters also record {}.",
            btrfs_counter_phrase(stats)
        ),
        _ => String::new(),
    };
    let explanation = format!(
        "{subject} is mounted without {device}: the filesystem lists \
         that device as missing. A btrfs filesystem spreads data \
         across its devices, often with copies on more than one, so \
         a missing device means the redundancy the owner set up is \
         thinner than it should be, and data that lived only on \
         that device is unavailable until it returns. The machine \
         keeps running, which is the point of the design, but it \
         is running with less protection than it had.{stats_note} \
         Back up anything important on this filesystem first. Then \
         look at the filesystem with `sudo btrfs filesystem show \
         {mount_arg}` and check whether the device is present at \
         all with `lsblk` (a loose cable or a drive that stopped \
         answering is the usual cause). If the device comes back, \
         run `sudo btrfs scrub start {mount_arg}` and watch \
         `sudo btrfs scrub status {mount_arg}`. If the device is \
         gone for good, fit a replacement and move the filesystem \
         onto it with `sudo btrfs replace start {devid} <new \
         device> {mount_arg}`. The clinic does not repair this \
         itself, because the fix involves hardware and the owner \
         runs those commands.",
        subject = subject,
        device = device,
        stats_note = stats_note,
        mount_arg = mount_arg,
        devid = devid_display(member),
    );
    Finding::new(
        id,
        "fs-errors",
        Family::Disk,
        format!("{} is missing a device", btrfs_title_subject(fs, mounts)),
        explanation,
        Severity::High,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::DiskPressure,
        6.0,
        format!(
            "btrfs filesystem {} is missing {}",
            btrfs_fs_key(fs),
            device
        ),
    ))
}

fn btrfs_corruption_finding(
    fs: &BtrfsFs,
    member: &BtrfsDevice,
    mounts: &[MountInfo],
    used_ids: &mut HashSet<String>,
) -> Finding {
    let id = unique_id(
        &format!(
            "fs-errors-btrfs-{}-{}",
            slug(&btrfs_fs_key(fs)),
            slug(&member.devid)
        ),
        used_ids,
    );
    let stats = member.stats.clone().unwrap_or_default();
    let subject = btrfs_subject(fs, mounts);
    let device = btrfs_device_phrase(member);
    let mount_arg = btrfs_mount_arg(mounts);
    let explanation = format!(
        "{device} of {subject} has recorded {counters}. A corruption error \
         means a block read back did not match its checksum, or a \
         metadata block was damaged: the data on the device is not \
         what was written, whether from silent corruption, a \
         failing device, or a bad cable or controller. Where the \
         filesystem keeps a second copy, a scrub can repair the \
         bad block from the good one; where it does not, the data \
         in those blocks is lost. The counters are a running \
         record kept on the device and do not clear themselves, \
         so they can include damage an earlier scrub already \
         repaired. Back up anything important on this filesystem \
         first. Then read the counters with `sudo btrfs device \
         stats {mount_arg}`, check the device's own health with \
         `sudo smartctl -H -A` on its device, and verify every \
         block with `sudo btrfs scrub start {mount_arg}`, watching \
         `sudo btrfs scrub status {mount_arg}`. After a scrub that \
         finishes clean, `sudo btrfs device stats --reset \
         {mount_arg}` clears the counters so new errors stand out. \
         The clinic does not run the scrub itself, because it is \
         a long, IO-heavy job whose timing belongs to the owner.",
        device = capitalize_first(&device),
        subject = subject,
        counters = btrfs_counter_phrase(&stats),
        mount_arg = mount_arg,
    );
    Finding::new(
        id,
        "fs-errors",
        Family::Disk,
        format!(
            "{} recorded corrupted blocks on {}",
            btrfs_title_subject(fs, mounts),
            device
        ),
        explanation,
        Severity::High,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::DiskPressure,
        5.0,
        format!(
            "btrfs {} of {} recorded {}",
            device,
            btrfs_fs_key(fs),
            btrfs_counter_phrase(&stats)
        ),
    ))
}

fn btrfs_io_finding(
    fs: &BtrfsFs,
    member: &BtrfsDevice,
    mounts: &[MountInfo],
    used_ids: &mut HashSet<String>,
) -> Finding {
    let id = unique_id(
        &format!(
            "fs-errors-btrfs-{}-{}",
            slug(&btrfs_fs_key(fs)),
            slug(&member.devid)
        ),
        used_ids,
    );
    let stats = member.stats.clone().unwrap_or_default();
    let subject = btrfs_subject(fs, mounts);
    let device = btrfs_device_phrase(member);
    let mount_arg = btrfs_mount_arg(mounts);
    let explanation = format!(
        "{device} of {subject} has recorded {counters}. Those counters \
         count operations the device did not complete: writes, \
         reads, or flushes the layers below the filesystem could \
         not satisfy. A device that starts failing operations is \
         usually a drive on its way out, a loose cable, or a \
         controller problem, and flush failures matter most, \
         because flushing is how the filesystem guarantees that \
         what it wrote survives a crash. Redundant copies may \
         have covered the data so far, but the device itself is \
         struggling. The counters are a running record kept on \
         the device and do not clear themselves. Back up \
         anything important on this filesystem first. Then read \
         the counters with `sudo btrfs device stats {mount_arg}`, \
         check the device's own health with `sudo smartctl -H \
         -A` on its device, and verify every block with `sudo \
         btrfs scrub start {mount_arg}`, watching `sudo btrfs \
         scrub status {mount_arg}`. If the errors keep growing, \
         replace the device. After a scrub that finishes clean, \
         `sudo btrfs device stats --reset {mount_arg}` clears \
         the counters so new errors stand out. The clinic does \
         not run the scrub itself, because it is a long, \
         IO-heavy job whose timing belongs to the owner.",
        device = capitalize_first(&device),
        subject = subject,
        counters = btrfs_counter_phrase(&stats),
        mount_arg = mount_arg,
    );
    Finding::new(
        id,
        "fs-errors",
        Family::Disk,
        format!(
            "{} recorded failed device operations on {}",
            btrfs_title_subject(fs, mounts),
            device
        ),
        explanation,
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::DiskPressure,
        3.0,
        format!(
            "btrfs {} of {} recorded {}",
            device,
            btrfs_fs_key(fs),
            btrfs_counter_phrase(&stats)
        ),
    ))
}

fn overflow_finding(rest: &[Fault]) -> Finding {
    let names: Vec<String> = rest.iter().take(10).map(fault_short_name).collect();
    let mut listing = names.join(", ");
    if rest.len() > names.len() {
        listing.push_str(&format!(", and {} more", rest.len() - names.len()));
    }
    Finding::new(
        "fs-errors-more",
        "fs-errors",
        Family::Disk,
        format!("{} more filesystems recorded errors", rest.len()),
        format!(
            "Beyond the filesystems above, {} more filesystems or \
             devices recorded errors or are missing a device: {}. \
             Back up anything important on them first, then work \
             through the same route as the findings above: for \
             ext4, read the kernel record and repair unmounted \
             with e2fsck; for btrfs, read `sudo btrfs device stats` \
             and run a scrub. The findings above cover the first \
             {}.",
            rest.len(),
            listing,
            MAX_FINDINGS
        ),
        Severity::Low,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::DiskPressure,
        1.0,
        format!("{} more filesystems recorded errors", rest.len()),
    ))
}

fn fault_short_name(fault: &Fault) -> String {
    match fault {
        Fault::Ext4 { fs, mount, .. } => {
            ext4_display(fs, &mount.clone().into_iter().collect::<Vec<_>>())
        }
        Fault::BtrfsMissing { fs, member, mounts }
        | Fault::BtrfsCorruption { fs, member, mounts }
        | Fault::BtrfsIo { fs, member, mounts } => btrfs_device_display(fs, member, mounts),
    }
}

/// The mount an ext4 filesystem is mounted at, matched by
/// device name. Bind mounts share a device; the root mount
/// wins, then the shortest path.
fn ext4_mount(fs: &Ext4Fs, mounts: &[MountInfo]) -> Option<MountInfo> {
    let mut matched: Vec<&MountInfo> = mounts
        .iter()
        .filter(|m| m.device == fs.device && matches!(m.fstype.as_str(), "ext4" | "ext3" | "ext2"))
        .collect();
    matched.sort_by(|a, b| {
        (a.mount_point != "/")
            .cmp(&(b.mount_point != "/"))
            .then_with(|| a.mount_point.len().cmp(&b.mount_point.len()))
            .then_with(|| a.mount_point.cmp(&b.mount_point))
    });
    matched.first().map(|m| (*m).clone())
}

/// The mounts of a btrfs filesystem, matched through the
/// device names the filesystem lists.
fn btrfs_mounts(fs: &BtrfsFs, mounts: &[MountInfo]) -> Vec<MountInfo> {
    let mut matched: Vec<MountInfo> = mounts
        .iter()
        .filter(|m| m.fstype == "btrfs" && fs.devices.iter().any(|d| d == &m.device))
        .cloned()
        .collect();
    matched.sort_by(|a, b| {
        (a.mount_point != "/")
            .cmp(&(b.mount_point != "/"))
            .then_with(|| a.mount_point.len().cmp(&b.mount_point.len()))
            .then_with(|| a.mount_point.cmp(&b.mount_point))
    });
    matched.dedup_by(|a, b| a.mount_point == b.mount_point);
    matched
}

fn primary_mount(mounts: &[MountInfo]) -> Option<&MountInfo> {
    mounts.first()
}

fn ext4_subject(fs: &Ext4Fs, mount: Option<&MountInfo>) -> String {
    let device = device_display(&fs.device);
    match mount {
        Some(m) if m.mount_point == "/" => {
            format!("Your system filesystem ({}, mounted at /)", device)
        }
        Some(m) => format!(
            "The filesystem mounted at {} ({})",
            mount_display(&m.mount_point),
            device
        ),
        None => format!("The ext4 filesystem on {}", device),
    }
}

fn ext4_title_subject(fs: &Ext4Fs, mount: Option<&MountInfo>) -> String {
    match mount {
        Some(m) if m.mount_point == "/" => "Your system filesystem".to_string(),
        Some(m) => format!("The filesystem at {}", mount_display(&m.mount_point)),
        None => format!("The ext4 filesystem on {}", device_display(&fs.device)),
    }
}

fn ext4_display(fs: &Ext4Fs, mounts: &[MountInfo]) -> String {
    match ext4_mount(fs, mounts) {
        Some(m) => format!(
            "the filesystem at {} ({})",
            mount_display(&m.mount_point),
            device_display(&fs.device)
        ),
        None => format!("the ext4 filesystem on {}", device_display(&fs.device)),
    }
}

fn btrfs_subject(fs: &BtrfsFs, mounts: &[MountInfo]) -> String {
    let label = fs.label.as_deref().and_then(clean_label);
    match (label, primary_mount(mounts)) {
        (Some(label), Some(m)) => format!(
            "the btrfs filesystem labeled \"{}\" (mounted at {})",
            label,
            mount_display(&m.mount_point)
        ),
        (Some(label), None) => format!("the btrfs filesystem labeled \"{}\"", label),
        (None, Some(m)) => format!(
            "the btrfs filesystem mounted at {}",
            mount_display(&m.mount_point)
        ),
        (None, None) => "a btrfs filesystem".to_string(),
    }
}

fn btrfs_title_subject(fs: &BtrfsFs, mounts: &[MountInfo]) -> String {
    let label = fs.label.as_deref().and_then(clean_label);
    match (label, primary_mount(mounts)) {
        (Some(label), _) => format!("The btrfs filesystem \"{}\"", label),
        (None, Some(m)) => format!("The btrfs filesystem at {}", mount_display(&m.mount_point)),
        (None, None) => "A btrfs filesystem".to_string(),
    }
}

fn btrfs_fs_display(fs: &BtrfsFs, mounts: &[MountInfo]) -> String {
    btrfs_subject(fs, mounts)
}

fn btrfs_device_display(fs: &BtrfsFs, member: &BtrfsDevice, mounts: &[MountInfo]) -> String {
    format!(
        "{} of {}",
        btrfs_device_phrase(member),
        btrfs_subject(fs, mounts)
    )
}

/// A short stable key for a btrfs filesystem: its label when
/// it has a clean one, else its first device name, else a
/// plain phrase.
fn btrfs_fs_key(fs: &BtrfsFs) -> String {
    if let Some(label) = fs.label.as_deref().and_then(clean_label) {
        return label;
    }
    if let Some(device) = fs.devices.first() {
        if path_safe_name(device) {
            return device.clone();
        }
    }
    "a btrfs filesystem".to_string()
}

fn btrfs_device_phrase(member: &BtrfsDevice) -> String {
    format!("device {}", devid_display(member))
}

fn devid_display(member: &BtrfsDevice) -> String {
    let devid = member.devid.trim();
    if !devid.is_empty() && devid.len() <= 20 && devid.chars().all(|c| c.is_ascii_digit()) {
        devid.to_string()
    } else {
        "with an unreadable id".to_string()
    }
}

/// The mount point to place in btrfs commands, or a plain
/// placeholder when no mount could be matched.
fn btrfs_mount_arg(mounts: &[MountInfo]) -> String {
    match primary_mount(mounts) {
        Some(m) => mount_display(&m.mount_point),
        None => "<mount point>".to_string(),
    }
}

/// The nonzero counters in plain words: "3 corruption
/// errors and 2 failed writes".
fn btrfs_counter_phrase(stats: &BtrfsStats) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut push = |count: u64, singular: &str, plural: &str| {
        if count > 0 {
            parts.push(format!(
                "{} {}",
                count,
                if count == 1 { singular } else { plural }
            ));
        }
    };
    push(stats.corruption, "corruption error", "corruption errors");
    push(stats.generation, "generation error", "generation errors");
    push(stats.write, "failed write", "failed writes");
    push(stats.read, "failed read", "failed reads");
    push(stats.flush, "failed flush", "failed flushes");
    match parts.len() {
        0 => "no errors".to_string(),
        1 => parts.remove(0),
        _ => {
            let last = parts.pop().unwrap_or_default();
            format!("{} and {}", parts.join(", "), last)
        }
    }
}

fn capitalize_first(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// A btrfs label fit to print: sanitized, trimmed, capped,
/// and free of quotes and backticks so it can sit inside a
/// quoted phrase and never break a command line.
fn clean_label(raw: &str) -> Option<String> {
    let cleaned = sys::sanitize_display(raw.trim());
    let cleaned: String = cleaned
        .chars()
        .filter(|c| *c != '"' && *c != '`')
        .take(64)
        .collect();
    let cleaned = cleaned.trim().to_string();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// A mount point fit to print and to place in a command:
/// sanitized and capped. Mount points come from the kernel's
/// mount table, so control characters are the only real
/// risk, and sanitize_display removes them.
fn mount_display(raw: &str) -> String {
    let cleaned = sys::sanitize_display(raw);
    let cleaned: String = cleaned.chars().take(256).collect();
    if cleaned.is_empty() {
        "an unnamed mount point".to_string()
    } else {
        cleaned
    }
}

/// The /dev path to print for a device, guarded the same
/// way as the RAID check guards its names.
fn device_display(name: &str) -> String {
    if path_safe_name(name) {
        format!("/dev/{}", name)
    } else {
        "its device".to_string()
    }
}

fn path_safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Finding id slug from a name: plain lowercase letters and
/// digits, everything else becomes a dash.
fn slug(name: &str) -> String {
    let slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        "fs".to_string()
    } else {
        slug
    }
}

fn unique_id(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut n = 2;
    loop {
        let candidate = format!("{}-{}", base, n);
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

/// Read the ext4 error records under /sys/fs/ext4. A
/// missing directory means no ext4 filesystem is mounted
/// (or the kernel exposes none), which reads as an empty
/// list, not an error.
fn read_ext4() -> Vec<Ext4Fs> {
    let mut names = sorted_dir_names(Path::new("/sys/fs/ext4"));
    names.truncate(MAX_EXT4);
    names
        .into_iter()
        .map(|device| {
            let dir = Path::new("/sys/fs/ext4").join(&device);
            Ext4Fs {
                errors: read_u64_file(&dir.join("errors_count")),
                first_error: read_u64_file(&dir.join("first_error_time")).filter(|t| *t > 0),
                last_error: read_u64_file(&dir.join("last_error_time")).filter(|t| *t > 0),
                device,
            }
        })
        .collect()
}

/// Read the btrfs filesystems under /sys/fs/btrfs. Only
/// directories holding a devinfo folder are filesystems;
/// the features directory beside them is not.
fn read_btrfs() -> Vec<BtrfsFs> {
    let root = Path::new("/sys/fs/btrfs");
    let mut filesystems = Vec::new();
    for name in sorted_dir_names(root) {
        let dir = root.join(&name);
        if !dir.join("devinfo").is_dir() {
            continue;
        }
        let label = sys::read_capped(&dir.join("label"), 4096)
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty());
        let mut devices = sorted_dir_names(&dir.join("devices"));
        devices.truncate(MAX_BTRFS_DEVICES);
        let mut devids = sorted_dir_names(&dir.join("devinfo"));
        devids.sort_by(|a, b| {
            a.parse::<u64>()
                .unwrap_or(u64::MAX)
                .cmp(&b.parse::<u64>().unwrap_or(u64::MAX))
                .then_with(|| a.cmp(b))
        });
        devids.truncate(MAX_BTRFS_DEVICES);
        let members = devids
            .into_iter()
            .map(|devid| {
                let dev_dir = dir.join("devinfo").join(&devid);
                let missing = sys::read_capped(&dev_dir.join("missing"), 4096)
                    .is_some_and(|text| text.trim() == "1");
                let stats = sys::read_capped(&dev_dir.join("error_stats"), 16 * 1024)
                    .and_then(|text| parse_btrfs_stats(&text));
                BtrfsDevice {
                    devid,
                    missing,
                    stats,
                }
            })
            .collect();
        filesystems.push(BtrfsFs {
            label,
            devices,
            members,
        });
        if filesystems.len() >= MAX_BTRFS_FS {
            break;
        }
    }
    filesystems
}

fn sorted_dir_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| !name.is_empty())
            .collect(),
        Err(_) => Vec::new(),
    };
    names.sort();
    names
}

fn read_u64_file(path: &Path) -> Option<u64> {
    sys::read_capped(path, 4096)?.trim().parse::<u64>().ok()
}

/// Parse one btrfs error_stats file: one `key value` pair
/// per line. The sysfs spelling (write_errs) and the
/// `btrfs device stats` spelling (write_io_errs) both
/// parse. A file with no known key, or a known key whose
/// value does not parse, reads as unreadable rather than
/// clean.
fn parse_btrfs_stats(text: &str) -> Option<BtrfsStats> {
    let mut stats = BtrfsStats::default();
    let mut saw_known = false;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(key) = fields.next() else {
            continue;
        };
        let slot = match key {
            "write_errs" | "write_io_errs" => Some(&mut stats.write),
            "read_errs" | "read_io_errs" => Some(&mut stats.read),
            "flush_errs" | "flush_io_errs" => Some(&mut stats.flush),
            "corruption_errs" => Some(&mut stats.corruption),
            "generation_errs" => Some(&mut stats.generation),
            _ => None,
        };
        if let Some(slot) = slot {
            saw_known = true;
            *slot = fields.next()?.parse::<u64>().ok()?;
        }
    }
    if saw_known {
        Some(stats)
    } else {
        None
    }
}

/// Parse /proc/mounts into the mounts this check matches
/// against: ext2, ext3, ext4, and btrfs only. The device
/// name is the resolved device node name, so a
/// /dev/mapper path matches the dm name the kernel uses
/// under /sys/fs.
fn parse_mounts(text: &str) -> Vec<MountInfo> {
    let mut mounts = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(source), Some(target), Some(fstype), Some(options)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if !matches!(fstype, "ext4" | "ext3" | "ext2" | "btrfs") {
            continue;
        }
        mounts.push(MountInfo {
            device: device_name_for_source(&unescape_mount_field(source)),
            mount_point: unescape_mount_field(target),
            fstype: fstype.to_string(),
            read_only: options.split(',').any(|opt| opt == "ro"),
        });
    }
    mounts
}

/// The device node name for a mount source: the canonical
/// target's name for /dev paths (so /dev/mapper/vg-lv reads
/// as dm-0), else the last path component.
fn device_name_for_source(source: &str) -> String {
    if source.starts_with("/dev/") {
        if let Ok(canonical) = std::fs::canonicalize(source) {
            if let Some(name) = canonical.file_name() {
                return name.to_string_lossy().into_owned();
            }
        }
    }
    source.rsplit('/').next().unwrap_or(source).to_string()
}

/// Undo the octal escapes /proc/mounts uses for spaces,
/// tabs, newlines, and backslashes in paths.
fn unescape_mount_field(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = String::with_capacity(field.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let digits = &field[i + 1..i + 4];
            if digits.chars().all(|c| ('0'..='7').contains(&c)) {
                if let Ok(value) = u8::from_str_radix(digits, 8) {
                    out.push(value as char);
                    i += 4;
                    continue;
                }
            }
        }
        let ch_len = field[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        out.push_str(&field[i..i + ch_len]);
        i += ch_len;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000; // 2027-01-15
    const DAY: u64 = 24 * 60 * 60;

    fn ext4(device: &str, errors: Option<u64>) -> Ext4Fs {
        Ext4Fs {
            device: device.to_string(),
            errors,
            first_error: None,
            last_error: None,
        }
    }

    fn stats(write: u64, read: u64, flush: u64, corruption: u64, generation: u64) -> BtrfsStats {
        BtrfsStats {
            write,
            read,
            flush,
            corruption,
            generation,
        }
    }

    fn btrfs_fs(members: Vec<BtrfsDevice>) -> BtrfsFs {
        BtrfsFs {
            label: Some("data".to_string()),
            devices: vec!["sda3".to_string()],
            members,
        }
    }

    fn member(devid: &str, missing: bool, stats: Option<BtrfsStats>) -> BtrfsDevice {
        BtrfsDevice {
            devid: devid.to_string(),
            missing,
            stats,
        }
    }

    fn mount(device: &str, point: &str, fstype: &str, read_only: bool) -> MountInfo {
        MountInfo {
            device: device.to_string(),
            mount_point: point.to_string(),
            fstype: fstype.to_string(),
            read_only,
        }
    }

    fn run(
        ext4: &[Ext4Fs],
        btrfs: &[BtrfsFs],
        mounts: &[MountInfo],
        container: bool,
    ) -> CheckOutcome {
        FsErrorsCheck.run_with(ext4, btrfs, mounts, container, NOW)
    }

    #[test]
    fn ext4_with_no_errors_is_clean() {
        let outcome = run(&[ext4("sda1", Some(0))], &[], &[], false);
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.is_none());
    }

    #[test]
    fn ext4_recent_errors_score_high_with_dates_and_route() {
        let mut fs = ext4("sda1", Some(3));
        fs.first_error = Some(NOW - 10 * DAY);
        fs.last_error = Some(NOW - 2 * DAY);
        let outcome = run(&[fs], &[], &[mount("sda1", "/home", "ext4", false)], false);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.id, "fs-errors-ext4-sda1");
        assert_eq!(f.check_id, "fs-errors");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.deduction.as_ref().unwrap().points, 5.0);
        assert_eq!(
            f.deduction.as_ref().unwrap().category,
            ScoreCategory::DiskPressure
        );
        assert!(f.fix.is_none(), "report only: no fix plan");
        assert!(
            f.title
                .contains("The filesystem at /home recorded 3 errors"),
            "{}",
            f.title
        );
        assert!(
            f.explanation.contains("mounted at /home (/dev/sda1)"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains(&sys::format_date(NOW - 10 * DAY)),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains(&sys::format_date(NOW - 2 * DAY)),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("sudo e2fsck -fn /dev/sda1"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("sudo e2fsck -f /dev/sda1"),
            "{}",
            f.explanation
        );
        assert!(f.explanation.contains("Back up"), "{}", f.explanation);
        assert!(
            f.explanation.contains("does not run the repair itself"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn ext4_old_single_error_scores_medium() {
        let mut fs = ext4("sdb1", Some(1));
        fs.last_error = Some(NOW - 200 * DAY);
        let outcome = run(&[fs], &[], &[], false);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.deduction.as_ref().unwrap().points, 3.0);
        assert!(f.title.contains("recorded 1 error since"), "{}", f.title);
        assert!(
            f.explanation
                .contains("The ext4 filesystem on /dev/sdb1 has recorded 1 filesystem error"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn ext4_many_old_errors_score_high() {
        let mut fs = ext4("sdb1", Some(5));
        fs.last_error = Some(NOW - 200 * DAY);
        let outcome = run(&[fs], &[], &[], false);
        assert_eq!(outcome.findings[0].severity, Severity::High);
    }

    #[test]
    fn ext4_root_mount_and_read_only_are_named() {
        let fs = ext4("nvme0n1p2", Some(2));
        let outcome = run(&[fs], &[], &[mount("nvme0n1p2", "/", "ext4", true)], false);
        let f = &outcome.findings[0];
        assert!(
            f.title.starts_with("Your system filesystem recorded"),
            "{}",
            f.title
        );
        assert!(
            f.explanation.contains("mounted read-only now"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("recovery boot or a live USB"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn ext4_unreadable_record_skips_with_the_device_named() {
        let outcome = run(&[ext4("sda1", None)], &[], &[], false);
        assert!(outcome.findings.is_empty());
        let skipped = outcome.skipped.expect("skipped");
        assert!(skipped.contains("/dev/sda1"), "{}", skipped);
        assert!(skipped.contains("not judged"), "{}", skipped);
    }

    #[test]
    fn ext4_unjudged_beside_a_fault_is_named_in_the_finding() {
        let outcome = run(
            &[ext4("sda1", Some(2)), ext4("sdb1", None)],
            &[],
            &[],
            false,
        );
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert!(f.explanation.contains("Not judged"), "{}", f.explanation);
        assert!(f.explanation.contains("/dev/sdb1"), "{}", f.explanation);
    }

    #[test]
    fn btrfs_with_zero_counters_is_clean() {
        let fs = btrfs_fs(vec![member("1", false, Some(stats(0, 0, 0, 0, 0)))]);
        let outcome = run(&[], &[fs], &[], false);
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.is_none());
    }

    #[test]
    fn btrfs_corruption_scores_high_with_scrub_route() {
        let fs = btrfs_fs(vec![member("1", false, Some(stats(0, 0, 0, 3, 0)))]);
        let outcome = run(&[], &[fs], &[mount("sda3", "/data", "btrfs", false)], false);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.deduction.as_ref().unwrap().points, 5.0);
        assert!(f.fix.is_none(), "report only: no fix plan");
        assert!(
            f.explanation.contains("3 corruption errors"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("mounted at /data"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("sudo btrfs scrub start /data"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation
                .contains("sudo btrfs device stats --reset /data"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("do not clear themselves"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn btrfs_io_errors_score_medium_and_name_the_operations() {
        let fs = btrfs_fs(vec![member("1", false, Some(stats(2, 0, 1, 0, 0)))]);
        let outcome = run(&[], &[fs], &[], false);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.deduction.as_ref().unwrap().points, 3.0);
        assert!(
            f.explanation.contains("2 failed writes and 1 failed flush"),
            "{}",
            f.explanation
        );
        assert!(f.explanation.contains("<mount point>"), "{}", f.explanation);
    }

    #[test]
    fn btrfs_missing_device_scores_high_even_with_zero_counters() {
        let fs = btrfs_fs(vec![
            member("1", false, Some(stats(0, 0, 0, 0, 0))),
            member("2", true, Some(stats(0, 0, 0, 0, 0))),
        ]);
        let outcome = run(&[], &[fs], &[mount("sda3", "/", "btrfs", false)], false);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.deduction.as_ref().unwrap().points, 6.0);
        assert!(
            f.explanation.contains("mounted without device 2"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("sudo btrfs replace start 2"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("sudo btrfs filesystem show /"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn btrfs_missing_device_folds_its_counters_into_the_finding() {
        let fs = btrfs_fs(vec![member("2", true, Some(stats(0, 0, 0, 1, 0)))]);
        let outcome = run(&[], &[fs], &[], false);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert!(
            f.explanation.contains("1 corruption error"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn btrfs_without_error_stats_is_not_judged() {
        let fs = btrfs_fs(vec![member("1", false, None)]);
        let outcome = run(&[], &[fs], &[], false);
        assert!(outcome.findings.is_empty());
        let skipped = outcome.skipped.expect("skipped");
        assert!(skipped.contains("device 1"), "{}", skipped);
        assert!(skipped.contains("not judged"), "{}", skipped);
    }

    #[test]
    fn btrfs_stats_parser_accepts_both_spellings() {
        let sysfs =
            "write_errs 1\nread_errs 2\nflush_errs 3\ncorruption_errs 4\ngeneration_errs 5\n";
        let parsed = parse_btrfs_stats(sysfs).expect("parsed");
        assert_eq!(parsed.write, 1);
        assert_eq!(parsed.read, 2);
        assert_eq!(parsed.flush, 3);
        assert_eq!(parsed.corruption, 4);
        assert_eq!(parsed.generation, 5);

        let tool = "write_io_errs 6\nread_io_errs 7\nflush_io_errs 8\ncorruption_errs 0\ngeneration_errs 0\n";
        let parsed = parse_btrfs_stats(tool).expect("parsed");
        assert_eq!(parsed.write, 6);
        assert_eq!(parsed.io_errors(), 21);
    }

    #[test]
    fn btrfs_stats_parser_rejects_unreadable_records() {
        assert!(parse_btrfs_stats("").is_none());
        assert!(parse_btrfs_stats("something else 1\n").is_none());
        assert!(parse_btrfs_stats("write_errs soon\n").is_none());
        let with_unknown = parse_btrfs_stats("future_errs 9\nwrite_errs 1\n").expect("parsed");
        assert_eq!(with_unknown.write, 1);
    }

    #[test]
    fn no_filesystems_skips_with_the_reason() {
        let outcome = run(&[], &[], &[], false);
        assert!(outcome.findings.is_empty());
        let skipped = outcome.skipped.expect("skipped");
        assert!(
            skipped.contains("no ext4 or btrfs filesystems found"),
            "{}",
            skipped
        );
    }

    #[test]
    fn container_skips_with_the_reason() {
        let outcome = run(&[ext4("sda1", Some(9))], &[], &[], true);
        assert!(outcome.findings.is_empty());
        let skipped = outcome.skipped.expect("skipped");
        assert!(skipped.contains("container"), "{}", skipped);
    }

    #[test]
    fn findings_cap_at_five_with_one_summary() {
        let filesystems: Vec<Ext4Fs> = (0..7)
            .map(|i| ext4(&format!("sd{}1", (b'a' + i) as char), Some(1)))
            .collect();
        let outcome = run(&filesystems, &[], &[], false);
        assert_eq!(outcome.findings.len(), MAX_FINDINGS + 1);
        let last = outcome.findings.last().unwrap();
        assert_eq!(last.id, "fs-errors-more");
        assert!(last.title.contains("2 more filesystems"), "{}", last.title);
    }

    #[test]
    fn mounts_parser_unescapes_and_reads_the_ro_flag() {
        let text = "/dev/sda1 / ext4 rw,relatime 0 0\n\
                    /dev/sdb1 /mnt/my\\040disk ext4 ro,relatime 0 0\n\
                    tmpfs /run tmpfs rw,nosuid 0 0\n\
                    /dev/sda3 /data btrfs rw,compress=zstd 0 0\n";
        let mounts = parse_mounts(text);
        assert_eq!(mounts.len(), 3);
        assert_eq!(mounts[0].device, "sda1");
        assert_eq!(mounts[0].mount_point, "/");
        assert!(!mounts[0].read_only);
        assert_eq!(mounts[1].mount_point, "/mnt/my disk");
        assert!(mounts[1].read_only);
        assert_eq!(mounts[2].fstype, "btrfs");
    }

    #[test]
    fn unsafe_device_names_never_reach_a_command() {
        let fs = ext4("sda1;rm", Some(2));
        let outcome = run(&[fs], &[], &[], false);
        let f = &outcome.findings[0];
        assert!(!f.explanation.contains("sda1;rm"), "{}", f.explanation);
        assert!(
            f.explanation.contains("sudo e2fsck -f"),
            "{}",
            f.explanation
        );
        assert!(f.explanation.contains("on its device"), "{}", f.explanation);
    }

    #[test]
    fn future_error_time_is_not_claimed_as_recent() {
        let mut fs = ext4("sda1", Some(1));
        fs.last_error = Some(NOW + 10 * DAY);
        let outcome = run(&[fs], &[], &[], false);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert!(
            f.explanation.contains(&sys::format_date(NOW + 10 * DAY)),
            "{}",
            f.explanation
        );
    }
}
