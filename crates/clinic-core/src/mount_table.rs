//! Startup mount list: will the drives in /etc/fstab be there
//! at the next boot?
//!
//! `/etc/fstab` is the list of filesystems the machine mounts
//! while booting. It is also one of the classic ways a healthy
//! machine stops booting cleanly: a drive is replaced or
//! reformatted, its UUID changes, and the fstab line still
//! names the old one. At the next boot systemd waits for a
//! device that will never appear (about 90 seconds by
//! default), then the mount fails and, for a mount the boot
//! depends on, the machine can land in emergency mode. The
//! same list goes stale in smaller ways: a mount folder that
//! was deleted, a swap partition that no longer exists, two
//! lines fighting over one mount point, a line mount cannot
//! parse at all.
//!
//! This module reads the list and checks every line against
//! the devices and folders that exist right now. It only
//! claims a fault the evidence proves: a device the kernel
//! does not list, a mount folder that is not there, a line
//! with the wrong shape. Deliberate absences stay quiet: a
//! line with `nofail` or `noauto` is allowed to name a drive
//! that is not plugged in, network mounts are not judged on
//! their server, and a mount point that is mounted right now
//! proves its device exists whatever the listings say. The
//! fstab check scores the provable faults; `clinic boot`
//! carries the same summary next to the boot timing, because
//! the next boot is where these faults land.

use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;
use crate::sys;

const FILE_CAP: u64 = 256 * 1024;
/// Problems kept in the summary. A mount list with more
/// faults than this has a bigger story than the list itself.
const MAX_PROBLEMS: usize = 10;

/// Detail text of the default summary, used when no collection
/// ran (fixture reports in tests). The boot report treats this
/// exact text as "not collected".
pub const NOT_COLLECTED: &str = "The startup mount list was not collected for this report.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MountTableState {
    /// Every judged line names a device and a mount folder
    /// that exist, and no line is malformed or duplicated.
    Sound,
    /// Something is off but the boot should still finish: a
    /// missing swap device, a missing mount folder, a
    /// duplicate line, a line mount cannot read.
    Degraded,
    /// A drive the boot mounts is not there and the line
    /// carries no `nofail`, so the next boot can stall or
    /// drop to emergency mode.
    Broken,
    /// The list could not be read, or a container runtime
    /// owns the mounts.
    Unknown,
}

impl MountTableState {
    pub fn label(&self) -> &'static str {
        match self {
            MountTableState::Sound => "sound",
            MountTableState::Degraded => "partly broken",
            MountTableState::Broken => "broken",
            MountTableState::Unknown => "could not be verified",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MountProblemKind {
    /// A drive the boot mounts is not present, and the line
    /// has no `nofail` or `noauto` to excuse it.
    MissingDevice,
    /// A swap device or swap file the list names is gone, so
    /// the boot waits for it and the machine runs without
    /// that swap.
    MissingSwap,
    /// The folder the filesystem should mount on does not
    /// exist, so the mount fails.
    MissingMountPoint,
    /// A bind mount whose source folder is gone.
    MissingBindSource,
    /// Two lines claim the same mount point; only one can
    /// win.
    DuplicateMountPoint,
    /// A line mount cannot read: too few or too many fields,
    /// or non-numeric dump/pass fields.
    UnreadableLine,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountProblem {
    pub kind: MountProblemKind,
    /// 1-based line number in /etc/fstab.
    pub line: usize,
    /// The device or source the line names, as written.
    pub device: String,
    /// The mount point the line names, as written (for swap,
    /// the placeholder the line carries).
    pub mount_point: String,
    pub fs_type: String,
    /// Plain-language statement of what is wrong.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountTableSummary {
    pub state: MountTableState,
    /// Entries in the list (comment and blank lines aside).
    pub entries_total: usize,
    /// Entries whose device and mount folder could be judged
    /// (local mounts, swap, and bind mounts).
    pub entries_checked: usize,
    /// Entries allowed to name an absent drive (`nofail` or
    /// `noauto`), counted so the quiet is explained.
    pub entries_may_be_absent: usize,
    pub problems: Vec<MountProblem>,
    /// Problems beyond the kept cap.
    pub problems_hidden: usize,
    pub container: bool,
    pub detail: String,
}

impl Default for MountTableSummary {
    fn default() -> Self {
        MountTableSummary {
            state: MountTableState::Unknown,
            entries_total: 0,
            entries_checked: 0,
            entries_may_be_absent: 0,
            problems: Vec::new(),
            problems_hidden: 0,
            container: false,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

/// Evidence gathered from the system, before classification.
/// Kept separate so the classification is a pure function
/// tests can drive with fixtures.
#[derive(Debug, Default)]
pub struct MountTableEvidence {
    pub container: bool,
    pub fstab: FstabEvidence,
    /// Names under /dev/disk/by-uuid, lowercased.
    pub by_uuid: HashSet<String>,
    /// Names under /dev/disk/by-partuuid, lowercased.
    pub by_partuuid: HashSet<String>,
    /// Names under /dev/disk/by-label, as listed.
    pub by_label: HashSet<String>,
    /// Names under /dev/disk/by-partlabel, as listed.
    pub by_partlabel: HashSet<String>,
    /// Paths proven to exist: device paths, mount folders,
    /// bind sources, and swap files the list references.
    pub existing_paths: HashSet<String>,
    /// Mount points mounted right now (from /proc/mounts).
    pub mounted_points: HashSet<String>,
}

#[derive(Debug, Default)]
pub enum FstabEvidence {
    #[default]
    Unreadable,
    Missing,
    Present(String),
}

/// Collect the mount table summary from the real system.
pub fn collect_mount_table() -> MountTableSummary {
    classify(&collect_evidence())
}

pub fn collect_evidence() -> MountTableEvidence {
    let fstab_path = Path::new("/etc/fstab");
    let fstab = match std::fs::symlink_metadata(fstab_path) {
        Err(_) => FstabEvidence::Missing,
        Ok(_) => match sys::read_capped(fstab_path, FILE_CAP) {
            Some(text) => FstabEvidence::Present(text),
            None => FstabEvidence::Unreadable,
        },
    };

    let mut ev = MountTableEvidence {
        container: in_container(),
        fstab,
        by_uuid: list_dir_lower(Path::new("/dev/disk/by-uuid")),
        by_partuuid: list_dir_lower(Path::new("/dev/disk/by-partuuid")),
        by_label: list_dir(Path::new("/dev/disk/by-label")),
        by_partlabel: list_dir(Path::new("/dev/disk/by-partlabel")),
        ..MountTableEvidence::default()
    };

    if let Some(mounts) = sys::read_capped(Path::new("/proc/mounts"), FILE_CAP) {
        ev.mounted_points = parse_mounted_points(&mounts);
    }

    // Probe exactly the paths the list references, so the
    // classification never guesses about a path it did not
    // check.
    if let FstabEvidence::Present(text) = &ev.fstab {
        for entry in parse_entries(text).entries {
            for candidate in entry.path_candidates() {
                if Path::new(&candidate).exists() {
                    ev.existing_paths.insert(candidate);
                }
            }
        }
    }
    ev
}

fn list_dir(path: &Path) -> HashSet<String> {
    let mut names = HashSet::new();
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            names.insert(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names
}

fn list_dir_lower(path: &Path) -> HashSet<String> {
    list_dir(path)
        .into_iter()
        .map(|n| n.to_ascii_lowercase())
        .collect()
}

/// Mount points from /proc/mounts text. The second field of
/// each line, with the kernel's octal escapes undone.
pub fn parse_mounted_points(mounts_text: &str) -> HashSet<String> {
    let mut points = HashSet::new();
    for line in mounts_text.lines() {
        let mut fields = line.split_whitespace();
        let _source = fields.next();
        if let Some(point) = fields.next() {
            points.insert(unescape_octal(point));
        }
    }
    points
}

/// Undo the octal escapes fstab and /proc/mounts use for
/// characters that would break field splitting: \040 space,
/// \011 tab, \012 newline, \134 backslash.
fn unescape_octal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let digits = &text[i + 1..i + 4];
            if digits.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                if let Ok(value) = u8::from_str_radix(digits, 8) {
                    out.push(value as char);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

#[derive(Debug, Clone)]
pub struct FstabEntry {
    pub line: usize,
    pub device: String,
    pub mount_point: String,
    pub fs_type: String,
    pub options: Vec<String>,
}

impl FstabEntry {
    fn has_option(&self, name: &str) -> bool {
        self.options.iter().any(|o| o == name)
    }

    fn is_swap(&self) -> bool {
        self.fs_type == "swap"
    }

    fn is_bind(&self) -> bool {
        self.has_option("bind") || self.has_option("rbind")
    }

    /// Paths whose existence decides this entry's fate.
    fn path_candidates(&self) -> Vec<String> {
        let mut paths = Vec::new();
        if self.device.starts_with('/') {
            paths.push(self.device.clone());
        }
        if self.mount_point.starts_with('/') && !self.is_swap() {
            paths.push(self.mount_point.clone());
        }
        paths
    }
}

#[derive(Debug, Default)]
pub struct ParsedFstab {
    pub entries: Vec<FstabEntry>,
    /// Line numbers mount cannot read.
    pub unreadable_lines: Vec<usize>,
}

/// Parse fstab text. A readable line has 4 to 6 fields
/// (device, mount point, type, options, and the optional
/// numeric dump and pass fields). Anything else is a line
/// mount skips or misreads, which is itself a fault worth
/// naming.
pub fn parse_entries(text: &str) -> ParsedFstab {
    let mut parsed = ParsedFstab::default();
    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let numeric_tail = fields
            .get(4..)
            .map(|tail| tail.iter().all(|f| f.bytes().all(|b| b.is_ascii_digit())))
            .unwrap_or(false);
        if !(4..=6).contains(&fields.len()) || !numeric_tail {
            parsed.unreadable_lines.push(line_no);
            continue;
        }
        parsed.entries.push(FstabEntry {
            line: line_no,
            device: unescape_octal(fields[0]),
            mount_point: unescape_octal(fields[1]),
            fs_type: fields[2].to_string(),
            options: fields[3].split(',').map(str::to_string).collect(),
        });
    }
    parsed
}

/// Filesystems with no block device to check: kernel and
/// memory filesystems whose "device" field is a label.
fn is_pseudo(fs_type: &str) -> bool {
    matches!(
        fs_type,
        "proc"
            | "sysfs"
            | "tmpfs"
            | "devpts"
            | "devtmpfs"
            | "cgroup"
            | "cgroup2"
            | "debugfs"
            | "tracefs"
            | "securityfs"
            | "pstore"
            | "bpf"
            | "configfs"
            | "fusectl"
            | "hugetlbfs"
            | "mqueue"
            | "ramfs"
            | "autofs"
            | "binfmt_misc"
            | "efivarfs"
            | "none"
    )
}

/// Network filesystems: the server may be off on purpose, so
/// the device is never judged. The local mount folder still
/// is.
fn is_network(fs_type: &str) -> bool {
    matches!(
        fs_type,
        "nfs"
            | "nfs4"
            | "cifs"
            | "smb3"
            | "smbfs"
            | "sshfs"
            | "fuse.sshfs"
            | "ceph"
            | "glusterfs"
            | "davfs"
            | "fuse.davfs"
    ) || fs_type.starts_with("fuse.")
}

/// Whether the device a line names is present, when that can
/// be judged. None means the clinic cannot judge this device
/// form (a network share, a pseudo filesystem), so it stays
/// quiet.
fn device_present(entry: &FstabEntry, ev: &MountTableEvidence) -> Option<bool> {
    let device = entry.device.as_str();
    if let Some(uuid) = device.strip_prefix("UUID=") {
        return Some(ev.by_uuid.contains(&uuid.to_ascii_lowercase()));
    }
    if let Some(partuuid) = device.strip_prefix("PARTUUID=") {
        return Some(ev.by_partuuid.contains(&partuuid.to_ascii_lowercase()));
    }
    if let Some(label) = device.strip_prefix("LABEL=") {
        return Some(label_present(label, &ev.by_label));
    }
    if let Some(label) = device.strip_prefix("PARTLABEL=") {
        return Some(label_present(label, &ev.by_partlabel));
    }
    if device.starts_with('/') {
        return Some(ev.existing_paths.contains(device));
    }
    None
}

/// by-label listings escape spaces as \x20 (and other
/// awkward bytes the same way); accept the plain spelling
/// and the escaped one.
fn label_present(label: &str, listed: &HashSet<String>) -> bool {
    if listed.contains(label) {
        return true;
    }
    let escaped: String = label
        .chars()
        .flat_map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+') {
                vec![c]
            } else {
                format!("\\x{:02x}", c as u32).chars().collect()
            }
        })
        .collect();
    listed.contains(&escaped)
}

fn problem(kind: MountProblemKind, entry: &FstabEntry, detail: String) -> MountProblem {
    MountProblem {
        kind,
        line: entry.line,
        device: sys::sanitize_display(&entry.device),
        mount_point: sys::sanitize_display(&entry.mount_point),
        fs_type: sys::sanitize_display(&entry.fs_type),
        detail,
    }
}

/// Classify the evidence into the summary. Pure: tests drive
/// it with fixtures.
pub fn classify(ev: &MountTableEvidence) -> MountTableSummary {
    if ev.container {
        return MountTableSummary {
            container: true,
            detail: "Running in a container; the container runtime owns the mounts, so the startup mount list is not judged.".to_string(),
            ..MountTableSummary::default()
        };
    }
    let text = match &ev.fstab {
        FstabEvidence::Missing => {
            return MountTableSummary {
                detail: "No /etc/fstab found, so there is no startup mount list to judge."
                    .to_string(),
                ..MountTableSummary::default()
            };
        }
        FstabEvidence::Unreadable => {
            return MountTableSummary {
                detail: "/etc/fstab could not be read, so the startup mount list cannot be judged."
                    .to_string(),
                ..MountTableSummary::default()
            };
        }
        FstabEvidence::Present(text) => text,
    };

    let parsed = parse_entries(text);
    let mut problems: Vec<MountProblem> = Vec::new();
    let mut entries_checked = 0usize;
    let mut entries_may_be_absent = 0usize;
    let mut seen_mount_points: HashSet<String> = HashSet::new();

    for line in &parsed.unreadable_lines {
        problems.push(MountProblem {
            kind: MountProblemKind::UnreadableLine,
            line: *line,
            device: String::new(),
            mount_point: String::new(),
            fs_type: String::new(),
            detail: format!(
                "Line {} of /etc/fstab does not have the shape mount expects (device, mount point, type, options, then optional numeric fields), so mount skips or misreads it and whatever it was meant to mount silently does not happen.",
                line
            ),
        });
    }

    for entry in &parsed.entries {
        let mounted_now = ev.mounted_points.contains(&entry.mount_point);
        let may_be_absent = entry.has_option("nofail") || entry.has_option("noauto");
        if may_be_absent {
            entries_may_be_absent += 1;
        }

        if entry.is_swap() {
            entries_checked += 1;
            if !may_be_absent {
                if let Some(false) = device_present(entry, ev) {
                    problems.push(problem(
                        MountProblemKind::MissingSwap,
                        entry,
                        format!(
                            "Line {} sets up swap on {}, which is not present. At boot the machine waits for that device, then runs without this swap.",
                            entry.line, entry.device
                        ),
                    ));
                }
            }
            continue;
        }

        // Bind mounts often carry the pseudo type "none", so
        // they are judged before the pseudo skip.
        if is_pseudo(&entry.fs_type) && !entry.is_bind() {
            continue;
        }

        entries_checked += 1;

        if entry.mount_point.starts_with('/')
            && !seen_mount_points.insert(entry.mount_point.clone())
        {
            problems.push(problem(
                MountProblemKind::DuplicateMountPoint,
                entry,
                format!(
                    "Two lines in /etc/fstab claim the mount point {}, so only one of them can win and which one is easy to get wrong. Line {} names {}.",
                    entry.mount_point, entry.line, entry.device
                ),
            ));
        }

        if entry.is_bind() {
            if !mounted_now && !ev.existing_paths.contains(&entry.device) {
                problems.push(problem(
                    MountProblemKind::MissingBindSource,
                    entry,
                    format!(
                        "Line {} bind-mounts {} onto {}, but the source folder {} does not exist, so the mount fails.",
                        entry.line, entry.device, entry.mount_point, entry.device
                    ),
                ));
            }
        } else if !is_network(&entry.fs_type) && !mounted_now && !may_be_absent {
            if let Some(false) = device_present(entry, ev) {
                problems.push(problem(
                    MountProblemKind::MissingDevice,
                    entry,
                    format!(
                        "Line {} mounts {} on {}, but that device is not present, and the line carries no nofail. At the next boot the machine waits for the device, then the mount fails.",
                        entry.line, entry.device, entry.mount_point
                    ),
                ));
            }
        }

        if entry.mount_point.starts_with('/')
            && !mounted_now
            && !ev.existing_paths.contains(&entry.mount_point)
        {
            problems.push(problem(
                MountProblemKind::MissingMountPoint,
                entry,
                format!(
                    "Line {} mounts {} on {}, but the folder {} does not exist, so the mount fails.",
                    entry.line, entry.device, entry.mount_point, entry.mount_point
                ),
            ));
        }
    }

    problems.sort_by_key(|p| p.line);
    let problems_hidden = problems.len().saturating_sub(MAX_PROBLEMS);
    let boot_risk = problems
        .iter()
        .any(|p| p.kind == MountProblemKind::MissingDevice);
    let state = if boot_risk {
        MountTableState::Broken
    } else if problems.is_empty() {
        MountTableState::Sound
    } else {
        MountTableState::Degraded
    };
    let detail = match state {
        MountTableState::Sound if entries_checked == 0 => {
            "The startup mount list names no mounts to judge.".to_string()
        }
        MountTableState::Sound => format!(
            "All {} judged startup mounts name devices and folders that exist.",
            entries_checked
        ),
        MountTableState::Broken => {
            "A drive the boot mounts is missing from the machine, so the next boot can stall or drop to emergency mode.".to_string()
        }
        MountTableState::Degraded => format!(
            "{} problem(s) in the startup mount list; the boot should still finish, but a mount or swap the list promises will not happen.",
            problems.len()
        ),
        MountTableState::Unknown => "The startup mount list could not be judged.".to_string(),
    };
    problems.truncate(MAX_PROBLEMS);

    MountTableSummary {
        state,
        entries_total: parsed.entries.len() + parsed.unreadable_lines.len(),
        entries_checked,
        entries_may_be_absent,
        problems,
        problems_hidden,
        container: false,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence(fstab: &str) -> MountTableEvidence {
        MountTableEvidence {
            container: false,
            fstab: FstabEvidence::Present(fstab.to_string()),
            by_uuid: ["1111-aaaa".to_string()].into_iter().collect(),
            by_partuuid: HashSet::new(),
            by_label: HashSet::new(),
            by_partlabel: HashSet::new(),
            existing_paths: [
                "/".to_string(),
                "/mnt/data".to_string(),
                "/dev/sda2".to_string(),
            ]
            .into_iter()
            .collect(),
            mounted_points: ["/".to_string()].into_iter().collect(),
        }
    }

    #[test]
    fn sound_list_is_sound() {
        let ev = evidence(
            "UUID=1111-AAAA / ext4 defaults 0 1\n/dev/sda2 /mnt/data ext4 defaults 0 2\ntmpfs /tmp tmpfs defaults 0 0\n",
        );
        let s = classify(&ev);
        assert_eq!(s.state, MountTableState::Sound);
        assert_eq!(s.entries_total, 3);
        assert_eq!(s.entries_checked, 2);
        assert!(s.problems.is_empty());
    }

    #[test]
    fn missing_device_without_nofail_breaks() {
        let ev = evidence("UUID=2222-bbbb /mnt/data ext4 defaults 0 2\n");
        let s = classify(&ev);
        assert_eq!(s.state, MountTableState::Broken);
        assert_eq!(s.problems.len(), 1);
        assert_eq!(s.problems[0].kind, MountProblemKind::MissingDevice);
        assert_eq!(s.problems[0].line, 1);
    }

    #[test]
    fn nofail_and_noauto_excuse_absent_drives() {
        let ev = evidence(
            "UUID=2222-bbbb /mnt/data ext4 defaults,nofail 0 2\nUUID=3333-cccc /mnt/data2 ext4 noauto 0 2\n",
        );
        let mut ev = ev;
        ev.existing_paths.insert("/mnt/data2".to_string());
        let s = classify(&ev);
        assert_eq!(s.state, MountTableState::Sound);
        assert_eq!(s.entries_may_be_absent, 2);
    }

    #[test]
    fn mounted_now_proves_the_device() {
        let mut ev = evidence("UUID=2222-bbbb /mnt/data ext4 defaults 0 2\n");
        ev.mounted_points.insert("/mnt/data".to_string());
        let s = classify(&ev);
        assert_eq!(s.state, MountTableState::Sound);
    }

    #[test]
    fn missing_swap_and_mount_point_degrade() {
        let ev = evidence(
            "UUID=9999-zzzz none swap sw 0 0\nUUID=1111-aaaa /mnt/gone ext4 defaults 0 2\n",
        );
        let s = classify(&ev);
        assert_eq!(s.state, MountTableState::Degraded);
        let kinds: Vec<MountProblemKind> = s.problems.iter().map(|p| p.kind).collect();
        assert_eq!(
            kinds,
            vec![
                MountProblemKind::MissingSwap,
                MountProblemKind::MissingMountPoint
            ]
        );
    }

    #[test]
    fn swap_file_missing_is_missing_swap() {
        let ev = evidence("/swapfile none swap sw 0 0\n");
        let s = classify(&ev);
        assert_eq!(s.problems[0].kind, MountProblemKind::MissingSwap);
    }

    #[test]
    fn duplicate_mount_point_and_unreadable_line() {
        let ev = evidence(
            "UUID=1111-aaaa /mnt/data ext4 defaults 0 2\n/dev/sda2 /mnt/data ext4 defaults 0 2\njust two fields\n",
        );
        let s = classify(&ev);
        let kinds: Vec<MountProblemKind> = s.problems.iter().map(|p| p.kind).collect();
        assert_eq!(
            kinds,
            vec![
                MountProblemKind::DuplicateMountPoint,
                MountProblemKind::UnreadableLine
            ]
        );
        assert_eq!(s.entries_total, 3);
    }

    #[test]
    fn bind_source_missing() {
        let ev = evidence("/srv/gone /mnt/data none bind 0 0\n");
        let s = classify(&ev);
        assert_eq!(s.problems.len(), 1);
        assert_eq!(s.problems[0].kind, MountProblemKind::MissingBindSource);
    }

    #[test]
    fn network_mounts_skip_device_but_not_folder() {
        let ev = evidence("nas.local:/share /mnt/nas nfs defaults 0 0\n");
        let s = classify(&ev);
        assert_eq!(s.problems.len(), 1);
        assert_eq!(s.problems[0].kind, MountProblemKind::MissingMountPoint);
    }

    #[test]
    fn label_with_space_matches_escaped_listing() {
        let mut ev = evidence("LABEL=My Drive /mnt/data ext4 defaults 0 2\n");
        // A label with a space cannot appear unescaped in
        // fstab (it would break the fields), so this line is
        // unreadable; the escaped form is the real-world one.
        let s = classify(&ev);
        assert_eq!(s.problems[0].kind, MountProblemKind::UnreadableLine);

        ev = evidence("LABEL=My\\040Drive /mnt/data ext4 defaults 0 2\n");
        ev.by_label.insert("My\\x20Drive".to_string());
        let s = classify(&ev);
        assert_eq!(s.state, MountTableState::Sound);
    }

    #[test]
    fn container_and_missing_skip_to_unknown() {
        let mut ev = evidence("UUID=2222-bbbb /mnt/data ext4 defaults 0 2\n");
        ev.container = true;
        assert_eq!(classify(&ev).state, MountTableState::Unknown);

        let ev = MountTableEvidence {
            fstab: FstabEvidence::Missing,
            ..MountTableEvidence::default()
        };
        let s = classify(&ev);
        assert_eq!(s.state, MountTableState::Unknown);
        assert!(s.detail.contains("No /etc/fstab"));
    }

    #[test]
    fn mounted_points_parse_unescapes() {
        let points = parse_mounted_points(
            "/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 /mnt/my\\040drive ext4 rw 0 0\n",
        );
        assert!(points.contains("/"));
        assert!(points.contains("/mnt/my drive"));
    }
}
