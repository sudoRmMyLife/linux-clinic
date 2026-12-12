//! Encrypted drives set to unlock at boot: will the
//! next boot find them, and the keys that open them?
//!
//! `/etc/crypttab` lists the encrypted devices the
//! machine unlocks while booting: the name the opened
//! device gets under /dev/mapper, the encrypted source
//! device, the key file (or `none` for a passphrase
//! prompt), and options. It goes stale the same way
//! /etc/fstab does, and lands harder: a drive is
//! replaced or reformatted and its UUID changes, a key
//! file is deleted in a cleanup, a detached header
//! file moves. Nothing complains while the machine
//! runs. At the next boot the unlock waits for a
//! device that will never appear, or stops at a
//! passphrase prompt for a drive that was meant to
//! open itself, or fails outright, and a root or home
//! drive in that state can leave the machine in an
//! emergency shell instead of at a login.
//!
//! This module reads the list and judges every line
//! against the devices and files that exist right
//! now. Only proven states score:
//!
//! - A source device named by UUID, PARTUUID, LABEL,
//!   or PARTLABEL is judged against the matching
//!   /dev/disk listing, and only when that listing
//!   exists: with no listing to judge against, the
//!   entry counts as unjudgeable, never as missing.
//!   A plain /dev path with one name is judged by
//!   existence. Layered devices that other boot steps
//!   assemble first (device-mapper and LVM paths,
//!   RAID arrays) count as unjudgeable, because they
//!   can legitimately be absent until their layer
//!   starts. A target already open under /dev/mapper
//!   proves its source device, whatever the listings
//!   say. A line with `nofail` or `noauto` is allowed
//!   to name a drive that is not plugged in.
//! - A key file, a detached header file (`header=`),
//!   and an unlock script (`keyscript=` or `check=`)
//!   are judged by existence when they name a plain
//!   absolute path on this machine. Paths on
//!   removable mounts (/media, /run/media, /mnt),
//!   the key-file-on-a-device colon form, relative
//!   paths, and escaped spellings count as
//!   unjudgeable. `none`, `-`, and the random devices
//!   are deliberate passphrase and random-key setups
//!   and stay quiet. A `noauto` line is not attempted
//!   at boot, so its key paths are not judged either;
//!   token unlock options (tpm2-device, fido2-device,
//!   pkcs11-uri) and a keyscript make the key field
//!   itself unjudgeable, because something else
//!   supplies the key. Key file contents are never
//!   read, only whether the file is there.
//! - Two lines claiming the same target name, and a
//!   line with the wrong shape (fewer than two or
//!   more than four fields, or a target name holding
//!   a slash), are faults on their own: one line
//!   silently wins, or the line is skipped.
//! - A container and an unreadable file read as
//!   unknown with the reason named. No /etc/crypttab
//!   at all, or a file naming no drives, is healthy:
//!   nothing set to unlock, nothing broken.
//!
//! The crypttab check scores this summary; `clinic
//! boot` carries the same summary beside the boot
//! timing, because the next boot is where a stale
//! line lands, so the tool and the checkup never
//! disagree.

use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;
use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The
/// boot report treats this exact text as "not
/// collected".
pub const NOT_COLLECTED: &str =
    "Encrypted drives set to unlock at boot were not collected for this report.";

/// Most faults listed in the summary; the rest are
/// counted in `hidden_faults`.
const MAX_FAULTS: usize = 10;

/// Entries examined at most. A real crypttab holds a
/// handful of lines; a longer list counts the rest
/// as unjudgeable rather than scanning without bound.
const MAX_ENTRIES: usize = 256;

/// The list is read at most this far. A longer file
/// counts as unreadable instead of being judged on a
/// truncated read, because a fault could sit past
/// the cut.
const MAX_FILE_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CrypttabState {
    /// Every judged line names a device and key
    /// paths that exist, or no drives are listed.
    Healthy,
    /// Something is off but the boot should still
    /// finish: a duplicate target name or a line
    /// that cannot be read.
    Degraded,
    /// A drive the boot unlocks is missing, or the
    /// key, header, or script that opens it is, so
    /// the next boot can stall at a prompt or drop
    /// to an emergency shell.
    Broken,
    /// The list could not be judged.
    #[default]
    Unknown,
}

impl CrypttabState {
    pub fn label(&self) -> &'static str {
        match self {
            CrypttabState::Healthy => "healthy",
            CrypttabState::Degraded => "partly broken",
            CrypttabState::Broken => "broken",
            CrypttabState::Unknown => "could not be verified",
        }
    }
}

/// What kind of fault one line names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CrypttabFaultKind {
    /// The encrypted source device is not present,
    /// and the line carries no `nofail` or `noauto`
    /// to excuse it.
    MissingDevice,
    /// The key file the line names does not exist,
    /// so the drive cannot open itself at boot.
    MissingKeyFile,
    /// The detached header file named by `header=`
    /// does not exist, so the drive cannot unlock
    /// at all.
    MissingHeader,
    /// An unlock script named by `keyscript=` or
    /// `check=` does not exist.
    MissingScript,
    /// Two lines claim the same target name; only
    /// one of them can win.
    DuplicateTarget,
    /// A line with the wrong shape: fewer than two
    /// or more than four fields, or a target name
    /// holding a slash.
    UnreadableLine,
}

/// One proven fault in /etc/crypttab. The key field
/// is named only when it is the fault; key contents
/// are never read or carried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrypttabFault {
    pub kind: CrypttabFaultKind,
    /// 1-based line number in /etc/crypttab.
    pub line: u64,
    /// The target name the line claims, when the
    /// line has a readable one.
    pub target: Option<String>,
    /// The device or path the fault is about, as
    /// written.
    pub subject: Option<String>,
    /// The fault in plain words.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrypttabSummary {
    pub state: CrypttabState,
    /// Proven faults, in line order, at most 10.
    pub faults: Vec<CrypttabFault>,
    /// Faults beyond the cap.
    pub hidden_faults: usize,
    /// Entries in the list (comment and blank lines
    /// aside).
    pub entries_total: usize,
    /// Entries whose source device could be judged
    /// or was excused (`nofail`, `noauto`, or the
    /// target already open).
    pub entries_checked: usize,
    /// Entries allowed to name an absent drive
    /// (`nofail` or `noauto`), counted so the quiet
    /// is explained.
    pub entries_may_be_absent: usize,
    /// Devices and paths that could not be judged
    /// either way (layered devices, removable-mount
    /// paths, missing device listings, entries past
    /// the scan bound). Counted, never faulted.
    pub unjudgeable: usize,
    pub detail: String,
}

impl Default for CrypttabSummary {
    fn default() -> Self {
        CrypttabSummary {
            state: CrypttabState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            entries_total: 0,
            entries_checked: 0,
            entries_may_be_absent: 0,
            unjudgeable: 0,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

impl CrypttabSummary {
    /// Total proven faults, listed plus hidden.
    pub fn fault_count(&self) -> usize {
        self.faults.len() + self.hidden_faults
    }

    fn unknown(detail: String) -> Self {
        CrypttabSummary {
            detail,
            ..CrypttabSummary::default()
        }
    }
}

/// Collect the crypttab summary for the real system.
pub fn collect_crypttab() -> CrypttabSummary {
    evaluate(Path::new("/"), in_container())
}

struct Entry {
    line: u64,
    target: String,
    device: String,
    key_file: Option<String>,
    options: Vec<String>,
}

impl Entry {
    fn has_option(&self, name: &str) -> bool {
        self.options.iter().any(|o| o == name)
    }

    fn option_value(&self, name: &str) -> Option<&str> {
        self.options.iter().find_map(|o| {
            o.split_once('=')
                .filter(|(key, _)| *key == name)
                .map(|(_, value)| value)
        })
    }
}

/// The /dev/disk listings, when they exist. A missing
/// listing folder means that naming form cannot be
/// judged here, which is different from an empty
/// listing proving a device absent.
struct Listings {
    by_uuid: Option<HashSet<String>>,
    by_partuuid: Option<HashSet<String>>,
    by_label: Option<HashSet<String>>,
    by_partlabel: Option<HashSet<String>>,
    by_id: Option<HashSet<String>>,
    mapper_open: HashSet<String>,
}

fn list_dir(path: &Path) -> Option<HashSet<String>> {
    let entries = std::fs::read_dir(path).ok()?;
    Some(
        entries
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect(),
    )
}

fn list_dir_lower(path: &Path) -> Option<HashSet<String>> {
    list_dir(path).map(|names| names.into_iter().map(|n| n.to_ascii_lowercase()).collect())
}

pub fn evaluate(root: &Path, container: bool) -> CrypttabSummary {
    if container {
        return CrypttabSummary::unknown(
            "Running in a container; the host owns the encrypted drives, so the unlock list is not judged."
                .to_string(),
        );
    }

    let path = root.join("etc/crypttab");
    let text = match std::fs::symlink_metadata(&path) {
        Err(_) => {
            return CrypttabSummary {
                state: CrypttabState::Healthy,
                detail: "No /etc/crypttab, so no encrypted drives are set to unlock at boot."
                    .to_string(),
                ..CrypttabSummary::default()
            };
        }
        Ok(meta) => {
            if meta.len() > MAX_FILE_BYTES {
                return CrypttabSummary::unknown(
                    "/etc/crypttab is too large to judge safely, so the unlock list cannot be verified."
                        .to_string(),
                );
            }
            match sys::read_capped(&path, MAX_FILE_BYTES) {
                Some(text) => text,
                None => {
                    return CrypttabSummary::unknown(
                        "/etc/crypttab could not be read, so the unlock list cannot be judged."
                            .to_string(),
                    );
                }
            }
        }
    };

    let listings = Listings {
        by_uuid: list_dir_lower(&root.join("dev/disk/by-uuid")),
        by_partuuid: list_dir_lower(&root.join("dev/disk/by-partuuid")),
        by_label: list_dir(&root.join("dev/disk/by-label")),
        by_partlabel: list_dir(&root.join("dev/disk/by-partlabel")),
        by_id: list_dir(&root.join("dev/disk/by-id")),
        mapper_open: list_dir(&root.join("dev/mapper")).unwrap_or_default(),
    };

    let mut faults: Vec<CrypttabFault> = Vec::new();
    let mut entries_total = 0usize;
    let mut entries_checked = 0usize;
    let mut entries_may_be_absent = 0usize;
    let mut unjudgeable = 0usize;
    let mut seen_targets: HashSet<String> = HashSet::new();

    for (index, raw) in text.lines().enumerate() {
        let line_no = index as u64 + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        entries_total += 1;
        if entries_total > MAX_ENTRIES {
            unjudgeable += 1;
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if !(2..=4).contains(&fields.len()) || fields[0].contains('/') {
            faults.push(CrypttabFault {
                kind: CrypttabFaultKind::UnreadableLine,
                line: line_no,
                target: None,
                subject: None,
                detail: format!(
                    "Line {} of /etc/crypttab does not have the shape the unlock step expects (target name, source device, then an optional key file and options, with no slash in the target name), so the line is skipped and the drive it names never unlocks.",
                    line_no
                ),
            });
            continue;
        }
        let entry = Entry {
            line: line_no,
            target: fields[0].to_string(),
            device: fields[1].to_string(),
            key_file: fields.get(2).map(|f| f.to_string()),
            options: fields
                .get(3)
                .map(|f| f.split(',').map(str::to_string).collect())
                .unwrap_or_default(),
        };

        if !seen_targets.insert(entry.target.clone()) {
            faults.push(fault(
                CrypttabFaultKind::DuplicateTarget,
                &entry,
                Some(entry.device.clone()),
                format!(
                    "Two lines in /etc/crypttab claim the target name {}, so only one of them can win and which one is easy to get wrong. Line {} names {}.",
                    entry.target, entry.line, entry.device
                ),
            ));
            continue;
        }

        let may_be_absent = entry.has_option("nofail") || entry.has_option("noauto");
        if may_be_absent {
            entries_may_be_absent += 1;
        }
        let noauto = entry.has_option("noauto");
        let already_open = listings.mapper_open.contains(&entry.target);

        // The source device.
        if already_open || may_be_absent {
            entries_checked += 1;
        } else {
            match device_present(root, &entry.device, &listings) {
                Some(true) => entries_checked += 1,
                Some(false) => {
                    entries_checked += 1;
                    faults.push(fault(
                        CrypttabFaultKind::MissingDevice,
                        &entry,
                        Some(entry.device.clone()),
                        format!(
                            "Line {} unlocks {} as {}, but that device is not present, and the line carries no nofail. At the next boot the machine waits for the device, then the unlock fails.",
                            entry.line, entry.device, entry.target
                        ),
                    ));
                }
                None => unjudgeable += 1,
            }
        }

        if noauto {
            continue;
        }

        // The key file. A keyscript or a token unlock
        // supplies the key some other way, so the key
        // field itself is not judged then.
        let key_supplied_elsewhere = entry.option_value("keyscript").is_some()
            || entry.option_value("tpm2-device").is_some()
            || entry.option_value("fido2-device").is_some()
            || entry.option_value("pkcs11-uri").is_some();
        if let Some(key) = &entry.key_file {
            if key_supplied_elsewhere {
                unjudgeable += 1;
            } else {
                match key_path_present(root, key) {
                    KeyVerdict::Deliberate => {}
                    KeyVerdict::Present => {}
                    KeyVerdict::Missing => faults.push(fault(
                        CrypttabFaultKind::MissingKeyFile,
                        &entry,
                        Some(key.clone()),
                        format!(
                            "Line {} unlocks {} with the key file {}, but that file does not exist. At the next boot the drive cannot open itself and the machine stops at a passphrase prompt instead.",
                            entry.line, entry.target, key
                        ),
                    )),
                    KeyVerdict::Unjudgeable => unjudgeable += 1,
                }
            }
        }

        // Detached header and unlock scripts named in
        // the options.
        if let Some(header) = entry.option_value("header") {
            match plain_path_present(root, header) {
                Some(true) => {}
                Some(false) => faults.push(fault(
                    CrypttabFaultKind::MissingHeader,
                    &entry,
                    Some(header.to_string()),
                    format!(
                        "Line {} unlocks {} with the detached header file {}, but that file does not exist. Without its header the drive cannot unlock at all, not even with the right passphrase.",
                        entry.line, entry.target, header
                    ),
                )),
                None => unjudgeable += 1,
            }
        }
        for script_option in ["keyscript", "check"] {
            if let Some(script) = entry.option_value(script_option) {
                match plain_path_present(root, script) {
                    Some(true) => {}
                    Some(false) => faults.push(fault(
                        CrypttabFaultKind::MissingScript,
                        &entry,
                        Some(script.to_string()),
                        format!(
                            "Line {} unlocks {} through the script {} named by {}=, but that script does not exist, so the unlock step fails when it reaches for it.",
                            entry.line, entry.target, script, script_option
                        ),
                    )),
                    None => unjudgeable += 1,
                }
            }
        }
    }

    faults.sort_by_key(|f| f.line);
    let hidden_faults = faults.len().saturating_sub(MAX_FAULTS);
    let boot_risk = faults.iter().any(|f| {
        matches!(
            f.kind,
            CrypttabFaultKind::MissingDevice
                | CrypttabFaultKind::MissingKeyFile
                | CrypttabFaultKind::MissingHeader
                | CrypttabFaultKind::MissingScript
        )
    });
    let state = if boot_risk {
        CrypttabState::Broken
    } else if !faults.is_empty() {
        CrypttabState::Degraded
    } else if entries_total > 0 && entries_checked == 0 {
        CrypttabState::Unknown
    } else {
        CrypttabState::Healthy
    };
    let fault_total = faults.len();
    faults.truncate(MAX_FAULTS);

    let detail = match state {
        CrypttabState::Healthy if entries_total == 0 => {
            "The unlock list names no encrypted drives to judge.".to_string()
        }
        CrypttabState::Healthy => {
            let mut text = format!(
                "All {} judged encrypted drive(s) in /etc/crypttab name devices that exist, with their key paths in place.",
                entries_checked
            );
            if unjudgeable > 0 {
                text.push_str(&format!(
                    " {} device(s) or path(s) could not be judged either way.",
                    unjudgeable
                ));
            }
            text
        }
        CrypttabState::Broken => {
            "An encrypted drive the boot unlocks, or the key that opens it, is missing, so the next boot can stall at a passphrase prompt or drop to an emergency shell."
                .to_string()
        }
        CrypttabState::Degraded => format!(
            "{} problem(s) in /etc/crypttab; the boot should still finish, but an unlock the list promises will not happen as written.",
            fault_total
        ),
        CrypttabState::Unknown => {
            "The encrypted drives in /etc/crypttab could not be judged against this machine."
                .to_string()
        }
    };

    CrypttabSummary {
        state,
        faults,
        hidden_faults,
        entries_total,
        entries_checked,
        entries_may_be_absent,
        unjudgeable,
        detail,
    }
}

fn fault(
    kind: CrypttabFaultKind,
    entry: &Entry,
    subject: Option<String>,
    detail: String,
) -> CrypttabFault {
    CrypttabFault {
        kind,
        line: entry.line,
        target: Some(clean(&entry.target)),
        subject: subject.map(|s| clean(&s)),
        detail: clean(&detail),
    }
}

/// Names from disk are sanitized and bounded before
/// they can reach a report.
fn clean(text: &str) -> String {
    sys::sanitize_display(text).chars().take(200).collect()
}

/// Whether the source device a line names is
/// present, when that can be judged. None means the
/// clinic cannot judge this device form, so it
/// stays quiet.
fn device_present(root: &Path, device: &str, listings: &Listings) -> Option<bool> {
    if let Some(uuid) = device.strip_prefix("UUID=") {
        return listings
            .by_uuid
            .as_ref()
            .map(|listed| listed.contains(&uuid.to_ascii_lowercase()));
    }
    if let Some(partuuid) = device.strip_prefix("PARTUUID=") {
        return listings
            .by_partuuid
            .as_ref()
            .map(|listed| listed.contains(&partuuid.to_ascii_lowercase()));
    }
    if let Some(label) = device.strip_prefix("LABEL=") {
        return listings
            .by_label
            .as_ref()
            .map(|listed| label_present(label, listed));
    }
    if let Some(label) = device.strip_prefix("PARTLABEL=") {
        return listings
            .by_partlabel
            .as_ref()
            .map(|listed| label_present(label, listed));
    }
    if let Some(id) = device.strip_prefix("ID=") {
        return listings.by_id.as_ref().map(|listed| listed.contains(id));
    }
    if !device.starts_with('/')
        || device.contains('\\')
        || device.split('/').any(|part| part == "..")
    {
        return None;
    }
    if let Some(rest) = device.strip_prefix("/dev/") {
        // Layered devices other boot steps assemble
        // first: device-mapper and LVM paths, RAID
        // arrays. They can be absent now and present
        // at unlock time, so they are not judged.
        if rest.starts_with("mapper/")
            || rest.starts_with("md")
            || rest.starts_with("dm-")
            || (rest.contains('/') && !rest.starts_with("disk/"))
        {
            return None;
        }
        if let Some(disk_rest) = rest.strip_prefix("disk/") {
            // A stable-link path is judged only when
            // its listing folder exists.
            let folder = disk_rest.split('/').next().unwrap_or_default();
            if !root.join("dev/disk").join(folder).is_dir() {
                return None;
            }
        }
        return Some(path_exists(root, device));
    }
    // A LUKS container file on a filesystem. One on
    // a removable mount may simply not be plugged
    // in, so it is not judged.
    if on_removable_mount(device) {
        return None;
    }
    Some(path_exists(root, device))
}

/// by-label listings escape spaces as \x20 (and
/// other awkward bytes the same way); accept the
/// plain spelling and the escaped one.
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

enum KeyVerdict {
    /// `none`, `-`, or a random device: a deliberate
    /// passphrase or random-key setup.
    Deliberate,
    Present,
    Missing,
    Unjudgeable,
}

fn key_path_present(root: &Path, key: &str) -> KeyVerdict {
    if matches!(key, "none" | "-" | "/dev/urandom" | "/dev/random") {
        return KeyVerdict::Deliberate;
    }
    // The colon form names a key file on a device
    // that is mounted to reach it; whether it will
    // be there at boot cannot be judged from here.
    if key.contains(':') {
        return KeyVerdict::Unjudgeable;
    }
    match plain_path_present(root, key) {
        Some(true) => KeyVerdict::Present,
        Some(false) => KeyVerdict::Missing,
        None => KeyVerdict::Unjudgeable,
    }
}

/// Whether a plain absolute path on this machine
/// exists, when that can be judged. Relative paths,
/// escaped spellings, removable-mount paths, and
/// layered device paths are unjudgeable.
fn plain_path_present(root: &Path, path: &str) -> Option<bool> {
    if !path.starts_with('/')
        || path.contains('\\')
        || path.split('/').any(|part| part == "..")
        || on_removable_mount(path)
    {
        return None;
    }
    if let Some(rest) = path.strip_prefix("/dev/") {
        if rest.contains('/') {
            return None;
        }
    }
    Some(path_exists(root, path))
}

fn on_removable_mount(path: &str) -> bool {
    path.starts_with("/media/") || path.starts_with("/run/media/") || path.starts_with("/mnt/")
}

/// Existence of an absolute path under the root,
/// without following the path out of the root: the
/// components are joined one by one and parent
/// references make the path unjudgeable upstream by
/// simply never matching a real file here. A
/// dangling link counts as missing, because the
/// unlock step would find nothing to read.
fn path_exists(root: &Path, absolute: &str) -> bool {
    let mut path = root.to_path_buf();
    for part in absolute.split('/').filter(|p| !p.is_empty()) {
        if part == ".." {
            return false;
        }
        path.push(part);
    }
    path.exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(crypttab: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "etc/crypttab", crypttab);
        // One known LUKS device in the listings.
        write(dir.path(), "dev/disk/by-uuid/1111-aaaa", "");
        write(dir.path(), "dev/disk/by-partuuid/2222-bbbb", "");
        write(dir.path(), "dev/disk/by-label/data", "");
        std::fs::create_dir_all(dir.path().join("dev/mapper")).unwrap();
        dir
    }

    fn write(root: &Path, rel: &str, body: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
    }

    fn run(dir: &tempfile::TempDir) -> CrypttabSummary {
        evaluate(dir.path(), false)
    }

    #[test]
    fn sound_list_is_healthy() {
        let dir = fixture(
            "# drives\nroot UUID=1111-AAAA none luks\nswap PARTUUID=2222-bbbb /dev/urandom swap\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, CrypttabState::Healthy);
        assert_eq!(s.entries_total, 2);
        assert_eq!(s.entries_checked, 2);
        assert!(s.faults.is_empty());
    }

    #[test]
    fn missing_device_breaks() {
        let dir = fixture("data UUID=9999-zzzz /etc/keyfile luks\n");
        write(dir.path(), "etc/keyfile", "not read");
        let s = run(&dir);
        assert_eq!(s.state, CrypttabState::Broken);
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.faults[0].kind, CrypttabFaultKind::MissingDevice);
        assert_eq!(s.faults[0].target.as_deref(), Some("data"));
        assert_eq!(s.faults[0].subject.as_deref(), Some("UUID=9999-zzzz"));
    }

    #[test]
    fn nofail_and_noauto_excuse_absent_drives() {
        let dir = fixture(
            "usb UUID=9999-zzzz none nofail\narchive UUID=8888-yyyy /etc/gone-key noauto\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, CrypttabState::Healthy);
        assert_eq!(s.entries_may_be_absent, 2);
        assert!(s.faults.is_empty());
    }

    #[test]
    fn already_open_target_proves_its_device() {
        let dir = fixture("data UUID=9999-zzzz none luks\n");
        write(dir.path(), "dev/mapper/data", "");
        let s = run(&dir);
        assert_eq!(s.state, CrypttabState::Healthy);
        assert!(s.faults.is_empty());
    }

    #[test]
    fn missing_key_file_breaks_but_passphrase_and_token_stay_quiet() {
        let dir = fixture(
            "data UUID=1111-aaaa /etc/luks/data.key luks\nroot LABEL=data none luks\nvault PARTUUID=2222-bbbb /etc/gone.key tpm2-device=auto\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, CrypttabState::Broken);
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.faults[0].kind, CrypttabFaultKind::MissingKeyFile);
        assert_eq!(s.unjudgeable, 1);
    }

    #[test]
    fn key_file_present_and_removable_key_unjudgeable() {
        let dir = fixture(
            "data UUID=1111-aaaa /etc/luks/data.key luks\nusb LABEL=data /media/usb/key luks\n",
        );
        write(dir.path(), "etc/luks/data.key", "not read");
        let s = run(&dir);
        assert_eq!(s.state, CrypttabState::Healthy);
        assert_eq!(s.unjudgeable, 1);
    }

    #[test]
    fn missing_header_and_script_break() {
        let dir = fixture(
            "data UUID=1111-aaaa none header=/etc/luks/data.header\nvault LABEL=data none keyscript=/lib/cryptsetup/scripts/gone\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, CrypttabState::Broken);
        let kinds: Vec<CrypttabFaultKind> = s.faults.iter().map(|f| f.kind).collect();
        assert_eq!(
            kinds,
            vec![
                CrypttabFaultKind::MissingHeader,
                CrypttabFaultKind::MissingScript
            ]
        );
    }

    #[test]
    fn duplicate_target_and_unreadable_line_degrade() {
        let dir = fixture(
            "data UUID=1111-aaaa none luks\ndata LABEL=data none luks\njustonefield\na/b UUID=1111-aaaa none luks extra\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, CrypttabState::Degraded);
        let kinds: Vec<CrypttabFaultKind> = s.faults.iter().map(|f| f.kind).collect();
        assert_eq!(
            kinds,
            vec![
                CrypttabFaultKind::DuplicateTarget,
                CrypttabFaultKind::UnreadableLine,
                CrypttabFaultKind::UnreadableLine
            ]
        );
        assert_eq!(s.entries_total, 4);
    }

    #[test]
    fn layered_devices_are_unjudgeable_never_missing() {
        let dir = fixture(
            "data /dev/mapper/vg-data none luks\nvault /dev/vg/vault none luks\nraid /dev/md0 none luks\n",
        );
        let s = run(&dir);
        assert!(s.faults.is_empty());
        assert_eq!(s.unjudgeable, 3);
        // Nothing could be judged, so no clean bill.
        assert_eq!(s.state, CrypttabState::Unknown);
    }

    #[test]
    fn plain_device_path_and_container_file_are_judged() {
        let dir = fixture("data /dev/sdz9 none luks\nvault /srv/vault.img none luks\n");
        let s = run(&dir);
        assert_eq!(s.state, CrypttabState::Broken);
        assert_eq!(s.faults.len(), 2);
        assert!(s
            .faults
            .iter()
            .all(|f| f.kind == CrypttabFaultKind::MissingDevice));
    }

    #[test]
    fn missing_listing_makes_uuid_unjudgeable() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "etc/crypttab",
            "data UUID=9999-zzzz none luks\n",
        );
        let s = run(&dir);
        assert!(s.faults.is_empty());
        assert_eq!(s.unjudgeable, 1);
        assert_eq!(s.state, CrypttabState::Unknown);
    }

    #[test]
    fn no_file_and_empty_file_are_healthy() {
        let dir = tempfile::tempdir().unwrap();
        let s = run(&dir);
        assert_eq!(s.state, CrypttabState::Healthy);
        assert_eq!(s.entries_total, 0);
        assert!(s.detail.contains("No /etc/crypttab"));

        write(dir.path(), "etc/crypttab", "# nothing here\n\n");
        let s = run(&dir);
        assert_eq!(s.state, CrypttabState::Healthy);
        assert_eq!(s.entries_total, 0);
    }

    #[test]
    fn container_is_unknown() {
        let dir = fixture("data UUID=9999-zzzz none luks\n");
        let s = evaluate(dir.path(), true);
        assert_eq!(s.state, CrypttabState::Unknown);
        assert!(s.faults.is_empty());
    }

    #[test]
    fn fault_cap_counts_hidden() {
        let mut text = String::new();
        for i in 0..13 {
            text.push_str(&format!("drive{} UUID=9999-{:04} none luks\n", i, i));
        }
        let dir = fixture(&text);
        let s = run(&dir);
        assert_eq!(s.faults.len(), 10);
        assert_eq!(s.hidden_faults, 3);
        assert_eq!(s.fault_count(), 13);
    }

    #[test]
    fn hostile_names_are_sanitized() {
        let dir = fixture("da\u{7}ta UUID=9999-zzzz none luks\n");
        let s = run(&dir);
        assert_eq!(s.faults.len(), 1);
        assert!(!s.faults[0].detail.contains('\u{7}'));
        assert!(!s.faults[0].target.as_deref().unwrap().contains('\u{7}'));
    }
}
