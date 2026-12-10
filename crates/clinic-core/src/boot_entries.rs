//! Firmware boot entries: will the next power-on find a
//! boot loader?
//!
//! On a machine that boots with UEFI firmware, the
//! firmware keeps a list of boot entries in its own
//! variables (BootOrder plus one Boot#### variable per
//! entry). Each entry names a partition and a boot loader
//! file on it, such as \EFI\ubuntu\shimx64.efi on the EFI
//! system partition. At power-on the firmware tries the
//! entries in order until one starts.
//!
//! The list goes stale quietly. A distro is removed but
//! its entry stays, the EFI system partition is
//! reformatted, a folder under EFI is deleted during
//! cleanup, and nothing complains while the machine
//! runs. At the next power-on the firmware tries a file
//! that is not there: at best it falls through to another
//! system (the dual-boot machine that suddenly starts
//! Windows), at worst no entry starts and the machine
//! lands in the firmware setup with no explanation.
//!
//! This module reads the variables the kernel exposes
//! under /sys/firmware/efi/efivars and judges only what
//! the evidence proves. An entry is judged when it is
//! active, listed in BootOrder, and its partition GUID
//! matches an EFI system partition mounted right now, so
//! the loader file's presence can be checked on the very
//! partition the firmware would read (FAT names match
//! case-insensitively, as the firmware reads them). An
//! entry pointing at a disk that is not mounted, a
//! network boot entry, or an entry the parser cannot
//! read is unverifiable and never scores: the firmware
//! may still start it, and the clinic does not guess.
//! Inactive entries are deliberate and stay quiet. A
//! BootOrder number with no matching entry variable is
//! a dangling reference the firmware skips, reported as
//! the minor fault it is.
//!
//! The boot-entries check scores the provable faults;
//! `clinic boot` carries the same summary next to the
//! boot timing, because the next power-on is where a
//! dead entry lands.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;
use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The boot
/// report treats this exact text as "not collected".
pub const NOT_COLLECTED: &str = "Firmware boot entries were not collected for this report.";

/// The UEFI global variable namespace. BootOrder,
/// BootCurrent, and the Boot#### entries live in it.
const GLOBAL_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// Bytes of attribute header before a variable's value.
const EFIVAR_HEADER: usize = 4;

/// A variable file larger than this is not a boot entry
/// the specification describes.
const EFIVAR_CAP: u64 = 64 * 1024;

/// Boot entry variables examined at most. Firmware
/// lists are short; a longer one has a bigger story.
const MAX_ENTRIES: usize = 64;

/// Entry rows kept in the summary.
const MAX_ROWS: usize = 24;

/// Directory entries read while resolving one loader
/// path component on the EFI system partition.
const DIR_CAP: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BootEntriesState {
    /// Every judged entry in the boot order points at a
    /// loader file that exists.
    Sound,
    /// A boot entry points at a missing loader, or the
    /// boot order names an entry that does not exist,
    /// but another entry can still start the machine.
    Degraded,
    /// Every entry the firmware would try was judged
    /// and none points at a loader that exists: the
    /// next power-on can land in the firmware setup.
    Broken,
    /// The machine does not boot with UEFI firmware, so
    /// firmware boot entries do not apply to it.
    NotUefi,
    /// The entries could not be judged: the variable
    /// store is unreadable, the boot order is missing,
    /// no entry matched a mounted EFI system partition,
    /// or a container runtime owns the firmware.
    Unknown,
}

impl BootEntriesState {
    pub fn label(&self) -> &'static str {
        match self {
            BootEntriesState::Sound => "sound",
            BootEntriesState::Degraded => "partly broken",
            BootEntriesState::Broken => "broken",
            BootEntriesState::NotUefi => "not a UEFI machine",
            BootEntriesState::Unknown => "could not be verified",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BootEntryStatus {
    /// The loader file exists on the partition the
    /// entry names.
    Ok,
    /// The loader file is not on the partition the
    /// entry names.
    Missing,
    /// The entry could not be judged: its partition is
    /// not mounted, it names no loader file (network
    /// boot), or it could not be read.
    Unverifiable,
    /// The entry is switched off; the firmware skips
    /// it, so it is not judged.
    Inactive,
    /// The boot order names this entry number, but no
    /// entry variable exists for it.
    Dangling,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootEntry {
    /// The entry number: Boot0003 is number 3.
    pub number: u16,
    /// The entry's label as the firmware stores it,
    /// sanitized for display. Null for a dangling boot
    /// order reference, which has no entry to read.
    pub description: Option<String>,
    /// Whether the firmware will try this entry.
    pub active: bool,
    /// 1-based position in the boot order. Null when
    /// the entry is not listed there (rows only carry
    /// listed entries, so this is null only in
    /// principle).
    pub order_position: Option<usize>,
    /// The loader file the entry names, as stored
    /// (backslashes, relative to the partition root).
    /// Null when the entry names no file.
    pub loader_path: Option<String>,
    pub status: BootEntryStatus,
    /// Plain-language statement of the verdict.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootEntriesSummary {
    pub state: BootEntriesState,
    /// Boot#### entry variables read.
    pub entries_total: usize,
    /// Entries the boot order lists.
    pub entries_in_order: usize,
    /// Listed entries whose loader file could be
    /// judged (present or proven missing).
    pub entries_checked: usize,
    /// Listed entries that could not be judged, counted
    /// so the quiet is explained.
    pub entries_unverifiable: usize,
    /// The boot order as the firmware will try it,
    /// dangling references included.
    pub entries: Vec<BootEntry>,
    /// Entry rows beyond the kept cap.
    pub entries_hidden: usize,
    pub container: bool,
    pub detail: String,
}

impl Default for BootEntriesSummary {
    fn default() -> Self {
        BootEntriesSummary {
            state: BootEntriesState::Unknown,
            entries_total: 0,
            entries_in_order: 0,
            entries_checked: 0,
            entries_unverifiable: 0,
            entries: Vec::new(),
            entries_hidden: 0,
            container: false,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

/// One boot entry variable, as read and parsed.
/// `loader_present` is the file verdict from the
/// mounted partition: Some(true) or Some(false) only
/// when the entry's partition GUID matched a mounted
/// EFI system partition and the file could be looked
/// for there; None when the entry cannot be judged.
#[derive(Debug, Clone, Default)]
pub struct RawBootEntry {
    pub number: u16,
    pub active: bool,
    pub description: String,
    pub loader_path: Option<String>,
    pub loader_present: Option<bool>,
    /// The partition GUID from the hard-drive node,
    /// when it carries one. Used to match the entry to
    /// a mounted partition; not part of the summary
    /// contract.
    pub partition_guid: Option<String>,
}

/// Evidence gathered from the system, before
/// classification. Kept separate so the classification
/// is a pure function tests can drive with fixtures.
#[derive(Debug, Default)]
pub struct BootEntriesEvidence {
    pub container: bool,
    /// /sys/firmware/efi exists: the machine booted
    /// with UEFI firmware.
    pub uefi: bool,
    /// The efivars store is present under the EFI
    /// directory.
    pub efivars_present: bool,
    /// The BootOrder list. None when the variable is
    /// missing or unreadable.
    pub boot_order: Option<Vec<u16>>,
    pub entries: Vec<RawBootEntry>,
    /// An EFI system partition (a mounted vfat
    /// filesystem) was found, so loader files could be
    /// looked for at all.
    pub esp_mounted: bool,
}

/// Collect the boot entries summary from the real
/// system.
pub fn collect_boot_entries() -> BootEntriesSummary {
    classify(&collect_evidence(Path::new("/"), in_container()))
}

pub fn collect_evidence(root: &Path, container: bool) -> BootEntriesEvidence {
    let efi = root.join("sys/firmware/efi");
    let efivars = efi.join("efivars");
    let uefi = efi.is_dir();
    let efivars_present = efivars.is_dir();

    let boot_order = read_var(&efivars, "BootOrder").and_then(|b| parse_boot_order(&b));

    let esp = esp_mounts(root);
    let esp_mounted = !esp.is_empty();

    let mut entries = Vec::new();
    if efivars_present {
        if let Ok(dir) = std::fs::read_dir(&efivars) {
            let mut names: Vec<String> = dir
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| entry_number(n).is_some())
                .collect();
            names.sort();
            for name in names.into_iter().take(MAX_ENTRIES) {
                let Some(number) = entry_number(&name) else {
                    continue;
                };
                let Some(bytes) = read_file_capped(&efivars.join(&name)) else {
                    entries.push(RawBootEntry {
                        number,
                        ..Default::default()
                    });
                    continue;
                };
                let mut raw = parse_load_option(number, &bytes).unwrap_or(RawBootEntry {
                    number,
                    ..Default::default()
                });
                raw.loader_present = loader_verdict(&esp, &raw);
                entries.push(raw);
            }
        }
    }

    BootEntriesEvidence {
        container,
        uefi,
        efivars_present,
        boot_order,
        entries,
        esp_mounted,
    }
}

/// The entry number of a Boot#### variable file name,
/// or None for any other variable.
fn entry_number(name: &str) -> Option<u16> {
    let rest = name.strip_prefix("Boot")?;
    let (digits, guid) = rest.split_once('-')?;
    if digits.len() != 4 || guid != GLOBAL_GUID {
        return None;
    }
    u16::from_str_radix(digits, 16).ok()
}

/// Read one firmware variable's bytes (header
/// included). None when it is missing or unreadable.
fn read_var(efivars: &Path, name: &str) -> Option<Vec<u8>> {
    read_file_capped(&efivars.join(format!("{}-{}", name, GLOBAL_GUID)))
}

fn read_file_capped(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(EFIVAR_CAP).read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// Parse BootOrder: a list of 16-bit entry numbers
/// after the attribute header. A trailing half number
/// means the variable is malformed and proves nothing.
pub fn parse_boot_order(bytes: &[u8]) -> Option<Vec<u16>> {
    let data = bytes.get(EFIVAR_HEADER..)?;
    if data.len() % 2 != 0 {
        return None;
    }
    Some(
        data.as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect(),
    )
}

/// Parse one EFI_LOAD_OPTION: attributes, the file
/// path list length, a null-terminated UTF-16 label,
/// then the device path. The hard-drive node carries
/// the partition GUID and the file-path node the
/// loader file; both are extracted. A malformed option
/// returns None: the entry then reads as unverifiable,
/// never as broken.
pub fn parse_load_option(number: u16, bytes: &[u8]) -> Option<RawBootEntry> {
    let data = bytes.get(EFIVAR_HEADER..)?;
    if data.len() < 6 {
        return None;
    }
    let attributes = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let fpl_len = u16::from_le_bytes([data[4], data[5]]) as usize;
    // LOAD_OPTION_ACTIVE is bit 0. Other bits (force
    // reconnect, hidden) do not change whether the
    // firmware tries the entry; hidden entries still
    // boot, they only hide from menus.
    let active = attributes & 1 == 1;

    let (description, after_desc) = read_utf16z(&data[6..])?;
    let fpl = data.get(6 + after_desc..6 + after_desc + fpl_len)?;
    let (guid, loader) = parse_device_path(fpl)?;

    Some(RawBootEntry {
        number,
        active,
        description: cap_text(&sys::sanitize_display(&description), 120),
        loader_path: loader.map(|p| cap_text(&sys::sanitize_display(&p), 240)),
        loader_present: None,
        partition_guid: guid,
    })
}

/// Read a null-terminated UTF-16 string. Returns the
/// text and the bytes consumed including the
/// terminator.
fn read_utf16z(bytes: &[u8]) -> Option<(String, usize)> {
    let mut units = Vec::new();
    let mut i = 0;
    loop {
        let lo = *bytes.get(i)?;
        let hi = *bytes.get(i + 1)?;
        let unit = u16::from_le_bytes([lo, hi]);
        i += 2;
        if unit == 0 {
            break;
        }
        units.push(unit);
        if units.len() > 512 {
            return None;
        }
    }
    Some((String::from_utf16_lossy(&units), i))
}

/// Walk a device path: returns the partition GUID of
/// the hard-drive node (when it carries a GPT GUID)
/// and the loader path of the file-path node. Any
/// malformed node fails the whole path: a half-read
/// path proves nothing.
fn parse_device_path(fpl: &[u8]) -> Option<(Option<String>, Option<String>)> {
    let mut guid = None;
    let mut loader = None;
    let mut i = 0;
    loop {
        let node_type = *fpl.get(i)?;
        let sub_type = *fpl.get(i + 1)?;
        let len = u16::from_le_bytes([*fpl.get(i + 2)?, *fpl.get(i + 3)?]) as usize;
        if len < 4 || i + len > fpl.len() {
            return None;
        }
        let node = &fpl[i..i + len];
        match (node_type, sub_type) {
            // End of the device path.
            (0x7f, 0xff) => break,
            // Hard drive: partition number (4), start
            // (8), size (8), signature (16), format
            // (1), signature type (1). Type 2 is a GPT
            // partition GUID.
            (0x04, 0x01) => {
                if len < 42 {
                    return None;
                }
                if node[41] == 2 {
                    guid = Some(format_guid(&node[24..40]));
                }
            }
            // File path: a null-terminated UTF-16 path.
            (0x04, 0x04) => {
                let (path, _) = read_utf16z(&node[4..])?;
                loader = Some(path);
            }
            _ => {}
        }
        i += len;
        if i > fpl.len() {
            return None;
        }
    }
    Some((guid, loader))
}

/// Format a GPT GUID from its stored bytes: the first
/// three fields are little-endian.
fn format_guid(bytes: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u16::from_le_bytes([bytes[4], bytes[5]]),
        u16::from_le_bytes([bytes[6], bytes[7]]),
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

/// One mounted EFI system partition: its partition
/// GUID (when it can be named) and where it is
/// mounted.
#[derive(Debug, Clone)]
struct EspMount {
    partuuid: Option<String>,
    mountpoint: PathBuf,
}

/// Find mounted vfat filesystems and name each by its
/// partition GUID through /dev/disk/by-partuuid, so a
/// boot entry can be matched to the partition it
/// names.
fn esp_mounts(root: &Path) -> Vec<EspMount> {
    let mut mounts = Vec::new();
    let Ok(text) = std::fs::read_to_string(root.join("proc/mounts")) else {
        return mounts;
    };
    // Canonical device path -> partition GUID.
    let mut by_device: HashMap<PathBuf, String> = HashMap::new();
    let links = root.join("dev/disk/by-partuuid");
    if let Ok(dir) = std::fs::read_dir(&links) {
        for entry in dir.flatten().take(1024) {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if let Ok(target) = std::fs::canonicalize(entry.path()) {
                by_device.insert(target, name);
            }
        }
    }
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(source), Some(mountpoint), Some(fstype)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if fstype != "vfat" {
            continue;
        }
        let partuuid = std::fs::canonicalize(root.join(source.trim_start_matches('/')))
            .ok()
            .and_then(|dev| by_device.get(&dev).cloned());
        mounts.push(EspMount {
            partuuid,
            mountpoint: root.join(mountpoint.trim_start_matches('/')),
        });
    }
    mounts
}

/// Judge one entry's loader file: Some(true/false)
/// only when the entry names a partition GUID that
/// matches a mounted EFI system partition and the
/// file could be looked for there.
fn loader_verdict(esp: &[EspMount], raw: &RawBootEntry) -> Option<bool> {
    let guid = raw.partition_guid.as_ref()?;
    let loader = raw.loader_path.as_ref()?;
    let mount = esp
        .iter()
        .find(|m| m.partuuid.as_deref() == Some(guid.as_str()))?;
    file_exists_case_insensitive(&mount.mountpoint, loader)
}

/// Look for a loader file under a mountpoint the way
/// the firmware reads FAT: components match
/// case-insensitively. Some(false) only when a
/// directory was read and the component is not in it;
/// an unreadable directory proves nothing.
fn file_exists_case_insensitive(base: &Path, loader: &str) -> Option<bool> {
    let mut current = base.to_path_buf();
    let mut components = 0;
    for part in loader.split(['\\', '/']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        components += 1;
        if components > 16 {
            return None;
        }
        let dir = std::fs::read_dir(&current).ok()?;
        let mut found = None;
        for entry in dir.flatten().take(DIR_CAP) {
            if entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case(part)
            {
                found = Some(entry.path());
                break;
            }
        }
        match found {
            Some(path) => current = path,
            None => return Some(false),
        }
    }
    if components == 0 {
        return None;
    }
    Some(current.is_file())
}

fn cap_text(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max).collect();
    out.push_str("...");
    out
}

/// Judge the evidence. Only a state the variables and
/// the mounted partition prove is claimed; everything
/// else is unknown with the reason named.
pub fn classify(ev: &BootEntriesEvidence) -> BootEntriesSummary {
    let mut summary = BootEntriesSummary {
        entries_total: ev.entries.len(),
        container: ev.container,
        ..Default::default()
    };

    if ev.container {
        summary.detail =
            "running in a container; the host owns the firmware and its boot entries".to_string();
        return summary;
    }
    if !ev.uefi {
        summary.state = BootEntriesState::NotUefi;
        summary.detail =
            "this machine does not boot with UEFI firmware, so firmware boot entries do not apply to it"
                .to_string();
        return summary;
    }
    if !ev.efivars_present {
        summary.detail = "the firmware variable store (efivarfs) is not mounted, so the boot entries cannot be read".to_string();
        return summary;
    }
    let Some(order) = &ev.boot_order else {
        summary.detail =
            "the firmware boot order (BootOrder) could not be read, so the entries the firmware will try cannot be proven"
                .to_string();
        return summary;
    };

    let by_number: HashMap<u16, &RawBootEntry> = ev.entries.iter().map(|e| (e.number, e)).collect();

    let mut rows: Vec<BootEntry> = Vec::new();
    let mut ok = 0usize;
    let mut missing = 0usize;
    let mut dangling = 0usize;
    let mut unverifiable = 0usize;

    for (index, number) in order.iter().enumerate() {
        let position = index + 1;
        let Some(raw) = by_number.get(number) else {
            dangling += 1;
            rows.push(BootEntry {
                number: *number,
                description: None,
                active: false,
                order_position: Some(position),
                loader_path: None,
                status: BootEntryStatus::Dangling,
                detail: format!(
                    "The boot order lists entry Boot{:04X} at position {}, but no such entry exists; the firmware skips it.",
                    number, position
                ),
            });
            continue;
        };
        let (status, detail) = if !raw.active {
            (
                BootEntryStatus::Inactive,
                format!(
                    "Entry Boot{:04X} ({}) is switched off, so the firmware skips it.",
                    number, raw.description
                ),
            )
        } else {
            match raw.loader_present {
                Some(true) => {
                    ok += 1;
                    (
                        BootEntryStatus::Ok,
                        format!(
                            "Entry Boot{:04X} ({}) points at {}, which exists on its EFI system partition.",
                            number,
                            raw.description,
                            raw.loader_path.as_deref().unwrap_or("its loader")
                        ),
                    )
                }
                Some(false) => {
                    missing += 1;
                    (
                        BootEntryStatus::Missing,
                        format!(
                            "Entry Boot{:04X} ({}) points at {}, which is not on its EFI system partition.",
                            number,
                            raw.description,
                            raw.loader_path.as_deref().unwrap_or("its loader")
                        ),
                    )
                }
                None => {
                    unverifiable += 1;
                    (
                        BootEntryStatus::Unverifiable,
                        format!(
                            "Entry Boot{:04X} ({}) could not be judged: its partition is not mounted here, or it names no loader file.",
                            number, raw.description
                        ),
                    )
                }
            }
        };
        rows.push(BootEntry {
            number: *number,
            description: Some(raw.description.clone()),
            active: raw.active,
            order_position: Some(position),
            loader_path: raw.loader_path.clone(),
            status,
            detail,
        });
    }

    summary.entries_in_order = order.len();
    summary.entries_checked = ok + missing;
    summary.entries_unverifiable = unverifiable;
    summary.entries_hidden = rows.len().saturating_sub(MAX_ROWS);
    summary.entries = rows.into_iter().take(MAX_ROWS).collect();

    if summary.entries_checked == 0 && dangling == 0 {
        summary.detail = if ev.esp_mounted {
            "no boot entry could be matched to a mounted EFI system partition, so no loader file could be judged".to_string()
        } else {
            "the EFI system partition is not mounted, so boot loader files cannot be checked"
                .to_string()
        };
        return summary;
    }

    if missing > 0 && ok == 0 && unverifiable == 0 {
        summary.state = BootEntriesState::Broken;
        summary.detail = format!(
            "every boot entry the firmware would try points at a loader file that is not there ({} missing{}), so the next power-on can land in the firmware setup",
            missing,
            if dangling > 0 {
                format!(", {} dangling boot order reference(s)", dangling)
            } else {
                String::new()
            }
        );
    } else if missing > 0 || dangling > 0 {
        summary.state = BootEntriesState::Degraded;
        let mut faults: Vec<String> = Vec::new();
        if missing > 0 {
            faults.push(format!(
                "{} boot entr{} point{} at a missing loader",
                missing,
                if missing == 1 { "y" } else { "ies" },
                if missing == 1 { "s" } else { "" }
            ));
        }
        if dangling > 0 {
            faults.push(format!(
                "{} boot order reference(s) name an entry that does not exist",
                dangling
            ));
        }
        summary.detail = format!(
            "{}, but the machine still has a way to start",
            faults.join(" and ")
        );
    } else {
        summary.state = BootEntriesState::Sound;
        summary.detail = format!(
            "every judged boot entry points at a loader file that exists ({} checked{})",
            summary.entries_checked,
            if unverifiable > 0 {
                format!(", {} could not be judged", unverifiable)
            } else {
                String::new()
            }
        );
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16z(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for unit in text.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
        out
    }

    /// Build a load option the way firmware stores it:
    /// header, attributes, path length, label, then a
    /// hard-drive node, a file-path node, and the end
    /// node.
    fn load_option(active: bool, label: &str, guid: [u8; 16], loader: &str) -> Vec<u8> {
        let mut path = Vec::new();
        // Hard-drive node, 42 bytes.
        path.extend_from_slice(&[0x04, 0x01, 42, 0]);
        path.extend_from_slice(&1u32.to_le_bytes());
        path.extend_from_slice(&2048u64.to_le_bytes());
        path.extend_from_slice(&1048576u64.to_le_bytes());
        path.extend_from_slice(&guid);
        path.extend_from_slice(&[2, 2]);
        // File-path node.
        let fp = utf16z(loader);
        let len = (4 + fp.len()) as u16;
        path.extend_from_slice(&[0x04, 0x04]);
        path.extend_from_slice(&len.to_le_bytes());
        path.extend_from_slice(&fp);
        // End node.
        path.extend_from_slice(&[0x7f, 0xff, 4, 0]);

        let mut out = vec![0x07, 0, 0, 0];
        out.extend_from_slice(&(active as u32).to_le_bytes());
        out.extend_from_slice(&(path.len() as u16).to_le_bytes());
        out.extend_from_slice(&utf16z(label));
        out.extend_from_slice(&path);
        out
    }

    const GUID_BYTES: [u8; 16] = [
        0x2a, 0x1f, 0x3c, 0x4d, 0x5e, 0x6f, 0x7a, 0x8b, 0x9c, 0x0d, 0x1e, 0x2f, 0x3a, 0x4b, 0x5c,
        0x6d,
    ];

    #[test]
    fn guid_formats_little_endian_fields() {
        assert_eq!(
            format_guid(&GUID_BYTES),
            "4d3c1f2a-6f5e-8b7a-9c0d-1e2f3a4b5c6d"
        );
    }

    #[test]
    fn parse_load_option_reads_label_guid_and_loader() {
        let bytes = load_option(true, "ubuntu", GUID_BYTES, "\\EFI\\ubuntu\\shimx64.efi");
        let raw = parse_load_option(3, &bytes).expect("parses");
        assert_eq!(raw.number, 3);
        assert!(raw.active);
        assert_eq!(raw.description, "ubuntu");
        assert_eq!(
            raw.loader_path.as_deref(),
            Some("\\EFI\\ubuntu\\shimx64.efi")
        );
        assert_eq!(
            raw.partition_guid.as_deref(),
            Some("4d3c1f2a-6f5e-8b7a-9c0d-1e2f3a4b5c6d")
        );

        let off = load_option(false, "old", GUID_BYTES, "\\EFI\\old\\boot.efi");
        assert!(!parse_load_option(4, &off).unwrap().active);
    }

    #[test]
    fn parse_load_option_rejects_malformed_options() {
        assert!(parse_load_option(1, &[]).is_none());
        assert!(parse_load_option(1, &[0x07, 0, 0, 0, 1, 0]).is_none());
        // Label never terminates.
        let mut bytes = load_option(true, "x", GUID_BYTES, "\\EFI\\x.efi");
        bytes.truncate(12);
        assert!(parse_load_option(1, &bytes).is_none());
        // A node length that overruns the path list:
        // header (4) + attributes (4) + path length (2)
        // + label "x" (4) puts the first node's length
        // bytes at offset 16.
        let mut bytes = load_option(true, "x", GUID_BYTES, "\\EFI\\x.efi");
        bytes[16] = 0xff;
        assert!(parse_load_option(1, &bytes).is_none());
    }

    #[test]
    fn parse_boot_order_reads_numbers() {
        let mut bytes = vec![0x07, 0, 0, 0];
        bytes.extend_from_slice(&3u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(parse_boot_order(&bytes), Some(vec![3, 0]));
        bytes.push(1);
        assert_eq!(parse_boot_order(&bytes), None);
        assert_eq!(parse_boot_order(&[0x07, 0]), None);
    }

    #[test]
    fn entry_number_matches_only_boot_variables() {
        assert_eq!(entry_number(&format!("Boot0003-{}", GLOBAL_GUID)), Some(3));
        assert_eq!(entry_number(&format!("Boot000A-{}", GLOBAL_GUID)), Some(10));
        assert_eq!(entry_number(&format!("BootOrder-{}", GLOBAL_GUID)), None);
        assert_eq!(entry_number("Boot0003-other-guid"), None);
        assert_eq!(entry_number("SecureBoot-x"), None);
    }

    fn raw(number: u16, active: bool, present: Option<bool>) -> RawBootEntry {
        RawBootEntry {
            number,
            active,
            description: format!("entry {}", number),
            loader_path: Some("\\EFI\\x\\shimx64.efi".to_string()),
            loader_present: present,
            partition_guid: Some("4d3c1f2a-6f5e-8b7a-9c0d-1e2f3a4b5c6d".to_string()),
        }
    }

    fn ev() -> BootEntriesEvidence {
        BootEntriesEvidence {
            container: false,
            uefi: true,
            efivars_present: true,
            boot_order: Some(vec![0, 1]),
            entries: vec![raw(0, true, Some(true)), raw(1, true, Some(true))],
            esp_mounted: true,
        }
    }

    #[test]
    fn sound_when_every_judged_loader_exists() {
        let s = classify(&ev());
        assert_eq!(s.state, BootEntriesState::Sound);
        assert_eq!(s.entries_checked, 2);
        assert_eq!(s.entries.len(), 2);
        assert_eq!(s.entries[0].status, BootEntryStatus::Ok);
        assert_eq!(s.entries[0].order_position, Some(1));
    }

    #[test]
    fn degraded_when_a_later_entry_is_missing() {
        let mut e = ev();
        e.entries[1].loader_present = Some(false);
        let s = classify(&e);
        assert_eq!(s.state, BootEntriesState::Degraded);
        assert_eq!(s.entries[1].status, BootEntryStatus::Missing);
    }

    #[test]
    fn broken_when_no_entry_can_start() {
        let mut e = ev();
        e.entries[0].loader_present = Some(false);
        e.entries[1].loader_present = Some(false);
        let s = classify(&e);
        assert_eq!(s.state, BootEntriesState::Broken);

        // An unverifiable entry might still start, so
        // the state stays degraded, never broken.
        e.entries[1].loader_present = None;
        let s = classify(&e);
        assert_eq!(s.state, BootEntriesState::Degraded);
        assert_eq!(s.entries_unverifiable, 1);
    }

    #[test]
    fn inactive_entries_do_not_save_a_broken_order() {
        let mut e = ev();
        e.entries[0].loader_present = Some(false);
        e.entries[1].active = false;
        e.entries[1].loader_present = Some(true);
        let s = classify(&e);
        assert_eq!(s.state, BootEntriesState::Broken);
        assert_eq!(s.entries[1].status, BootEntryStatus::Inactive);
        assert_eq!(s.entries_checked, 1);
    }

    #[test]
    fn dangling_order_reference_degrades() {
        let mut e = ev();
        e.boot_order = Some(vec![0, 7]);
        let s = classify(&e);
        assert_eq!(s.state, BootEntriesState::Degraded);
        assert_eq!(s.entries[1].status, BootEntryStatus::Dangling);
        assert!(s.entries[1].description.is_none());
    }

    #[test]
    fn unjudgeable_orders_are_unknown() {
        // ESP not mounted: nothing judged.
        let mut e = ev();
        e.esp_mounted = false;
        e.entries[0].loader_present = None;
        e.entries[1].loader_present = None;
        let s = classify(&e);
        assert_eq!(s.state, BootEntriesState::Unknown);
        assert!(s.detail.contains("not mounted"), "detail: {}", s.detail);

        // Boot order unreadable.
        let mut e = ev();
        e.boot_order = None;
        assert_eq!(classify(&e).state, BootEntriesState::Unknown);

        // Store unmounted, non-UEFI, container.
        let mut e = ev();
        e.efivars_present = false;
        assert_eq!(classify(&e).state, BootEntriesState::Unknown);
        e = ev();
        e.uefi = false;
        assert_eq!(classify(&e).state, BootEntriesState::NotUefi);
        e = ev();
        e.container = true;
        assert_eq!(classify(&e).state, BootEntriesState::Unknown);
    }

    #[test]
    fn evidence_reads_a_fixture_tree() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let efivars = root.join("sys/firmware/efi/efivars");
        std::fs::create_dir_all(&efivars).unwrap();
        // Boot order: entry 0 (loader present), entry 1
        // (loader missing), entry 9 (dangling).
        let mut order = vec![0x07, 0, 0, 0];
        for n in [0u16, 1, 9] {
            order.extend_from_slice(&n.to_le_bytes());
        }
        std::fs::write(efivars.join(format!("BootOrder-{}", GLOBAL_GUID)), order).unwrap();
        std::fs::write(
            efivars.join(format!("Boot0000-{}", GLOBAL_GUID)),
            load_option(true, "ubuntu", GUID_BYTES, "\\EFI\\ubuntu\\shimx64.efi"),
        )
        .unwrap();
        std::fs::write(
            efivars.join(format!("Boot0001-{}", GLOBAL_GUID)),
            load_option(true, "old distro", GUID_BYTES, "\\EFI\\old\\grubx64.efi"),
        )
        .unwrap();

        // The ESP: /dev/nvme0n1p1 mounted at /boot/efi,
        // named by its partition GUID. The loader file
        // exists with FAT-style different case.
        std::fs::create_dir_all(root.join("dev/disk/by-partuuid")).unwrap();
        std::fs::write(root.join("dev/nvme0n1p1"), b"").unwrap();
        std::os::unix::fs::symlink(
            "../../nvme0n1p1",
            root.join("dev/disk/by-partuuid/4d3c1f2a-6f5e-8b7a-9c0d-1e2f3a4b5c6d"),
        )
        .unwrap();
        std::fs::create_dir_all(root.join("proc")).unwrap();
        std::fs::write(
            root.join("proc/mounts"),
            "/dev/nvme0n1p1 /boot/efi vfat rw,relatime 0 0\n/dev/sda2 / ext4 rw 0 0\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("boot/efi/EFI/UBUNTU")).unwrap();
        std::fs::write(root.join("boot/efi/EFI/UBUNTU/SHIMX64.EFI"), b"MZ").unwrap();

        let s = classify(&collect_evidence(root, false));
        assert_eq!(s.state, BootEntriesState::Degraded, "detail: {}", s.detail);
        assert_eq!(s.entries_total, 2);
        assert_eq!(s.entries_checked, 2);
        assert_eq!(s.entries[0].status, BootEntryStatus::Ok);
        assert_eq!(s.entries[1].status, BootEntryStatus::Missing);
        assert_eq!(s.entries[2].status, BootEntryStatus::Dangling);
        assert_eq!(s.entries[0].description.as_deref(), Some("ubuntu"));
    }

    #[test]
    fn default_summary_is_not_collected() {
        let s = BootEntriesSummary::default();
        assert_eq!(s.state, BootEntriesState::Unknown);
        assert_eq!(s.detail, NOT_COLLECTED);
    }
}
