//! Disk encryption: can anyone who takes the drive
//! read what is on it?
//!
//! A login password only guards a running system. Take
//! the drive out, or boot the machine from other media,
//! and an unencrypted filesystem mounts and reads like
//! any folder: documents, browser sessions, keys, all
//! of it. Disk encryption (LUKS on Linux) closes that
//! path by scrambling every block until a passphrase
//! unlocks it at boot, so a removed drive holds noise.
//! Nothing in the checkup read that state, so a laptop
//! with its whole disk readable scored clean.
//!
//! The state is proven by tracing the storage chain
//! under a filesystem through sysfs: the filesystem sits
//! on a block device, a layered device (LVM, RAID, a
//! device-mapper target) sits on the devices listed in
//! its `slaves` folder, and a device-mapper encryption
//! target names itself in its `dm/uuid` (a LUKS target
//! starts with CRYPT-LUKS). A filesystem is encrypted
//! when every branch of its chain passes through such a
//! target before it reaches a physical disk, and not
//! encrypted when a branch provably ends at a physical
//! disk with no encryption layer in between. LVM on
//! LUKS and LUKS on LVM both read encrypted, because
//! the encryption target appears somewhere in the
//! chain either way.
//!
//! Only provable states are claimed. A virtual disk
//! (virtio, Xen) proves nothing about the host storage
//! under it, a loop device hides its backing file, a
//! device whose encryption marker cannot be read might
//! be the encryption layer itself, and a virtual
//! machine may sit on host storage the guest cannot
//! see: each of those reads as unknown, never as
//! unencrypted. A filesystem whose encryption lives
//! outside the block chain (ZFS encrypts per dataset)
//! is unknown too. Two mechanisms stay outside this
//! proof and the findings say so: a self-encrypting
//! drive encrypts inside its own firmware, and
//! per-folder encryption (fscrypt) encrypts files
//! rather than the disk; neither shows in the chain.
//!
//! The disk-encryption check scores the provable
//! unencrypted states; `clinic hardware` carries the
//! same summary next to the storage it already reports.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;
use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The
/// hardware report treats this exact text as
/// "not collected".
pub const NOT_COLLECTED: &str = "Disk encryption state was not collected for this report.";

/// How much of the chain the walk follows before it
/// gives up. Real stacks are a handful of layers deep;
/// a longer chain is a loop or a structure this proof
/// does not understand.
const MAX_DEPTH: usize = 16;

/// Slaves read per device. A wider array than this is
/// still judged, but only from the branches read, so
/// the cap keeps the walk bounded without inventing a
/// verdict: an unread branch reads as unknown.
const MAX_SLAVES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EncryptionVerdict {
    /// Every branch of the storage chain passes
    /// through an encryption target.
    Encrypted,
    /// At least one branch provably ends at a physical
    /// disk with no encryption layer, and no branch is
    /// encrypted: the data is readable off the disk.
    NotEncrypted,
    /// Some branches are encrypted and some provably
    /// are not: part of the data sits on a readable
    /// disk.
    PartiallyEncrypted,
    /// The chain could not be traced to a proof: a
    /// virtual disk, a loop device, an unreadable
    /// marker, a virtual machine host layer, or a
    /// filesystem that encrypts outside the block
    /// chain.
    Unknown,
}

impl EncryptionVerdict {
    pub fn label(&self) -> &'static str {
        match self {
            EncryptionVerdict::Encrypted => "encrypted",
            EncryptionVerdict::NotEncrypted => "not encrypted",
            EncryptionVerdict::PartiallyEncrypted => "partially encrypted",
            EncryptionVerdict::Unknown => "could not be verified",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SwapEncryption {
    /// Every swap area is encrypted, or lives in
    /// memory (zram), which clears at power off.
    Encrypted,
    /// A swap area provably sits on an unencrypted
    /// disk, so copies of memory can be read off it.
    NotEncrypted,
    /// The machine has no swap areas.
    NoSwap,
    /// A swap area's chain could not be traced.
    Unknown,
}

impl SwapEncryption {
    pub fn label(&self) -> &'static str {
        match self {
            SwapEncryption::Encrypted => "encrypted",
            SwapEncryption::NotEncrypted => "not encrypted",
            SwapEncryption::NoSwap => "no swap",
            SwapEncryption::Unknown => "could not be verified",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskEncryptionSummary {
    /// The filesystem verdicts combined: not encrypted
    /// when a judged filesystem provably is, partially
    /// encrypted when the proof splits, encrypted when
    /// every judged filesystem is, unknown otherwise.
    /// Swap is reported separately and never moves this
    /// state.
    pub state: EncryptionVerdict,
    /// The root filesystem's verdict.
    pub system: EncryptionVerdict,
    /// The home filesystem's verdict when home lives
    /// on a different storage chain than the system.
    /// Null when home shares the system filesystem, so
    /// the system verdict already covers it.
    pub home: Option<EncryptionVerdict>,
    pub swap: SwapEncryption,
    pub virtual_machine: bool,
    pub container: bool,
    pub detail: String,
}

impl Default for DiskEncryptionSummary {
    fn default() -> Self {
        DiskEncryptionSummary {
            state: EncryptionVerdict::Unknown,
            system: EncryptionVerdict::Unknown,
            home: None,
            swap: SwapEncryption::Unknown,
            virtual_machine: false,
            container: false,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

/// Whether a device-mapper target is an encryption
/// target, from its `dm/uuid`. Non-mapper devices are
/// never encryption targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptRead {
    /// The uuid names an encryption target (LUKS,
    /// plain dm-crypt, or a TrueCrypt-compatible
    /// target).
    Crypt,
    /// The device is not an encryption target: a
    /// mapper target of another kind, or no mapper at
    /// all.
    NotCrypt,
    /// A mapper device whose uuid could not be read:
    /// it might be the encryption layer, so nothing
    /// under it can be proven plain.
    Unreadable,
}

/// The devices under a layered device, from its
/// `slaves` folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlaveRead {
    /// Slave device names, sorted.
    Slaves(Vec<String>),
    /// The device has no slaves folder: a physical
    /// disk or partition, the end of a chain.
    Endpoint,
    /// The slaves of a layered device could not be
    /// read, so the chain stops unproven.
    Unreadable,
}

/// What kind of device a name describes, for the ends
/// of chains. Only physical disks prove a plain end;
/// everything else stops the proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    /// A physical disk or partition (sd, hd, NVMe,
    /// MMC): data on it is readable off the device.
    Physical,
    /// A layered device (device-mapper, md RAID):
    /// judged by its slaves.
    Layered,
    /// A hypervisor disk (virtio, Xen): the host
    /// storage under it is invisible from here.
    VirtualDisk,
    /// A loop device: its backing file could sit on
    /// any filesystem, encrypted or not.
    Loop,
    /// A compressed memory device: not storage a
    /// filesystem chain ends on.
    Zram,
    /// A device name this proof does not recognize.
    UnknownKind,
}

/// One block device, as read from sysfs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockNode {
    pub name: String,
    pub kind: NodeKind,
    pub crypt: CryptRead,
    pub slaves: SlaveRead,
    /// The device-mapper name (`dm/name`), for
    /// resolving /dev/mapper paths.
    pub dm_name: Option<String>,
}

/// One mounted filesystem, with its source resolved to
/// the block devices under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEvidence {
    pub source: String,
    pub mountpoint: String,
    pub fstype: String,
    /// Block device names the filesystem sits on: one
    /// for most filesystems, every member for a
    /// multi-device btrfs. Empty when the source could
    /// not be resolved to a block device.
    pub starts: Vec<String>,
    /// False when the member list may be incomplete
    /// (a btrfs member missing from sysfs), so an
    /// all-encrypted read cannot be trusted.
    pub starts_complete: bool,
}

/// One swap area, with its backing resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapEvidence {
    /// The /proc/swaps filename, for the detail text.
    pub name: String,
    /// Block device names under the swap area: the
    /// partition itself, or the filesystem holding a
    /// swap file.
    pub starts: Vec<String>,
    pub starts_complete: bool,
    /// Swap in compressed memory (zram) clears at
    /// power off and needs no encryption layer.
    pub in_memory: bool,
}

/// Evidence gathered from the system, before
/// classification.
#[derive(Debug, Default)]
pub struct DiskEncryptionEvidence {
    pub container: bool,
    pub virtual_machine: bool,
    pub nodes: BTreeMap<String, BlockNode>,
    pub mounts: Vec<MountEvidence>,
    pub swaps: Vec<SwapEvidence>,
    /// The home folder whose filesystem is judged
    /// beside the root filesystem.
    pub home: PathBuf,
}

/// Collect the disk encryption summary from the real
/// system.
pub fn collect_disk_encryption() -> DiskEncryptionSummary {
    classify(&collect_evidence(
        Path::new("/"),
        &sys::home_dir(),
        in_container(),
    ))
}

pub fn collect_evidence(root: &Path, home: &Path, container: bool) -> DiskEncryptionEvidence {
    let nodes = collect_nodes(root);
    let mounts = collect_mounts(root, &nodes);
    let swaps = collect_swaps(root, &nodes, &mounts);
    DiskEncryptionEvidence {
        container,
        virtual_machine: detect_virtual_machine(root),
        nodes,
        mounts,
        swaps,
        home: home.to_path_buf(),
    }
}

/// Read every block device under sys/class/block.
fn collect_nodes(root: &Path) -> BTreeMap<String, BlockNode> {
    let mut nodes = BTreeMap::new();
    let class_block = root.join("sys/class/block");
    let entries = match std::fs::read_dir(&class_block) {
        Ok(e) => e,
        Err(_) => return nodes,
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names {
        let dir = class_block.join(&name);
        let kind = node_kind(&name);
        let dm_dir = dir.join("dm");
        let (crypt, dm_name) = if dm_dir.is_dir() {
            let crypt = match sys::read_capped(&dm_dir.join("uuid"), 512) {
                Some(uuid) => {
                    let uuid = uuid.trim();
                    if is_crypt_uuid(uuid) {
                        CryptRead::Crypt
                    } else {
                        CryptRead::NotCrypt
                    }
                }
                None => CryptRead::Unreadable,
            };
            let dm_name = sys::read_capped(&dm_dir.join("name"), 512)
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty());
            (crypt, dm_name)
        } else {
            (CryptRead::NotCrypt, None)
        };
        let slaves = match std::fs::read_dir(dir.join("slaves")) {
            Ok(slave_entries) => {
                let mut slaves: Vec<String> = slave_entries
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect();
                slaves.sort();
                SlaveRead::Slaves(slaves)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match kind {
                NodeKind::Layered => SlaveRead::Unreadable,
                _ => SlaveRead::Endpoint,
            },
            Err(_) => SlaveRead::Unreadable,
        };
        nodes.insert(
            name.clone(),
            BlockNode {
                name,
                kind,
                crypt,
                slaves,
                dm_name,
            },
        );
    }
    nodes
}

/// The device-mapper uuids that name an encryption
/// target: LUKS1, LUKS2, plain dm-crypt, and
/// TrueCrypt-compatible targets. Other CRYPT-prefixed
/// targets (integrity) do not encrypt.
pub fn is_crypt_uuid(uuid: &str) -> bool {
    uuid.starts_with("CRYPT-LUKS1-")
        || uuid.starts_with("CRYPT-LUKS2-")
        || uuid.starts_with("CRYPT-PLAIN-")
        || uuid.starts_with("CRYPT-TCRYPT-")
}

fn node_kind(name: &str) -> NodeKind {
    let starts = |prefix: &str| name.starts_with(prefix);
    let digit_after = |prefix: &str| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
    };
    if starts("dm-") || starts("md") && digit_after("md") {
        NodeKind::Layered
    } else if starts("vd") || starts("xvd") {
        NodeKind::VirtualDisk
    } else if starts("loop") {
        NodeKind::Loop
    } else if starts("zram") {
        NodeKind::Zram
    } else if (starts("sd") || starts("hd")) && name.len() > 2
        || digit_after("nvme")
        || digit_after("mmcblk")
    {
        NodeKind::Physical
    } else {
        NodeKind::UnknownKind
    }
}

/// Parse /proc/mounts text into (source, mountpoint,
/// fstype) triples. Mountpoints escape spaces and
/// other specials as octal sequences.
pub fn parse_mounts(text: &str) -> Vec<(String, String, String)> {
    let unescape = |field: &str| -> String {
        let mut out = String::with_capacity(field.len());
        let mut chars = field.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                let digits: String = chars.by_ref().take(3).collect();
                match u8::from_str_radix(&digits, 8) {
                    Ok(byte) if digits.len() == 3 => out.push(byte as char),
                    _ => {
                        out.push('\\');
                        out.push_str(&digits);
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    };
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let source = fields.next()?;
            let mountpoint = fields.next()?;
            let fstype = fields.next()?;
            Some((unescape(source), unescape(mountpoint), fstype.to_string()))
        })
        .collect()
}

fn collect_mounts(root: &Path, nodes: &BTreeMap<String, BlockNode>) -> Vec<MountEvidence> {
    let text = match sys::read_capped(&root.join("proc/mounts"), 256 * 1024) {
        Some(t) => t,
        None => return Vec::new(),
    };
    parse_mounts(&text)
        .into_iter()
        .map(|(source, mountpoint, fstype)| {
            let (starts, starts_complete) = resolve_starts(root, nodes, &source, &fstype);
            MountEvidence {
                source,
                mountpoint,
                fstype,
                starts,
                starts_complete,
            }
        })
        .collect()
}

/// Resolve a mount source to the block devices under
/// it. A multi-device btrfs resolves to every member,
/// because data may sit on any of them.
fn resolve_starts(
    root: &Path,
    nodes: &BTreeMap<String, BlockNode>,
    source: &str,
    fstype: &str,
) -> (Vec<String>, bool) {
    let start = match resolve_device(root, nodes, source) {
        Some(name) => name,
        None => return (Vec::new(), false),
    };
    if fstype == "btrfs" {
        if let Some(members) = btrfs_members(root, &start) {
            let complete = members.iter().all(|m| nodes.contains_key(m));
            let present: Vec<String> = members
                .into_iter()
                .filter(|m| nodes.contains_key(m))
                .collect();
            if !present.is_empty() {
                return (present, complete);
            }
        }
    }
    (vec![start], true)
}

/// The member device names of the btrfs filesystem
/// that includes `device`, from sys/fs/btrfs.
fn btrfs_members(root: &Path, device: &str) -> Option<Vec<String>> {
    let base = root.join("sys/fs/btrfs");
    for entry in std::fs::read_dir(&base).ok()?.flatten() {
        let devices = entry.path().join("devices");
        let members: Vec<String> = match std::fs::read_dir(&devices) {
            Ok(d) => d
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect(),
            Err(_) => continue,
        };
        if members.iter().any(|m| m == device) {
            return Some(members);
        }
    }
    None
}

/// Resolve a /dev path to a block device name: a
/// mapper name through dm/name, a plain device name
/// directly, and anything else through its symlink
/// target (/dev/root, /dev/disk/by-uuid/...).
fn resolve_device(
    root: &Path,
    nodes: &BTreeMap<String, BlockNode>,
    source: &str,
) -> Option<String> {
    let rest = source.strip_prefix("/dev/")?;
    if let Some(mapper_name) = rest.strip_prefix("mapper/") {
        return nodes
            .values()
            .find(|n| {
                n.dm_name
                    .as_deref()
                    .is_some_and(|dm| dm == mapper_name || dm.replace('-', "--") == mapper_name)
            })
            .map(|n| n.name.clone());
    }
    if !rest.contains('/') && nodes.contains_key(rest) {
        return Some(rest.to_string());
    }
    let target = std::fs::read_link(root.join("dev").join(rest)).ok()?;
    let name = target.file_name()?.to_string_lossy().into_owned();
    nodes.contains_key(&name).then_some(name)
}

/// Parse /proc/swaps text into (filename, type) pairs.
pub fn parse_swaps(text: &str) -> Vec<(String, String)> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let filename = fields.next()?;
            let kind = fields.next()?;
            Some((filename.to_string(), kind.to_string()))
        })
        .collect()
}

fn collect_swaps(
    root: &Path,
    nodes: &BTreeMap<String, BlockNode>,
    mounts: &[MountEvidence],
) -> Vec<SwapEvidence> {
    let text = match sys::read_capped(&root.join("proc/swaps"), 64 * 1024) {
        Some(t) => t,
        None => return Vec::new(),
    };
    parse_swaps(&text)
        .into_iter()
        .map(|(filename, kind)| {
            let in_memory = filename
                .rsplit('/')
                .next()
                .is_some_and(|name| name.starts_with("zram"));
            let (starts, starts_complete) = if in_memory {
                (Vec::new(), true)
            } else if kind == "partition" {
                match resolve_device(root, nodes, &filename) {
                    Some(name) => (vec![name], true),
                    None => (Vec::new(), false),
                }
            } else {
                // A swap file inherits the encryption of
                // the filesystem holding it.
                match mount_for_path(mounts, Path::new(&filename)) {
                    Some(mount) => (mount.starts.clone(), mount.starts_complete),
                    None => (Vec::new(), false),
                }
            };
            SwapEvidence {
                name: filename,
                starts,
                starts_complete,
                in_memory,
            }
        })
        .collect()
}

/// The mount holding a path: the longest mountpoint
/// that prefixes it, the last such entry winning so
/// stacked mounts read the filesystem on top.
fn mount_for_path<'a>(mounts: &'a [MountEvidence], path: &Path) -> Option<&'a MountEvidence> {
    mounts
        .iter()
        .filter(|m| path.starts_with(&m.mountpoint))
        .max_by_key(|m| m.mountpoint.len())
}

/// The mount at an exact mountpoint, last entry
/// winning for stacked mounts.
fn mount_at<'a>(mounts: &'a [MountEvidence], mountpoint: &str) -> Option<&'a MountEvidence> {
    mounts.iter().rev().find(|m| m.mountpoint == mountpoint)
}

/// Whether the machine is a virtual machine, from the
/// firmware identity strings, the processor hypervisor
/// flag, and the Xen hypervisor folder. A missed
/// virtual machine only matters when the chain reads
/// plain, and a hypervisor disk (virtio, Xen) already
/// stops that proof on its own.
fn detect_virtual_machine(root: &Path) -> bool {
    if root.join("sys/hypervisor/type").exists() {
        return true;
    }
    let dmi = root.join("sys/devices/virtual/dmi/id");
    let mut haystack = String::new();
    for file in ["sys_vendor", "product_name", "board_name", "bios_vendor"] {
        if let Some(text) = sys::read_capped(&dmi.join(file), 512) {
            haystack.push_str(&text.to_lowercase());
            haystack.push(' ');
        }
    }
    let named = [
        "qemu",
        "virtualbox",
        "vmware",
        "xen",
        "kvm",
        "parallels",
        "cloud hypervisor",
        "bochs",
        "virtual machine",
    ]
    .iter()
    .any(|needle| haystack.contains(needle))
        || (haystack.contains("microsoft") && haystack.contains("virtual"));
    if named {
        return true;
    }
    sys::read_capped(&root.join("proc/cpuinfo"), 256 * 1024).is_some_and(|text| {
        text.lines().any(|line| {
            line.starts_with("flags") && line.split_whitespace().any(|flag| flag == "hypervisor")
        })
    })
}

/// One traced chain: the verdict, the device names on
/// the first branch for the detail text, and the
/// reason when the proof stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainResult {
    pub verdict: EncryptionVerdict,
    pub trace: Vec<String>,
    pub reason: String,
}

fn chain_unknown(reason: String, trace: Vec<String>) -> ChainResult {
    ChainResult {
        verdict: EncryptionVerdict::Unknown,
        trace,
        reason,
    }
}

/// Trace one storage chain from a start device. The
/// proof rules: an encryption target anywhere in the
/// chain encrypts everything above it; a branch that
/// ends at a physical disk with no target in between
/// is provably plain; any branch that cannot be
/// traced stops the proof for the branches it could
/// still hide, but never softens a branch already
/// proven plain.
pub fn classify_chain(nodes: &BTreeMap<String, BlockNode>, start: &str) -> ChainResult {
    let mut visiting = BTreeSet::new();
    walk(nodes, start, 0, &mut visiting)
}

fn walk(
    nodes: &BTreeMap<String, BlockNode>,
    name: &str,
    depth: usize,
    visiting: &mut BTreeSet<String>,
) -> ChainResult {
    if depth > MAX_DEPTH {
        return chain_unknown(
            format!("the storage chain under {} is too deep to trace", name),
            vec![name.to_string()],
        );
    }
    if !visiting.insert(name.to_string()) {
        return chain_unknown(
            format!("the storage chain loops back to {}", name),
            vec![name.to_string()],
        );
    }
    let node = match nodes.get(name) {
        Some(n) => n,
        None => {
            visiting.remove(name);
            return chain_unknown(
                format!("the device {} is not in the block device list", name),
                vec![name.to_string()],
            );
        }
    };
    let result = walk_node(nodes, node, depth, visiting);
    visiting.remove(name);
    result
}

fn walk_node(
    nodes: &BTreeMap<String, BlockNode>,
    node: &BlockNode,
    depth: usize,
    visiting: &mut BTreeSet<String>,
) -> ChainResult {
    let trace = vec![node.name.clone()];
    match node.crypt {
        CryptRead::Crypt => {
            // The verdict needs nothing below the
            // encryption target, but the trace still
            // follows the first slave so the detail text
            // can name the whole chain.
            let mut trace = trace;
            if let SlaveRead::Slaves(slaves) = &node.slaves {
                if let Some(first) = slaves.first() {
                    let below = walk(nodes, first, depth + 1, visiting);
                    trace.extend(below.trace);
                }
            }
            return ChainResult {
                verdict: EncryptionVerdict::Encrypted,
                trace,
                reason: String::new(),
            };
        }
        CryptRead::Unreadable => {
            return chain_unknown(
                format!(
                    "the encryption marker of {} could not be read, so it cannot be proven plain",
                    node.name
                ),
                trace,
            )
        }
        CryptRead::NotCrypt => {}
    }
    match node.kind {
        NodeKind::VirtualDisk => {
            return chain_unknown(
                format!(
                    "{} is a virtual disk, so the host storage under it cannot be seen from inside the machine",
                    node.name
                ),
                trace,
            )
        }
        NodeKind::Loop => {
            return chain_unknown(
                format!(
                    "{} is a loop device, so the file backing it could sit on any filesystem",
                    node.name
                ),
                trace,
            )
        }
        NodeKind::Zram => {
            return chain_unknown(
                format!("{} is a memory device, not traced storage", node.name),
                trace,
            )
        }
        NodeKind::UnknownKind => {
            return chain_unknown(
                format!(
                    "the device {} is not a storage type this proof recognizes",
                    node.name
                ),
                trace,
            )
        }
        NodeKind::Physical | NodeKind::Layered => {}
    }
    match &node.slaves {
        SlaveRead::Endpoint => match node.kind {
            NodeKind::Physical => ChainResult {
                verdict: EncryptionVerdict::NotEncrypted,
                trace,
                reason: String::new(),
            },
            _ => chain_unknown(
                format!("the devices under {} could not be read", node.name),
                trace,
            ),
        },
        SlaveRead::Unreadable => chain_unknown(
            format!("the devices under {} could not be read", node.name),
            trace,
        ),
        SlaveRead::Slaves(slaves) => {
            if slaves.is_empty() {
                return chain_unknown(format!("{} reports no devices under it", node.name), trace);
            }
            let truncated = slaves.len() > MAX_SLAVES;
            let mut results: Vec<ChainResult> = slaves
                .iter()
                .take(MAX_SLAVES)
                .map(|slave| walk(nodes, slave, depth + 1, visiting))
                .collect();
            if truncated {
                results.push(chain_unknown(
                    format!(
                        "{} has more devices under it than the walk reads",
                        node.name
                    ),
                    trace.clone(),
                ));
            }
            let mut combined = combine(&results);
            combined.trace = {
                let mut t = trace;
                if let Some(first) = results.first() {
                    t.extend(first.trace.iter().cloned());
                }
                t
            };
            combined
        }
    }
}

/// Combine branch verdicts: a provably plain branch
/// makes the whole chain readable in part, an
/// untraced branch blocks an all-encrypted claim, and
/// only all-encrypted branches read encrypted.
fn combine(results: &[ChainResult]) -> ChainResult {
    let has = |v: EncryptionVerdict| results.iter().any(|r| r.verdict == v);
    let trace: Vec<String> = results.first().map(|r| r.trace.clone()).unwrap_or_default();
    if has(EncryptionVerdict::NotEncrypted) {
        let verdict =
            if has(EncryptionVerdict::Encrypted) || has(EncryptionVerdict::PartiallyEncrypted) {
                EncryptionVerdict::PartiallyEncrypted
            } else {
                EncryptionVerdict::NotEncrypted
            };
        return ChainResult {
            verdict,
            trace,
            reason: String::new(),
        };
    }
    if has(EncryptionVerdict::PartiallyEncrypted) {
        return ChainResult {
            verdict: EncryptionVerdict::PartiallyEncrypted,
            trace,
            reason: String::new(),
        };
    }
    if has(EncryptionVerdict::Unknown) {
        let reason = results
            .iter()
            .find(|r| r.verdict == EncryptionVerdict::Unknown)
            .map(|r| r.reason.clone())
            .unwrap_or_default();
        return chain_unknown(reason, trace);
    }
    ChainResult {
        verdict: EncryptionVerdict::Encrypted,
        trace,
        reason: String::new(),
    }
}

/// Judge one filesystem from its mount evidence.
fn judge_mount(
    nodes: &BTreeMap<String, BlockNode>,
    mount: &MountEvidence,
    virtual_machine: bool,
) -> ChainResult {
    if mount.fstype == "zfs" {
        return chain_unknown(
            "ZFS encrypts per dataset rather than in the block chain, so the chain cannot prove its state".to_string(),
            Vec::new(),
        );
    }
    if mount.starts.is_empty() {
        return chain_unknown(
            format!(
                "the filesystem source {} could not be resolved to a block device",
                mount.source
            ),
            Vec::new(),
        );
    }
    let results: Vec<ChainResult> = mount
        .starts
        .iter()
        .map(|start| classify_chain(nodes, start))
        .collect();
    let mut combined = combine(&results);
    if !mount.starts_complete && combined.verdict == EncryptionVerdict::Encrypted {
        combined = chain_unknown(
            "the filesystem member list could not be read in full, so an unencrypted member cannot be ruled out".to_string(),
            combined.trace,
        );
    }
    downgrade_for_vm(combined, virtual_machine)
}

/// A plain chain inside a virtual machine proves
/// nothing about the host storage under the guest, so
/// the plain verdicts read unknown there. An
/// encryption layer inside the guest still proves
/// encryption.
fn downgrade_for_vm(result: ChainResult, virtual_machine: bool) -> ChainResult {
    if virtual_machine
        && matches!(
            result.verdict,
            EncryptionVerdict::NotEncrypted | EncryptionVerdict::PartiallyEncrypted
        )
    {
        return chain_unknown(
            "this is a virtual machine, so the host may encrypt the storage under the guest where the guest cannot see it".to_string(),
            result.trace,
        );
    }
    result
}

/// The detail sentence for one judged filesystem.
fn filesystem_detail(label: &str, result: &ChainResult) -> String {
    let chain = result.trace.join(" over ");
    match result.verdict {
        EncryptionVerdict::Encrypted => {
            if chain.is_empty() {
                format!("the {} filesystem is encrypted", label)
            } else {
                format!(
                    "the {} filesystem is encrypted (storage chain: {})",
                    label, chain
                )
            }
        }
        EncryptionVerdict::NotEncrypted => {
            let end = result.trace.last().cloned().unwrap_or_default();
            format!(
                "the {} filesystem sits on {} with no encryption layer between the filesystem and the disk",
                label, end
            )
        }
        EncryptionVerdict::PartiallyEncrypted => format!(
            "part of the {} filesystem sits on an unencrypted disk (storage chain: {})",
            label, chain
        ),
        EncryptionVerdict::Unknown => {
            format!(
                "the {} filesystem could not be judged: {}",
                label, result.reason
            )
        }
    }
}

/// Judge the evidence. Only a state the storage chain
/// proves is claimed; everything else is unknown with
/// the reason named.
pub fn classify(ev: &DiskEncryptionEvidence) -> DiskEncryptionSummary {
    let mut summary = DiskEncryptionSummary {
        virtual_machine: ev.virtual_machine,
        container: ev.container,
        ..DiskEncryptionSummary::default()
    };
    if ev.container {
        summary.detail =
            "running in a container; the host owns the storage and its encryption state"
                .to_string();
        return summary;
    }

    let system_mount = mount_at(&ev.mounts, "/");
    let system = match system_mount {
        Some(mount) => judge_mount(&ev.nodes, mount, ev.virtual_machine),
        None => chain_unknown(
            "the root filesystem mount could not be read".to_string(),
            Vec::new(),
        ),
    };
    summary.system = system.verdict;

    let mut details = vec![filesystem_detail("system", &system)];

    // Home is judged beside the system only when it
    // lives on a different storage chain; on the same
    // chain the system verdict already covers it.
    let home_mount = mount_for_path(&ev.mounts, &ev.home);
    let home = match (system_mount, home_mount) {
        (Some(sys_mount), Some(home_mount))
            if home_mount.mountpoint != "/" && home_mount.starts != sys_mount.starts =>
        {
            Some(judge_mount(&ev.nodes, home_mount, ev.virtual_machine))
        }
        _ => None,
    };
    if let Some(home_result) = &home {
        summary.home = Some(home_result.verdict);
        details.push(filesystem_detail("home", home_result));
    }

    summary.swap = judge_swap(ev);
    details.push(match summary.swap {
        SwapEncryption::Encrypted => "swap is encrypted or held in memory".to_string(),
        SwapEncryption::NotEncrypted => {
            "a swap area sits on an unencrypted disk, so copies of memory can be read off it"
                .to_string()
        }
        SwapEncryption::NoSwap => "the machine has no swap areas".to_string(),
        SwapEncryption::Unknown => {
            "the swap areas could not be judged from their storage chains".to_string()
        }
    });

    let mut verdicts = vec![system.verdict];
    if let Some(home_result) = &home {
        verdicts.push(home_result.verdict);
    }
    summary.state = if verdicts.contains(&EncryptionVerdict::NotEncrypted) {
        if verdicts.contains(&EncryptionVerdict::Encrypted)
            || verdicts.contains(&EncryptionVerdict::PartiallyEncrypted)
        {
            EncryptionVerdict::PartiallyEncrypted
        } else {
            EncryptionVerdict::NotEncrypted
        }
    } else if verdicts.contains(&EncryptionVerdict::PartiallyEncrypted) {
        EncryptionVerdict::PartiallyEncrypted
    } else if verdicts.iter().all(|v| *v == EncryptionVerdict::Encrypted) {
        EncryptionVerdict::Encrypted
    } else {
        EncryptionVerdict::Unknown
    };

    summary.detail = details.join("; ");
    summary
}

fn judge_swap(ev: &DiskEncryptionEvidence) -> SwapEncryption {
    if ev.swaps.is_empty() {
        return SwapEncryption::NoSwap;
    }
    let mut any_unknown = false;
    for swap in &ev.swaps {
        if swap.in_memory {
            continue;
        }
        if swap.starts.is_empty() {
            any_unknown = true;
            continue;
        }
        let results: Vec<ChainResult> = swap
            .starts
            .iter()
            .map(|start| classify_chain(&ev.nodes, start))
            .collect();
        let mut combined = combine(&results);
        if !swap.starts_complete && combined.verdict == EncryptionVerdict::Encrypted {
            combined = chain_unknown(
                "the swap backing could not be read in full".to_string(),
                combined.trace,
            );
        }
        let combined = downgrade_for_vm(combined, ev.virtual_machine);
        match combined.verdict {
            EncryptionVerdict::NotEncrypted | EncryptionVerdict::PartiallyEncrypted => {
                return SwapEncryption::NotEncrypted
            }
            EncryptionVerdict::Unknown => any_unknown = true,
            EncryptionVerdict::Encrypted => {}
        }
    }
    if any_unknown {
        SwapEncryption::Unknown
    } else {
        SwapEncryption::Encrypted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, kind: NodeKind, crypt: CryptRead, slaves: SlaveRead) -> BlockNode {
        BlockNode {
            name: name.to_string(),
            kind,
            crypt,
            slaves,
            dm_name: None,
        }
    }

    fn physical(name: &str) -> BlockNode {
        node(
            name,
            NodeKind::Physical,
            CryptRead::NotCrypt,
            SlaveRead::Endpoint,
        )
    }

    fn layered(name: &str, slaves: &[&str]) -> BlockNode {
        node(
            name,
            NodeKind::Layered,
            CryptRead::NotCrypt,
            SlaveRead::Slaves(slaves.iter().map(|s| s.to_string()).collect()),
        )
    }

    fn crypt(name: &str, slaves: &[&str]) -> BlockNode {
        node(
            name,
            NodeKind::Layered,
            CryptRead::Crypt,
            SlaveRead::Slaves(slaves.iter().map(|s| s.to_string()).collect()),
        )
    }

    fn graph(nodes: Vec<BlockNode>) -> BTreeMap<String, BlockNode> {
        nodes.into_iter().map(|n| (n.name.clone(), n)).collect()
    }

    #[test]
    fn plain_partition_is_not_encrypted() {
        let g = graph(vec![physical("sda2")]);
        let r = classify_chain(&g, "sda2");
        assert_eq!(r.verdict, EncryptionVerdict::NotEncrypted);
        assert_eq!(r.trace, vec!["sda2"]);
    }

    #[test]
    fn luks_partition_is_encrypted() {
        let g = graph(vec![crypt("dm-0", &["sda2"]), physical("sda2")]);
        let r = classify_chain(&g, "dm-0");
        assert_eq!(r.verdict, EncryptionVerdict::Encrypted);
    }

    #[test]
    fn lvm_on_luks_and_luks_on_lvm_both_read_encrypted() {
        // LVM volume over a LUKS target over a partition.
        let g = graph(vec![
            layered("dm-1", &["dm-0"]),
            crypt("dm-0", &["sda2"]),
            physical("sda2"),
        ]);
        assert_eq!(
            classify_chain(&g, "dm-1").verdict,
            EncryptionVerdict::Encrypted
        );
        // LUKS target over an LVM volume over a partition.
        let g = graph(vec![
            crypt("dm-1", &["dm-0"]),
            layered("dm-0", &["sda2"]),
            physical("sda2"),
        ]);
        assert_eq!(
            classify_chain(&g, "dm-1").verdict,
            EncryptionVerdict::Encrypted
        );
    }

    #[test]
    fn plain_lvm_is_not_encrypted_with_a_trace() {
        let g = graph(vec![layered("dm-0", &["sda2"]), physical("sda2")]);
        let r = classify_chain(&g, "dm-0");
        assert_eq!(r.verdict, EncryptionVerdict::NotEncrypted);
        assert_eq!(r.trace, vec!["dm-0", "sda2"]);
    }

    #[test]
    fn raid_with_one_plain_member_is_partially_encrypted() {
        let g = graph(vec![
            layered("md0", &["sda2", "sdb2"]),
            crypt("dm-0", &["sda2"]),
            physical("sda2"),
            physical("sdb2"),
        ]);
        // md0 slaves are the raw partitions here: both plain.
        assert_eq!(
            classify_chain(&g, "md0").verdict,
            EncryptionVerdict::NotEncrypted
        );
        // RAID over one LUKS member and one plain member.
        let g = graph(vec![
            layered("md0", &["dm-0", "sdb2"]),
            crypt("dm-0", &["sda2"]),
            physical("sda2"),
            physical("sdb2"),
        ]);
        assert_eq!(
            classify_chain(&g, "md0").verdict,
            EncryptionVerdict::PartiallyEncrypted
        );
    }

    #[test]
    fn untraceable_branches_stop_the_proof() {
        // Virtual disk end.
        let g = graph(vec![node(
            "vda1",
            NodeKind::VirtualDisk,
            CryptRead::NotCrypt,
            SlaveRead::Endpoint,
        )]);
        let r = classify_chain(&g, "vda1");
        assert_eq!(r.verdict, EncryptionVerdict::Unknown);
        assert!(r.reason.contains("virtual disk"), "reason: {}", r.reason);

        // Loop device end.
        let g = graph(vec![node(
            "loop0",
            NodeKind::Loop,
            CryptRead::NotCrypt,
            SlaveRead::Endpoint,
        )]);
        assert_eq!(
            classify_chain(&g, "loop0").verdict,
            EncryptionVerdict::Unknown
        );

        // Unreadable encryption marker on a mapper device.
        let g = graph(vec![
            node(
                "dm-0",
                NodeKind::Layered,
                CryptRead::Unreadable,
                SlaveRead::Slaves(vec!["sda2".to_string()]),
            ),
            physical("sda2"),
        ]);
        let r = classify_chain(&g, "dm-0");
        assert_eq!(r.verdict, EncryptionVerdict::Unknown);
        assert!(
            r.reason.contains("could not be read"),
            "reason: {}",
            r.reason
        );

        // Unreadable slaves.
        let g = graph(vec![node(
            "dm-0",
            NodeKind::Layered,
            CryptRead::NotCrypt,
            SlaveRead::Unreadable,
        )]);
        assert_eq!(
            classify_chain(&g, "dm-0").verdict,
            EncryptionVerdict::Unknown
        );

        // Missing node and a looping chain.
        let g = graph(vec![layered("dm-0", &["dm-0"])]);
        assert_eq!(
            classify_chain(&g, "dm-9").verdict,
            EncryptionVerdict::Unknown
        );
        let r = classify_chain(&g, "dm-0");
        assert_eq!(r.verdict, EncryptionVerdict::Unknown);
        assert!(r.reason.contains("loops"), "reason: {}", r.reason);
    }

    #[test]
    fn crypt_uuid_spellings() {
        assert!(is_crypt_uuid("CRYPT-LUKS2-abc123-root"));
        assert!(is_crypt_uuid("CRYPT-LUKS1-abc123-root"));
        assert!(is_crypt_uuid("CRYPT-PLAIN-swap"));
        assert!(is_crypt_uuid("CRYPT-TCRYPT-vol"));
        assert!(!is_crypt_uuid("CRYPT-INTEGRITY-abc"));
        assert!(!is_crypt_uuid("LVM-abc123"));
        assert!(!is_crypt_uuid("VERITY-abc"));
    }

    #[test]
    fn node_kinds_from_names() {
        assert_eq!(node_kind("sda2"), NodeKind::Physical);
        assert_eq!(node_kind("nvme0n1p2"), NodeKind::Physical);
        assert_eq!(node_kind("mmcblk0p1"), NodeKind::Physical);
        assert_eq!(node_kind("dm-0"), NodeKind::Layered);
        assert_eq!(node_kind("md0"), NodeKind::Layered);
        assert_eq!(node_kind("vda1"), NodeKind::VirtualDisk);
        assert_eq!(node_kind("xvda1"), NodeKind::VirtualDisk);
        assert_eq!(node_kind("loop0"), NodeKind::Loop);
        assert_eq!(node_kind("zram0"), NodeKind::Zram);
        assert_eq!(node_kind("sr0"), NodeKind::UnknownKind);
        assert_eq!(node_kind("nbd0"), NodeKind::UnknownKind);
    }

    #[test]
    fn mounts_and_swaps_parse() {
        let mounts = parse_mounts(
            "/dev/mapper/vg-root / ext4 rw,relatime 0 0\n/dev/sda2 /home\\040dir ext4 rw 0 0\ntmpfs /run tmpfs rw 0 0\n",
        );
        assert_eq!(mounts.len(), 3);
        assert_eq!(mounts[0].0, "/dev/mapper/vg-root");
        assert_eq!(mounts[1].1, "/home dir");
        let swaps = parse_swaps(
            "Filename\tType\tSize\tUsed\tPriority\n/dev/sda3 partition 4194300 0 -2\n/swapfile file 2097148 0 -3\n",
        );
        assert_eq!(swaps.len(), 2);
        assert_eq!(swaps[0], ("/dev/sda3".to_string(), "partition".to_string()));
        assert_eq!(swaps[1].1, "file");
    }

    fn mount(source: &str, mountpoint: &str, starts: &[&str]) -> MountEvidence {
        MountEvidence {
            source: source.to_string(),
            mountpoint: mountpoint.to_string(),
            fstype: "ext4".to_string(),
            starts: starts.iter().map(|s| s.to_string()).collect(),
            starts_complete: true,
        }
    }

    fn evidence() -> DiskEncryptionEvidence {
        DiskEncryptionEvidence {
            container: false,
            virtual_machine: false,
            nodes: graph(vec![physical("sda2"), physical("sdb1")]),
            mounts: vec![
                mount("/dev/sda2", "/", &["sda2"]),
                mount("/dev/sdb1", "/home", &["sdb1"]),
            ],
            swaps: Vec::new(),
            home: PathBuf::from("/home/user"),
        }
    }

    #[test]
    fn classify_scores_plain_system_and_home() {
        let s = classify(&evidence());
        assert_eq!(s.state, EncryptionVerdict::NotEncrypted);
        assert_eq!(s.system, EncryptionVerdict::NotEncrypted);
        assert_eq!(s.home, Some(EncryptionVerdict::NotEncrypted));
        assert_eq!(s.swap, SwapEncryption::NoSwap);
        assert!(s.detail.contains("sda2"), "detail: {}", s.detail);
    }

    #[test]
    fn classify_encrypted_system_with_plain_home_is_partial() {
        let mut ev = evidence();
        ev.nodes = graph(vec![
            crypt("dm-0", &["sda2"]),
            physical("sda2"),
            physical("sdb1"),
        ]);
        ev.mounts[0] = mount("/dev/mapper/root", "/", &["dm-0"]);
        let s = classify(&ev);
        assert_eq!(s.system, EncryptionVerdict::Encrypted);
        assert_eq!(s.home, Some(EncryptionVerdict::NotEncrypted));
        assert_eq!(s.state, EncryptionVerdict::PartiallyEncrypted);
    }

    #[test]
    fn home_on_the_system_filesystem_is_not_judged_twice() {
        let mut ev = evidence();
        ev.mounts = vec![mount("/dev/sda2", "/", &["sda2"])];
        let s = classify(&ev);
        assert_eq!(s.home, None);
        assert_eq!(s.state, EncryptionVerdict::NotEncrypted);
    }

    #[test]
    fn virtual_machine_downgrades_plain_but_not_encrypted() {
        let mut ev = evidence();
        ev.virtual_machine = true;
        let s = classify(&ev);
        assert_eq!(s.state, EncryptionVerdict::Unknown);
        assert_eq!(s.system, EncryptionVerdict::Unknown);
        assert!(s.detail.contains("virtual machine"), "detail: {}", s.detail);

        ev.nodes = graph(vec![
            crypt("dm-0", &["sda2"]),
            physical("sda2"),
            physical("sdb1"),
        ]);
        ev.mounts = vec![mount("/dev/mapper/root", "/", &["dm-0"])];
        let s = classify(&ev);
        assert_eq!(s.state, EncryptionVerdict::Encrypted);
    }

    #[test]
    fn zfs_and_unresolved_sources_are_unknown() {
        let mut ev = evidence();
        ev.mounts = vec![MountEvidence {
            source: "tank/root".to_string(),
            mountpoint: "/".to_string(),
            fstype: "zfs".to_string(),
            starts: Vec::new(),
            starts_complete: false,
        }];
        let s = classify(&ev);
        assert_eq!(s.system, EncryptionVerdict::Unknown);
        assert!(s.detail.contains("ZFS"), "detail: {}", s.detail);

        ev.mounts = vec![mount("overlay", "/", &[])];
        let s = classify(&ev);
        assert_eq!(s.system, EncryptionVerdict::Unknown);
    }

    #[test]
    fn swap_verdicts() {
        let mut ev = evidence();
        ev.mounts = vec![mount("/dev/sda2", "/", &["sda2"])];
        // Plain swap partition.
        ev.swaps = vec![SwapEvidence {
            name: "/dev/sda3".to_string(),
            starts: vec!["sda3".to_string()],
            starts_complete: true,
            in_memory: false,
        }];
        ev.nodes.insert("sda3".to_string(), physical("sda3"));
        assert_eq!(classify(&ev).swap, SwapEncryption::NotEncrypted);
        // zram swap is safe on its own.
        ev.swaps = vec![SwapEvidence {
            name: "/dev/zram0".to_string(),
            starts: Vec::new(),
            starts_complete: true,
            in_memory: true,
        }];
        assert_eq!(classify(&ev).swap, SwapEncryption::Encrypted);
        // Swap file on the plain root filesystem.
        ev.swaps = vec![SwapEvidence {
            name: "/swapfile".to_string(),
            starts: vec!["sda2".to_string()],
            starts_complete: true,
            in_memory: false,
        }];
        assert_eq!(classify(&ev).swap, SwapEncryption::NotEncrypted);
        // Untraceable swap.
        ev.swaps = vec![SwapEvidence {
            name: "/dev/loop0".to_string(),
            starts: vec!["loop0".to_string()],
            starts_complete: true,
            in_memory: false,
        }];
        ev.nodes.insert(
            "loop0".to_string(),
            node(
                "loop0",
                NodeKind::Loop,
                CryptRead::NotCrypt,
                SlaveRead::Endpoint,
            ),
        );
        assert_eq!(classify(&ev).swap, SwapEncryption::Unknown);
    }

    #[test]
    fn container_is_unknown() {
        let mut ev = evidence();
        ev.container = true;
        let s = classify(&ev);
        assert_eq!(s.state, EncryptionVerdict::Unknown);
        assert!(s.container);
    }

    #[test]
    fn evidence_reads_a_fixture_tree() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let block = root.join("sys/class/block");
        // A LUKS target over sda2 holding the root filesystem.
        std::fs::create_dir_all(block.join("dm-0/dm")).unwrap();
        std::fs::create_dir_all(block.join("dm-0/slaves/sda2")).unwrap();
        std::fs::write(block.join("dm-0/dm/uuid"), "CRYPT-LUKS2-abc-root\n").unwrap();
        std::fs::write(block.join("dm-0/dm/name"), "root\n").unwrap();
        std::fs::create_dir_all(block.join("sda2")).unwrap();
        // A plain swap partition.
        std::fs::create_dir_all(block.join("sda3")).unwrap();
        std::fs::create_dir_all(root.join("proc")).unwrap();
        std::fs::write(
            root.join("proc/mounts"),
            "/dev/mapper/root / ext4 rw,relatime 0 0\n",
        )
        .unwrap();
        std::fs::write(
            root.join("proc/swaps"),
            "Filename Type Size Used Priority\n/dev/sda3 partition 4194300 0 -2\n",
        )
        .unwrap();

        let s = classify(&collect_evidence(root, Path::new("/home/user"), false));
        assert_eq!(s.system, EncryptionVerdict::Encrypted);
        assert_eq!(s.state, EncryptionVerdict::Encrypted);
        assert_eq!(s.swap, SwapEncryption::NotEncrypted);
        assert!(s.detail.contains("dm-0 over sda2"), "detail: {}", s.detail);
    }

    #[test]
    fn default_summary_is_not_collected() {
        let s = DiskEncryptionSummary::default();
        assert_eq!(s.state, EncryptionVerdict::Unknown);
        assert_eq!(s.detail, NOT_COLLECTED);
    }
}
