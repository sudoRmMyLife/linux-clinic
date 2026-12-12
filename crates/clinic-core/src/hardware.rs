//! `clinic hardware`: what this machine is made of, in plain
//! language.
//!
//! The other tools answer momentary questions: vitals says how
//! the machine is doing right now, space says where the bytes
//! went, and the smart-health check warns when a drive starts
//! failing. None of them answers the question that comes first
//! on an unfamiliar machine: what is in here? This tool reads
//! the kernel's own hardware records (/proc/cpuinfo,
//! /proc/meminfo, /proc/mounts, the DMI identity files, the
//! block and PCI device trees under /sys, and `lspci` names
//! when that tool is installed) and reports the system model,
//! processor, memory, storage devices, graphics hardware and
//! the driver in use, and the kernel, with a plain read on the
//! parts that decide how the machine feels: a spinning system
//! disk, a tight memory size, an old firmware, a graphics
//! device with no real driver.
//!
//! The report states its edges instead of hiding them. Memory
//! type, speed, and slot layout live in firmware tables that
//! need administrator access, so the report names that gap
//! instead of guessing. Graphics model names come from
//! `lspci`; without it the vendor and driver stand in. Serial
//! numbers and UUIDs are never read: the DMI files that carry
//! them are not opened. Everything is read-only and local.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::sys;
use crate::vitals::{Note, NoteLevel};

/// Storage devices kept in the report at most. A storage
/// server can carry more; the rest are counted as hidden.
const MAX_DISKS: usize = 32;
/// Graphics devices kept in the report at most.
const MAX_GRAPHICS: usize = 8;
/// Memory at or below this size feels tight on a modern
/// desktop (4 GiB of sticks reports slightly less than this
/// as usable, which is exactly the case meant).
const MEMORY_LOOK_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Memory at or below this size is workable but worth
/// knowing about.
const MEMORY_WATCH_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Firmware older than this earns a watch note (five years).
const FIRMWARE_WATCH_SECONDS: u64 = 5 * 365 * 24 * 60 * 60;
/// Read caps, so a crafted file cannot make the report
/// allocate without bound.
const CPUINFO_CAP: u64 = 4 * 1024 * 1024;
const SMALL_CAP: u64 = 1024 * 1024;
const TINY_CAP: u64 = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    /// Maker of the system, from the firmware identity files.
    /// Null when the firmware reports no usable name.
    pub vendor: Option<String>,
    /// Model name of the system. Null like `vendor`.
    pub product: Option<String>,
    /// Motherboard maker and model, when the firmware names
    /// a board. Null on most laptops and virtual machines.
    pub board: Option<String>,
    /// Form factor in plain words ("Laptop", "Desktop",
    /// "Rack mount", ...). Null when the firmware does not
    /// say or uses a code the clinic does not translate.
    pub chassis: Option<String>,
    /// BIOS or UEFI firmware version. Null when unreadable.
    pub firmware_version: Option<String>,
    /// Firmware release date as YYYY-MM-DD. Null when the
    /// firmware date cannot be read or parsed.
    pub firmware_date: Option<String>,
    /// The hypervisor this machine runs under ("QEMU/KVM",
    /// "VirtualBox", ...), or "virtual machine" when only
    /// the processor's hypervisor flag gives it away. Null
    /// on physical hardware.
    pub virtual_machine: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuHw {
    /// Processor model name, cleaned of trademark marks.
    /// Null when the kernel reports no model.
    pub model: Option<String>,
    /// Physical cores. Null when neither the topology files
    /// nor the processor records can prove a count.
    pub physical_cores: Option<usize>,
    /// Hardware threads (logical processors) the kernel sees.
    pub threads: usize,
    /// Highest clock the kernel reports, in MHz. Null when
    /// the machine exposes no frequency scaling data, which
    /// is common in virtual machines.
    pub max_mhz: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryHw {
    /// Usable memory the kernel reports (MemTotal).
    pub total_bytes: u64,
    /// Swap space configured. Zero when there is none.
    pub swap_total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelInfo {
    /// Kernel release, for example "6.8.0-45-generic".
    pub version: String,
    /// Machine architecture, for example "x86_64" or
    /// "aarch64". Null when it cannot be read.
    pub architecture: Option<String>,
}

/// What kind of storage a device is, in the terms that
/// decide how it feels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiskKind {
    /// NVMe solid-state drive.
    Nvme,
    /// SATA or SAS solid-state drive.
    Ssd,
    /// Spinning hard drive.
    Hdd,
    /// Flash storage on an SD or eMMC controller.
    Flash,
    /// A virtual disk from a hypervisor.
    Virtual,
    /// The kernel does not say whether the device spins.
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskInfo {
    /// Kernel device name, for example "nvme0n1" or "sda"
    /// (the device is /dev/<name>).
    pub name: String,
    /// Model name from the device itself. Null when the
    /// device reports none (common for virtual disks).
    pub model: Option<String>,
    /// Capacity in bytes, from the kernel's sector count.
    pub size_bytes: u64,
    pub kind: DiskKind,
    /// True for removable media (USB sticks, card readers).
    pub removable: bool,
    /// True when the root filesystem sits on this device.
    /// False for every device when the root filesystem does
    /// not map to one disk (overlay, LVM, RAID).
    pub holds_system: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuInfo {
    /// Model name from `lspci`, for example "NVIDIA GeForce
    /// RTX 3070". Null when `lspci` is not installed or does
    /// not name the device.
    pub name: Option<String>,
    /// Chip maker in plain words ("NVIDIA", "AMD", "Intel",
    /// ...). "Unknown" when the vendor id is not recognized.
    pub vendor: String,
    /// PCI vendor id as the kernel writes it, for example
    /// "0x10de".
    pub vendor_id: String,
    /// PCI device id, for example "0x2206".
    pub device_id: String,
    /// Kernel driver bound to the device ("nvidia",
    /// "amdgpu", "i915", ...). Null when no driver is in
    /// use.
    pub driver: Option<String>,
    /// Plain-language note on what the driver means. Null
    /// when the driver is not one the clinic explains.
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareReport {
    /// JSON schema version for scripts and CI. Bumped only
    /// when a change breaks existing consumers; see
    /// docs/JSON.md.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub generated_at: String,
    /// One-line summary: "All quiet", "Worth a look", or
    /// "No hardware data".
    pub verdict: String,
    pub notes: Vec<Note>,
    pub system: Option<SystemInfo>,
    pub cpu: Option<CpuHw>,
    pub memory: Option<MemoryHw>,
    pub kernel: Option<KernelInfo>,
    /// Storage devices: the system disk first, then by
    /// size, largest first.
    pub disks: Vec<DiskInfo>,
    /// Storage devices beyond the cap.
    pub hidden_disks: usize,
    /// Graphics devices, by PCI slot.
    pub graphics: Vec<GpuInfo>,
    /// Graphics devices beyond the cap.
    pub hidden_graphics: usize,
    /// Parts that could not be read on this system, with
    /// the reason.
    pub unavailable: Vec<String>,
    /// How the parts are holding up: drive wear, battery
    /// health, temperatures and fans, memory errors, and
    /// graphics load. Additive in schema version 1: reports
    /// written before this section existed load with an
    /// empty health picture.
    #[serde(default)]
    pub health: crate::hwhealth::HardwareHealth,
    /// Whether the firmware verifies the boot chain
    /// (Secure Boot), from the firmware variables.
    /// Additive in schema version 1: reports written
    /// before this section existed load with the
    /// not-collected summary.
    #[serde(default)]
    pub secure_boot: crate::secure_boot::SecureBootSummary,
    /// Whether the storage chains under the system and
    /// home filesystems pass through an encryption
    /// layer, and whether swap is encrypted. Additive
    /// in schema version 1: reports written before this
    /// section existed load with the not-collected
    /// summary.
    #[serde(default)]
    pub disk_encryption: crate::disk_encryption::DiskEncryptionSummary,
    /// The admin-written udev device rules, judged
    /// on the helper programs they name and whether
    /// the loader reads the files at all: device
    /// permissions, symlinks, and renames quietly
    /// never happen when a helper is gone. Additive
    /// in schema version 1: reports written before
    /// this section existed load with the
    /// not-collected summary.
    #[serde(default)]
    pub udev_rules: crate::udev_rules::UdevRulesSummary,
}

fn default_schema_version() -> u32 {
    1
}

/// Firmware identity fields, as read. Serial numbers and
/// UUIDs are deliberately not part of this input: the
/// files that carry them are never opened.
#[derive(Default)]
pub struct DmiInput {
    pub sys_vendor: Option<String>,
    pub product_name: Option<String>,
    pub product_version: Option<String>,
    pub board_vendor: Option<String>,
    pub board_name: Option<String>,
    pub bios_version: Option<String>,
    pub bios_date: Option<String>,
    pub chassis_type: Option<String>,
}

/// One storage device, as read from /sys/block.
pub struct DiskInput {
    pub name: String,
    /// Sector count from the size file (512-byte units).
    pub size_sectors: Option<u64>,
    /// The queue/rotational flag. None when unreadable.
    pub rotational: Option<bool>,
    pub removable: bool,
    pub model: Option<String>,
    pub vendor: Option<String>,
}

/// One PCI display controller, as read from
/// /sys/bus/pci/devices.
pub struct PciInput {
    /// Slot as the kernel names it, for example
    /// "0000:01:00.0".
    pub slot: String,
    pub vendor_id: String,
    pub device_id: String,
    pub driver: Option<String>,
}

/// Raw hardware records. Tests pass fixture values so the
/// report is deterministic on any machine.
#[derive(Default)]
pub struct HardwareInput {
    pub cpuinfo: Option<String>,
    pub meminfo: Option<String>,
    pub mounts: Option<String>,
    pub osrelease: Option<String>,
    pub architecture: Option<String>,
    pub max_freq_khz: Option<u64>,
    /// (package id, core id) per logical processor, from
    /// the topology files.
    pub topology: Vec<(u32, u32)>,
    pub dmi: DmiInput,
    pub disks: Vec<DiskInput>,
    pub pci_display: Vec<PciInput>,
    pub lspci: Option<String>,
    pub now_unix: u64,
    /// Hardware health readings, collected beside the
    /// identity records. Tests pass fixture health so the
    /// report is deterministic.
    pub health: crate::hwhealth::HardwareHealth,
    /// Secure Boot state, collected beside the firmware
    /// identity records. Tests pass a fixture summary.
    pub secure_boot: crate::secure_boot::SecureBootSummary,
    /// Disk encryption state, collected beside the
    /// storage records. Tests pass a fixture summary.
    pub disk_encryption: crate::disk_encryption::DiskEncryptionSummary,
    /// Device rules state, collected beside the
    /// device records. Tests pass a fixture summary.
    pub udev_rules: crate::udev_rules::UdevRulesSummary,
}

pub fn collect_hardware() -> HardwareReport {
    let cpuinfo = sys::read_capped(std::path::Path::new("/proc/cpuinfo"), CPUINFO_CAP);
    let meminfo = sys::read_capped(std::path::Path::new("/proc/meminfo"), SMALL_CAP);
    let mounts = sys::read_capped(std::path::Path::new("/proc/mounts"), SMALL_CAP);
    let osrelease = sys::read_capped(std::path::Path::new("/proc/sys/kernel/osrelease"), TINY_CAP)
        .map(|t| t.trim().to_string());
    let architecture = sys::run_capture("uname", &["-m"])
        .map(|out| out.stdout.trim().to_string())
        .filter(|a| !a.is_empty())
        .or_else(|| Some(std::env::consts::ARCH.to_string()));
    let max_freq_khz = sys::read_capped(
        std::path::Path::new("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq"),
        TINY_CAP,
    )
    .and_then(|t| t.trim().parse::<u64>().ok());

    let mut topology: Vec<(u32, u32)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/devices/system/cpu") {
        let mut cpu_dirs: Vec<std::path::PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| {
                        n.strip_prefix("cpu")
                            .map(|rest| {
                                !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
                            })
                            .unwrap_or(false)
                    })
                    .unwrap_or(false)
            })
            .collect();
        cpu_dirs.sort();
        for dir in cpu_dirs {
            let package = sys::read_capped(&dir.join("topology/physical_package_id"), TINY_CAP)
                .and_then(|t| t.trim().parse::<u32>().ok());
            let core = sys::read_capped(&dir.join("topology/core_id"), TINY_CAP)
                .and_then(|t| t.trim().parse::<u32>().ok());
            if let (Some(package), Some(core)) = (package, core) {
                topology.push((package, core));
            }
        }
    }

    let dmi_read = |name: &str| {
        sys::read_capped(
            &std::path::Path::new("/sys/class/dmi/id").join(name),
            TINY_CAP,
        )
    };
    let dmi = DmiInput {
        sys_vendor: dmi_read("sys_vendor"),
        product_name: dmi_read("product_name"),
        product_version: dmi_read("product_version"),
        board_vendor: dmi_read("board_vendor"),
        board_name: dmi_read("board_name"),
        bios_version: dmi_read("bios_version"),
        bios_date: dmi_read("bios_date"),
        chassis_type: dmi_read("chassis_type"),
    };

    let mut disks: Vec<DiskInput> = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/block") {
        let mut paths: Vec<std::path::PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            let name = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n.to_string(),
                None => continue,
            };
            if !is_disk_name(&name) {
                continue;
            }
            let size_sectors = sys::read_capped(&path.join("size"), TINY_CAP)
                .and_then(|t| t.trim().parse::<u64>().ok());
            let rotational =
                sys::read_capped(&path.join("queue/rotational"), TINY_CAP).and_then(|t| {
                    match t.trim() {
                        "0" => Some(false),
                        "1" => Some(true),
                        _ => None,
                    }
                });
            let removable = sys::read_capped(&path.join("removable"), TINY_CAP)
                .map(|t| t.trim() == "1")
                .unwrap_or(false);
            let model = sys::read_capped(&path.join("device/model"), TINY_CAP);
            let vendor = sys::read_capped(&path.join("device/vendor"), TINY_CAP);
            disks.push(DiskInput {
                name,
                size_sectors,
                rotational,
                removable,
                model,
                vendor,
            });
        }
    }

    let mut pci_display: Vec<PciInput> = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/bus/pci/devices") {
        let mut paths: Vec<std::path::PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            let class = sys::read_capped(&path.join("class"), TINY_CAP)
                .map(|t| t.trim().to_string())
                .unwrap_or_default();
            // Class 0x03xxxx is a display controller.
            if !class.starts_with("0x03") {
                continue;
            }
            let slot = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            let vendor_id = sys::read_capped(&path.join("vendor"), TINY_CAP)
                .map(|t| t.trim().to_lowercase())
                .unwrap_or_default();
            let device_id = sys::read_capped(&path.join("device"), TINY_CAP)
                .map(|t| t.trim().to_lowercase())
                .unwrap_or_default();
            let driver = std::fs::read_link(path.join("driver"))
                .ok()
                .and_then(|target| {
                    target
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.to_string())
                });
            pci_display.push(PciInput {
                slot,
                vendor_id,
                device_id,
                driver,
            });
        }
    }

    let lspci = if sys::which("lspci") {
        sys::run_capture("lspci", &["-mm"]).map(|out| out.stdout)
    } else {
        None
    };

    collect_from(HardwareInput {
        health: crate::hwhealth::collect_health(),
        secure_boot: crate::secure_boot::collect_secure_boot(),
        disk_encryption: crate::disk_encryption::collect_disk_encryption(),
        udev_rules: crate::udev_rules::collect_udev_rules(),
        cpuinfo,
        meminfo,
        mounts,
        osrelease,
        architecture,
        max_freq_khz,
        topology,
        dmi,
        disks,
        pci_display,
        lspci,
        now_unix: sys::now_unix(),
    })
}

/// True for whole storage devices the report lists. Loop,
/// ram, device-mapper, RAID, and optical devices are not
/// disks a user upgrades or fills, so they stay out.
fn is_disk_name(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("nvme") {
        // nvme<controller>n<namespace>
        let mut parts = rest.splitn(2, 'n');
        return matches!(
            (parts.next(), parts.next()),
            (Some(a), Some(b))
                if !a.is_empty()
                    && a.chars().all(|c| c.is_ascii_digit())
                    && !b.is_empty()
                    && b.chars().all(|c| c.is_ascii_digit())
        );
    }
    if let Some(rest) = name.strip_prefix("mmcblk") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
    }
    for prefix in ["sd", "hd", "vd", "xvd"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_lowercase());
        }
    }
    false
}

pub fn collect_from(input: HardwareInput) -> HardwareReport {
    let now = input.now_unix;

    let cpu = input
        .cpuinfo
        .as_deref()
        .and_then(|text| parse_cpuinfo(text, &input.topology, input.max_freq_khz));
    let hypervisor_flag = input
        .cpuinfo
        .as_deref()
        .map(cpuinfo_hypervisor)
        .unwrap_or(false);
    let memory = input.meminfo.as_deref().and_then(parse_meminfo);
    let kernel = input
        .osrelease
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|version| KernelInfo {
            version: cap_display(version, 128),
            architecture: input
                .architecture
                .as_deref()
                .map(str::trim)
                .filter(|a| !a.is_empty())
                .map(|a| cap_display(a, 32)),
        });
    let system = build_system(&input.dmi, hypervisor_flag);
    let firmware_unix = input
        .dmi
        .bios_date
        .as_deref()
        .and_then(parse_bios_date)
        .map(|(_, unix)| unix);

    let root_disk = input
        .mounts
        .as_deref()
        .and_then(root_source)
        .and_then(|source| root_disk_name(&source));

    let mut disks: Vec<DiskInfo> = Vec::new();
    for disk in &input.disks {
        let sectors = match disk.size_sectors {
            Some(s) if s > 0 => s,
            // A zero-size device is an empty card reader or
            // a placeholder; there is no storage to report.
            _ => continue,
        };
        disks.push(DiskInfo {
            name: disk.name.clone(),
            model: disk
                .model
                .as_deref()
                .and_then(clean_dmi_value)
                .map(|m| cap_display(&m, 128)),
            size_bytes: sectors.saturating_mul(512),
            kind: disk_kind(&disk.name, disk.rotational),
            removable: disk.removable,
            holds_system: root_disk.as_deref() == Some(disk.name.as_str()),
        });
    }
    disks.sort_by(|a, b| {
        b.holds_system
            .cmp(&a.holds_system)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.name.cmp(&b.name))
    });
    let hidden_disks = disks.len().saturating_sub(MAX_DISKS);
    disks.truncate(MAX_DISKS);

    let lspci_names = input.lspci.as_deref().map(parse_lspci).unwrap_or_default();
    let mut pci_display: Vec<&PciInput> = input.pci_display.iter().collect();
    pci_display.sort_by(|a, b| a.slot.cmp(&b.slot));
    let mut graphics: Vec<GpuInfo> = pci_display
        .iter()
        .map(|pci| {
            let vendor_id = pci.vendor_id.trim().to_lowercase();
            let name = lspci_names
                .iter()
                .find(|(slot, _)| slot_matches(&pci.slot, slot))
                .map(|(_, name)| name.clone());
            GpuInfo {
                name,
                vendor: vendor_name(&vendor_id).to_string(),
                vendor_id,
                device_id: pci.device_id.trim().to_lowercase(),
                driver: pci.driver.clone(),
                note: pci.driver.as_deref().and_then(driver_note),
            }
        })
        .collect();
    let hidden_graphics = graphics.len().saturating_sub(MAX_GRAPHICS);
    graphics.truncate(MAX_GRAPHICS);

    let mut unavailable: Vec<String> = Vec::new();
    if input.cpuinfo.is_none() {
        unavailable.push("processor details: /proc/cpuinfo could not be read".to_string());
    }
    if input.meminfo.is_none() {
        unavailable.push("memory totals: /proc/meminfo could not be read".to_string());
    } else {
        unavailable.push(
            "memory type, speed, and slot layout: reading them needs administrator access (dmidecode -t memory)"
                .to_string(),
        );
    }
    if system.is_none() {
        unavailable.push(
            "system model and firmware: the firmware identity files under /sys/class/dmi/id could not be read"
                .to_string(),
        );
    }
    if kernel.is_none() {
        unavailable
            .push("kernel version: /proc/sys/kernel/osrelease could not be read".to_string());
    }
    if disks.is_empty() && hidden_disks == 0 {
        unavailable.push("storage devices: none found under /sys/block".to_string());
    }
    if !disks.is_empty() && !disks.iter().any(|d| d.holds_system) {
        if input.mounts.is_none() {
            unavailable
                .push("which disk holds the system: /proc/mounts could not be read".to_string());
        } else {
            unavailable.push(
                "which disk holds the system: the root filesystem does not map to a single disk here (overlay, LVM, or RAID), so no disk is marked"
                    .to_string(),
            );
        }
    }
    if graphics.is_empty() && hidden_graphics == 0 {
        unavailable.push(
            "graphics: no display controller was found (a headless machine, or a virtual display the kernel does not expose)"
                .to_string(),
        );
    } else if input.lspci.is_none() {
        unavailable.push(
            "graphics model names: lspci is not installed, so the vendor and driver stand in for the model name"
                .to_string(),
        );
    }

    // Health gaps ride the same unavailable list, so the
    // report names every part it could not read in one place.
    unavailable.extend(input.health.unavailable.iter().cloned());

    if input.secure_boot.state == crate::secure_boot::SecureBootState::Unknown
        && input.secure_boot.detail != crate::secure_boot::NOT_COLLECTED
    {
        unavailable.push(format!("Secure Boot state: {}", input.secure_boot.detail));
    }

    if input.disk_encryption.state == crate::disk_encryption::EncryptionVerdict::Unknown
        && input.disk_encryption.detail != crate::disk_encryption::NOT_COLLECTED
    {
        unavailable.push(format!(
            "Disk encryption state: {}",
            input.disk_encryption.detail
        ));
    }

    if input.udev_rules.state == crate::udev_rules::UdevRulesState::Unknown
        && input.udev_rules.detail != crate::udev_rules::NOT_COLLECTED
    {
        unavailable.push(format!("Device rules (udev): {}", input.udev_rules.detail));
    }

    let no_data = cpu.is_none()
        && memory.is_none()
        && kernel.is_none()
        && system.is_none()
        && disks.is_empty()
        && graphics.is_empty();

    let (verdict, notes) = if no_data {
        (
            "No hardware data".to_string(),
            vec![Note {
                level: NoteLevel::Look,
                text: "No hardware records could be read on this system: the processor, memory, firmware, storage, and graphics records are all unavailable."
                    .to_string(),
            }],
        )
    } else {
        let mut notes = assess(
            cpu.as_ref(),
            memory.as_ref(),
            system.as_ref(),
            firmware_unix,
            &disks,
            &graphics,
            now,
        );
        let health_notes = health_notes(&input.health);
        if !health_notes.is_empty() {
            notes.retain(|n| !n.text.starts_with("No hardware concerns stand out"));
        }
        notes.extend(health_notes);
        let secure_boot_notes = secure_boot_notes(&input.secure_boot);
        if !secure_boot_notes.is_empty() {
            notes.retain(|n| !n.text.starts_with("No hardware concerns stand out"));
        }
        notes.extend(secure_boot_notes);
        let disk_encryption_notes = disk_encryption_notes(&input.disk_encryption);
        if !disk_encryption_notes.is_empty() {
            notes.retain(|n| !n.text.starts_with("No hardware concerns stand out"));
        }
        notes.extend(disk_encryption_notes);
        let udev_rules_notes = udev_rules_notes(&input.udev_rules);
        if !udev_rules_notes.is_empty() {
            notes.retain(|n| !n.text.starts_with("No hardware concerns stand out"));
        }
        notes.extend(udev_rules_notes);
        notes.sort_by_key(|n| match n.level {
            NoteLevel::Look => 0,
            NoteLevel::Watch => 1,
            NoteLevel::Good => 2,
        });
        let verdict = if notes.iter().any(|n| n.level == NoteLevel::Look) {
            "Worth a look"
        } else {
            "All quiet"
        };
        (verdict.to_string(), notes)
    };

    HardwareReport {
        schema_version: 1,
        generated_at_unix: now,
        generated_at: sys::format_datetime_z(now),
        verdict,
        notes,
        system,
        cpu,
        memory,
        kernel,
        disks,
        hidden_disks,
        graphics,
        hidden_graphics,
        unavailable,
        health: input.health,
        secure_boot: input.secure_boot,
        disk_encryption: input.disk_encryption,
        udev_rules: input.udev_rules,
    }
}

/// The plain read: look notes first, then watches, then
/// what is good. Every claim names its number.
fn assess(
    cpu: Option<&CpuHw>,
    memory: Option<&MemoryHw>,
    system: Option<&SystemInfo>,
    firmware_unix: Option<u64>,
    disks: &[DiskInfo],
    graphics: &[GpuInfo],
    now: u64,
) -> Vec<Note> {
    let mut notes: Vec<Note> = Vec::new();

    if let Some(system_disk) = disks.iter().find(|d| d.holds_system) {
        if system_disk.kind == DiskKind::Hdd {
            notes.push(Note {
                level: NoteLevel::Look,
                text: format!(
                    "Linux is installed on a spinning hard drive ({}). An SSD is the single biggest speed upgrade for this machine: boots, program starts, and updates all wait on the disk.",
                    system_disk.name
                ),
            });
        }
    }
    if let Some(memory) = memory {
        if memory.total_bytes <= MEMORY_LOOK_BYTES {
            notes.push(Note {
                level: NoteLevel::Look,
                text: format!(
                    "Only {} of memory. Modern desktops and browsers feel tight at this size; when memory fills, the machine swaps to disk and slows to a crawl.",
                    sys::human_bytes(memory.total_bytes)
                ),
            });
        }
    }
    if graphics
        .iter()
        .any(|g| g.driver.as_deref() == Some("simpledrm"))
    {
        notes.push(Note {
            level: NoteLevel::Look,
            text: "Graphics runs on a basic framebuffer driver (simpledrm), so hardware acceleration is off. The real graphics driver is not in use; check that the right driver package is installed."
                .to_string(),
        });
    }

    if let Some(memory) = memory {
        if memory.total_bytes > MEMORY_LOOK_BYTES && memory.total_bytes <= MEMORY_WATCH_BYTES {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "{} of memory is workable, but heavy browser use or a virtual machine will push it into swap. Memory is usually the cheapest upgrade when slots are free.",
                    sys::human_bytes(memory.total_bytes)
                ),
            });
        }
    }
    if let (Some(firmware_unix), Some(system)) = (firmware_unix, system) {
        if now > firmware_unix && now - firmware_unix > FIRMWARE_WATCH_SECONDS {
            let year = system
                .firmware_date
                .as_deref()
                .map(|d| d.get(..4).unwrap_or(d))
                .unwrap_or("");
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "The firmware (BIOS/UEFI) dates from {}. Check the maker's support page for a newer release; firmware updates often carry security fixes.",
                    year
                ),
            });
        }
    }
    if let Some(cpu) = cpu {
        if cpu.threads <= 2 {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "{} processor thread{}: the machine will feel slow whenever several things run at once, and software builds will take their time.",
                    cpu.threads,
                    if cpu.threads == 1 { "" } else { "s" }
                ),
            });
        }
    }
    if let Some(vm) = system.and_then(|s| s.virtual_machine.as_deref()) {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "This is a virtual machine ({}), so the hardware above is what the host chose to present, not physical parts. Upgrades happen on the host.",
                vm
            ),
        });
    }
    if let Some(gpu) = graphics.iter().find(|g| g.driver.is_none()) {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "A {} graphics device has no driver in use. On a desktop that means no hardware acceleration; on a headless server it may not matter.",
                gpu.vendor
            ),
        });
    }

    if let Some(system_disk) = disks.iter().find(|d| d.holds_system) {
        match system_disk.kind {
            DiskKind::Nvme => notes.push(Note {
                level: NoteLevel::Good,
                text: format!(
                    "Linux runs from an NVMe drive ({}), the fast kind of storage. The disk is not the bottleneck here.",
                    system_disk.name
                ),
            }),
            DiskKind::Ssd | DiskKind::Flash => notes.push(Note {
                level: NoteLevel::Good,
                text: format!(
                    "Linux runs from solid-state storage ({}), so boots and program starts do not wait on a spinning disk.",
                    system_disk.name
                ),
            }),
            _ => {}
        }
    }
    if notes.is_empty() {
        notes.push(Note {
            level: NoteLevel::Good,
            text: "No hardware concerns stand out: no slow system disk, no memory squeeze, and no driver gaps."
                .to_string(),
        });
    }
    notes
}

/// Notes from the Secure Boot state: an enforced boot
/// chain is a good note with the fact named, an
/// unenforced one is a look note, and a machine without
/// UEFI firmware or an unreadable variable store stays
/// quiet here (the JSON object and the unavailable list
/// carry those states). The scored version of the same
/// evidence lives in `clinic check`.
fn secure_boot_notes(secure_boot: &crate::secure_boot::SecureBootSummary) -> Vec<Note> {
    use crate::secure_boot::SecureBootState;
    match secure_boot.state {
        SecureBootState::Enforcing => vec![Note {
            level: NoteLevel::Good,
            text: "Secure Boot is on: the firmware verifies the boot chain (boot loader and kernel signatures) before it runs.".to_string(),
        }],
        SecureBootState::Off => vec![Note {
            level: NoteLevel::Look,
            text: "Secure Boot is switched off, so the firmware runs boot code without checking its signature. `clinic check` scores the same evidence and names the route to turn it on.".to_string(),
        }],
        SecureBootState::SetupMode => vec![Note {
            level: NoteLevel::Look,
            text: "Secure Boot is in setup mode with no keys enrolled, so boot signatures are not enforced. `clinic check` scores the same evidence and names the route to enroll keys.".to_string(),
        }],
        SecureBootState::NotUefi | SecureBootState::Unknown => Vec::new(),
    }
}

/// Notes from the disk encryption state: an encrypted
/// storage chain is a good note with the fact named, a
/// provably readable disk is a look note, and an
/// untraceable chain stays quiet here (the JSON object
/// and the unavailable list carry it). Plain swap is
/// a look note of its own, because it leaks memory
/// copies even on an encrypted system. The scored
/// version of the same evidence lives in
/// `clinic check`.
fn disk_encryption_notes(
    disk_encryption: &crate::disk_encryption::DiskEncryptionSummary,
) -> Vec<Note> {
    use crate::disk_encryption::{EncryptionVerdict, SwapEncryption};
    let mut notes = Vec::new();
    match disk_encryption.state {
        EncryptionVerdict::Encrypted => notes.push(Note {
            level: NoteLevel::Good,
            text: "Disk encryption is on: the storage chain under the system filesystem passes through an encryption layer, so a removed drive holds noise without the passphrase.".to_string(),
        }),
        EncryptionVerdict::NotEncrypted => notes.push(Note {
            level: NoteLevel::Look,
            text: "The disk holding the system is not encrypted, so anyone who takes the drive can read its files without signing in. `clinic check` scores the same evidence and names the routes to encrypt it.".to_string(),
        }),
        EncryptionVerdict::PartiallyEncrypted => notes.push(Note {
            level: NoteLevel::Look,
            text: "Part of the storage under the system or home filesystem is not encrypted, so part of the data can be read off the drive. `clinic check` scores the same evidence and names the routes to encrypt it.".to_string(),
        }),
        EncryptionVerdict::Unknown => {}
    }
    if disk_encryption.swap == SwapEncryption::NotEncrypted {
        notes.push(Note {
            level: NoteLevel::Look,
            text: "Swap sits on an unencrypted disk, so copies of memory can be read off it. `clinic check` scores the same evidence and names the fixes.".to_string(),
        });
    }
    notes
}

/// Notes from the device rules state: broken
/// admin-written rules are a look note, so they
/// lead the read, because the device setup they
/// describe quietly never happens; healthy rules
/// are a good note with the fact named, and an
/// unjudgeable state stays quiet here (the JSON
/// object and the unavailable list carry it). The
/// scored version of the same evidence lives in
/// `clinic check`.
fn udev_rules_notes(udev_rules: &crate::udev_rules::UdevRulesSummary) -> Vec<Note> {
    use crate::udev_rules::UdevRulesState;
    match udev_rules.state {
        UdevRulesState::Broken => vec![Note {
            level: NoteLevel::Look,
            text: format!(
                "Device rules that never take effect: {} `clinic check` scores the same evidence and names the repair routes.",
                udev_rules.detail
            ),
        }],
        UdevRulesState::Healthy => vec![Note {
            level: NoteLevel::Good,
            text: format!("Device rules (udev): {}", udev_rules.detail),
        }],
        UdevRulesState::Unknown => Vec::new(),
    }
}

/// Notes from the health readings: a part the health module
/// calls replace soon is a look note, a watched part is a
/// watch note, and healthy parts stay quiet here because
/// their sections below say so with numbers. Every note
/// names the part and its worst reason; the scored version
/// of the same evidence lives in `clinic check`.
fn health_notes(health: &crate::hwhealth::HardwareHealth) -> Vec<Note> {
    use crate::hwhealth::{HealthVerdict, TempState};
    let mut notes: Vec<Note> = Vec::new();
    let level_for = |verdict: HealthVerdict| match verdict {
        HealthVerdict::ReplaceSoon => Some(NoteLevel::Look),
        HealthVerdict::Watch => Some(NoteLevel::Watch),
        HealthVerdict::Healthy => None,
    };
    for drive in &health.drives {
        if let Some(level) = level_for(drive.verdict) {
            let reason = drive.reasons.first().cloned().unwrap_or_default();
            notes.push(Note {
                level,
                text: format!(
                    "Drive /dev/{} is {}. {} Back up anything important on it and plan the replacement; `clinic check` scores the same evidence.",
                    drive.name,
                    match drive.verdict {
                        HealthVerdict::ReplaceSoon => "ready for replacement",
                        _ => "showing wear to watch",
                    },
                    reason
                ),
            });
        }
    }
    for battery in &health.batteries {
        if let Some(level) = level_for(battery.verdict) {
            let reason = battery.reasons.first().cloned().unwrap_or_default();
            notes.push(Note {
                level,
                text: format!(
                    "Battery {} is {}. {} `clinic check` scores the same evidence.",
                    battery.name,
                    match battery.verdict {
                        HealthVerdict::ReplaceSoon => "worn out",
                        _ => "worn",
                    },
                    reason
                ),
            });
        }
    }
    match health.thermals.verdict {
        TempState::Hot => notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "A part is running hot: {}. A hot processor or graphics processor slows itself down to stay safe, so the machine feels slower than its hardware should. Check vents, dust, and fans; `clinic check` scores the same evidence.",
                health.thermals.reasons.first().cloned().unwrap_or_default()
            ),
        }),
        TempState::Warm => notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "A part is running warm: {}. Sustained warmth shortens part life over months; check vents, dust, and fans when convenient.",
                health.thermals.reasons.first().cloned().unwrap_or_default()
            ),
        }),
        TempState::Normal => {}
    }
    if let Some(memory) = &health.memory {
        if let Some(level) = level_for(memory.verdict) {
            let reason = memory.reasons.first().cloned().unwrap_or_default();
            notes.push(Note {
                level,
                text: format!(
                    "Memory health needs attention: {}. `clinic check` scores the same evidence.",
                    reason
                ),
            });
        }
    }
    for gpu in &health.gpus {
        if let Some(level) = level_for(gpu.verdict) {
            let reason = gpu.reasons.first().cloned().unwrap_or_default();
            notes.push(Note {
                level,
                text: format!(
                    "Graphics {} is running warm: {}. Heat here means cooling work, not replacement.",
                    gpu.name, reason
                ),
            });
        }
    }
    notes
}

/// Parse /proc/cpuinfo. Returns None when no processor
/// block can be found.
fn parse_cpuinfo(text: &str, topology: &[(u32, u32)], max_freq_khz: Option<u64>) -> Option<CpuHw> {
    let mut threads = 0usize;
    // Model candidates by priority: x86 "model name", then
    // the ARM board "Model", then "cpu model", then the
    // coarse ARM "Hardware" family name.
    let mut model_name: Option<String> = None;
    let mut model_field: Option<String> = None;
    let mut cpu_model: Option<String> = None;
    let mut hardware_field: Option<String> = None;
    let mut pairs: HashSet<(u32, u32)> = HashSet::new();
    let mut sockets: HashSet<u32> = HashSet::new();
    let mut cores_per_socket: Option<usize> = None;

    for block in text.split("\n\n") {
        let mut physical_id: Option<u32> = None;
        let mut core_id: Option<u32> = None;
        let mut is_processor = false;
        for line in block.lines() {
            let (key, value) = match line.split_once(':') {
                Some((k, v)) => (k.trim(), v.trim()),
                None => continue,
            };
            match key {
                "processor" => is_processor = true,
                "model name" => {
                    if model_name.is_none() && !value.is_empty() {
                        model_name = Some(clean_cpu_model(value));
                    }
                }
                "Model" => {
                    if model_field.is_none() && !value.is_empty() {
                        model_field = Some(clean_cpu_model(value));
                    }
                }
                "cpu model" => {
                    if cpu_model.is_none() && !value.is_empty() {
                        cpu_model = Some(clean_cpu_model(value));
                    }
                }
                "Hardware" => {
                    if hardware_field.is_none() && !value.is_empty() {
                        hardware_field = Some(clean_cpu_model(value));
                    }
                }
                "physical id" => physical_id = value.parse().ok(),
                "core id" => core_id = value.parse().ok(),
                "cpu cores" if cores_per_socket.is_none() => {
                    cores_per_socket = value.parse().ok();
                }
                _ => {}
            }
        }
        if is_processor {
            threads += 1;
            if let Some(socket) = physical_id {
                sockets.insert(socket);
                if let Some(core) = core_id {
                    pairs.insert((socket, core));
                }
            }
        }
    }
    if threads == 0 {
        return None;
    }

    let physical_cores = if !topology.is_empty() {
        let unique: HashSet<(u32, u32)> = topology.iter().copied().collect();
        Some(unique.len())
    } else if !pairs.is_empty() {
        Some(pairs.len())
    } else {
        cores_per_socket.map(|per_socket| per_socket * sockets.len().max(1))
    }
    .filter(|cores| *cores > 0)
    .map(|cores| cores.min(threads));

    Some(CpuHw {
        model: model_name.or(model_field).or(cpu_model).or(hardware_field),
        physical_cores,
        threads,
        max_mhz: max_freq_khz.map(|khz| khz / 1000).filter(|mhz| *mhz > 0),
    })
}

/// True when any processor block carries the hypervisor
/// flag: the kernel is running under a hypervisor.
fn cpuinfo_hypervisor(text: &str) -> bool {
    text.lines().any(|line| {
        line.split_once(':')
            .map(|(k, v)| {
                (k.trim() == "flags" || k.trim() == "Features")
                    && v.split_whitespace().any(|f| f == "hypervisor")
            })
            .unwrap_or(false)
    })
}

/// Clean a processor model for display: trademark marks
/// and the clock suffix go, the name stays.
fn clean_cpu_model(raw: &str) -> String {
    let mut text = raw.to_string();
    for mark in ["(R)", "(TM)", "(r)", "(tm)"] {
        text = text.replace(mark, "");
    }
    if let Some(pos) = text.find(" CPU @") {
        text.truncate(pos);
    }
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    cap_display(&collapsed, 128)
}

/// Parse MemTotal and SwapTotal from /proc/meminfo. The
/// file's "kB" is really kibibytes.
fn parse_meminfo(text: &str) -> Option<MemoryHw> {
    let mut total: Option<u64> = None;
    let mut swap: u64 = 0;
    for line in text.lines() {
        let (key, rest) = match line.split_once(':') {
            Some(pair) => pair,
            None => continue,
        };
        let value_kb: Option<u64> = rest.split_whitespace().next().and_then(|n| n.parse().ok());
        match key.trim() {
            "MemTotal" => total = value_kb.map(|kb| kb.saturating_mul(1024)),
            "SwapTotal" => swap = value_kb.map(|kb| kb.saturating_mul(1024)).unwrap_or(0),
            _ => {}
        }
    }
    total.filter(|t| *t > 0).map(|total_bytes| MemoryHw {
        total_bytes,
        swap_total_bytes: swap,
    })
}

/// The source of the root filesystem from /proc/mounts.
fn root_source(mounts: &str) -> Option<String> {
    for line in mounts.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 2 && fields[1] == "/" {
            return Some(fields[0].to_string());
        }
    }
    None
}

/// Map a root device path to its whole-disk name:
/// /dev/nvme0n1p2 -> nvme0n1, /dev/sda1 -> sda. Overlay,
/// LVM, and other non-disk sources map to nothing.
fn root_disk_name(source: &str) -> Option<String> {
    let name = source.strip_prefix("/dev/")?;
    if name.contains('/') {
        return None;
    }
    if name.starts_with("nvme") || name.starts_with("mmcblk") {
        // Partition suffix is p<digits> after the disk part.
        if let Some(pos) = name.rfind('p') {
            let (disk, part) = name.split_at(pos);
            let digits = &part[1..];
            if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
                return Some(disk.to_string());
            }
        }
        return Some(name.to_string());
    }
    for prefix in ["sd", "hd", "vd", "xvd"] {
        if name.starts_with(prefix) {
            let disk = name.trim_end_matches(|c: char| c.is_ascii_digit());
            if disk.len() > prefix.len() {
                return Some(disk.to_string());
            }
            return Some(name.to_string());
        }
    }
    None
}

fn disk_kind(name: &str, rotational: Option<bool>) -> DiskKind {
    if name.starts_with("nvme") {
        DiskKind::Nvme
    } else if name.starts_with("vd") || name.starts_with("xvd") {
        DiskKind::Virtual
    } else if name.starts_with("mmcblk") {
        DiskKind::Flash
    } else {
        match rotational {
            Some(true) => DiskKind::Hdd,
            Some(false) => DiskKind::Ssd,
            None => DiskKind::Unknown,
        }
    }
}

/// Firmware strings that mean "nothing here": makers ship
/// placeholder text in identity fields they never filled.
fn clean_dmi_value(raw: &str) -> Option<String> {
    let value = raw.trim();
    let lowered = value.to_lowercase();
    const PLACEHOLDERS: [&str; 15] = [
        "",
        "none",
        "not specified",
        "to be filled by o.e.m.",
        "to be filled by o.e.m",
        "default string",
        "system product name",
        "system manufacturer",
        "system version",
        "not applicable",
        "not settable",
        "n/a",
        "unknown",
        "0",
        "0123456789",
    ];
    if PLACEHOLDERS.contains(&lowered.as_str()) {
        return None;
    }
    Some(sys::sanitize_display(value))
}

/// Parse a firmware date (MM/DD/YYYY) into ISO text and a
/// unix timestamp. Anything else is not a date the clinic
/// will quote.
fn parse_bios_date(raw: &str) -> Option<(String, u64)> {
    let parts: Vec<&str> = raw.trim().split('/').collect();
    if parts.len() != 3 {
        return None;
    }
    let month: u32 = parts[0].parse().ok()?;
    let day: u32 = parts[1].parse().ok()?;
    let year: i64 = parts[2].parse().ok()?;
    if !(1980..=2100).contains(&year) {
        return None;
    }
    let unix = sys::unix_from_civil(year, month, day, 0, 0, 0)?;
    Some((format!("{:04}-{:02}-{:02}", year, month, day), unix))
}

/// SMBIOS chassis type codes in plain words. Codes the
/// clinic does not translate stay null rather than guessed.
fn chassis_words(raw: &str) -> Option<String> {
    let code: u32 = raw.trim().parse().ok()?;
    let words = match code {
        3 => "Desktop",
        4 => "Low profile desktop",
        5 => "Pizza box",
        6 => "Mini tower",
        7 => "Tower",
        8 => "Portable",
        9 => "Laptop",
        10 => "Notebook",
        11 => "Hand held",
        13 => "All in one",
        14 => "Sub notebook",
        17 => "Main server chassis",
        23 => "Rack mount",
        24 => "Sealed-case PC",
        30 => "Tablet",
        31 => "Convertible",
        32 => "Detachable",
        35 => "Mini PC",
        36 => "Stick PC",
        _ => return None,
    };
    Some(words.to_string())
}

/// Name the hypervisor from firmware identity strings,
/// with the processor flag as a fallback.
fn detect_virtual_machine(dmi: &DmiInput, hypervisor_flag: bool) -> Option<String> {
    let haystack = [
        dmi.sys_vendor.as_deref(),
        dmi.product_name.as_deref(),
        dmi.board_vendor.as_deref(),
        dmi.board_name.as_deref(),
    ]
    .iter()
    .flatten()
    .map(|s| s.to_lowercase())
    .collect::<Vec<_>>()
    .join(" ");
    let named = if haystack.contains("cloud hypervisor") || haystack.contains("cloud-hypervisor") {
        Some("Cloud Hypervisor")
    } else if haystack.contains("virtualbox") {
        Some("VirtualBox")
    } else if haystack.contains("vmware") {
        Some("VMware")
    } else if haystack.contains("microsoft") && haystack.contains("virtual") {
        Some("Microsoft Hyper-V")
    } else if haystack.contains("qemu") || haystack.contains("bochs") || haystack.contains("kvm") {
        Some("QEMU/KVM")
    } else if haystack.contains("xen") {
        Some("Xen")
    } else if haystack.contains("parallels") {
        Some("Parallels")
    } else if haystack.contains("amazon ec2") {
        Some("Amazon EC2")
    } else if haystack.contains("google compute engine") {
        Some("Google Compute Engine")
    } else if haystack.contains("openstack") {
        Some("OpenStack")
    } else if haystack.contains("virtual machine") {
        Some("virtual machine")
    } else {
        None
    };
    match named {
        Some(name) => Some(name.to_string()),
        None if hypervisor_flag => Some("virtual machine".to_string()),
        None => None,
    }
}

fn build_system(dmi: &DmiInput, hypervisor_flag: bool) -> Option<SystemInfo> {
    let vendor = dmi.sys_vendor.as_deref().and_then(clean_dmi_value);
    let product = dmi.product_name.as_deref().and_then(clean_dmi_value);
    let board = match (
        dmi.board_vendor.as_deref().and_then(clean_dmi_value),
        dmi.board_name.as_deref().and_then(clean_dmi_value),
    ) {
        (Some(board_vendor), Some(board_name)) => {
            if board_name
                .to_lowercase()
                .starts_with(&board_vendor.to_lowercase())
            {
                Some(board_name)
            } else {
                Some(format!("{} {}", board_vendor, board_name))
            }
        }
        (None, Some(board_name)) => Some(board_name),
        _ => None,
    };
    let chassis = dmi.chassis_type.as_deref().and_then(chassis_words);
    let firmware_version = dmi.bios_version.as_deref().and_then(clean_dmi_value);
    let firmware_date = dmi
        .bios_date
        .as_deref()
        .and_then(parse_bios_date)
        .map(|(iso, _)| iso);
    let virtual_machine = detect_virtual_machine(dmi, hypervisor_flag);

    if vendor.is_none()
        && product.is_none()
        && board.is_none()
        && chassis.is_none()
        && firmware_version.is_none()
        && firmware_date.is_none()
        && virtual_machine.is_none()
    {
        return None;
    }
    Some(SystemInfo {
        vendor: vendor.map(|v| cap_display(&v, 128)),
        product: product.map(|v| cap_display(&v, 128)),
        board: board.map(|v| cap_display(&v, 128)),
        chassis,
        firmware_version: firmware_version.map(|v| cap_display(&v, 128)),
        firmware_date,
        virtual_machine,
    })
}

fn vendor_name(vendor_id: &str) -> &'static str {
    match vendor_id {
        "0x10de" => "NVIDIA",
        "0x1002" => "AMD",
        "0x8086" => "Intel",
        "0x1af4" => "Red Hat (virtio)",
        "0x15ad" => "VMware",
        "0x1234" => "QEMU",
        "0x1b36" => "Red Hat (QXL)",
        "0x1414" => "Microsoft",
        "0x13b5" => "ARM",
        "0x5143" => "Qualcomm",
        "0x14e4" => "Broadcom",
        "0x106b" => "Apple",
        "0x1a03" => "ASPEED",
        "0x102b" => "Matrox",
        "0x1013" => "Cirrus Logic",
        "0x1106" => "VIA",
        _ => "Unknown",
    }
}

/// What a graphics driver means, in plain words.
fn driver_note(driver: &str) -> Option<String> {
    let note = match driver {
        "nvidia" => "The proprietary NVIDIA driver: full 3D speed and CUDA support.",
        "nouveau" => {
            "The open driver for NVIDIA cards. Fine for the desktop; 3D speed and power saving lag the proprietary driver."
        }
        "amdgpu" => "The open AMD driver built into the kernel, the standard choice.",
        "radeon" => "The older open AMD driver for cards from before 2012.",
        "i915" => "The Intel graphics driver built into the kernel.",
        "xe" => "Intel's newer kernel graphics driver.",
        "virtio-pci" | "virtio_gpu" => "A virtual display from the hypervisor.",
        "vmwgfx" => "VMware's virtual display driver.",
        "bochs-drm" => "A basic virtual display (QEMU standard VGA).",
        "qxl" => "A virtual display (QEMU QXL).",
        "hyperv_drm" => "Hyper-V's virtual display.",
        "vc4" | "v3d" => "Raspberry Pi graphics driver.",
        "msm" => "The Qualcomm Adreno graphics driver.",
        "panfrost" | "lima" => "An open ARM Mali graphics driver.",
        "simpledrm" => {
            "A basic framebuffer driver: the desktop works, but hardware acceleration is off."
        }
        "ast" => "Server management graphics (ASPEED): a basic console display, not a desktop GPU.",
        "mgag200" => "Server management graphics (Matrox): a basic console display, not a desktop GPU.",
        _ => return None,
    };
    Some(note.to_string())
}

/// Parse `lspci -mm` display lines into (slot, model
/// name). The machine-readable format quotes its fields:
/// slot, class, vendor, device, then subsystem fields.
fn parse_lspci(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let slot = match line.split_whitespace().next() {
            Some(s) if s.contains(':') => s.to_string(),
            _ => continue,
        };
        let fields: Vec<&str> = line.split('"').collect();
        // Quoted fields land at odd indexes: 1 class,
        // 3 vendor, 5 device.
        if fields.len() < 6 {
            continue;
        }
        let class = fields[1];
        if !class.contains("VGA compatible controller")
            && !class.contains("3D controller")
            && !class.contains("Display controller")
        {
            continue;
        }
        let vendor = short_vendor(fields[3]);
        let device = device_name(fields[5]);
        let name = if device.to_lowercase().starts_with(&vendor.to_lowercase()) {
            device
        } else {
            format!("{} {}", vendor, device)
        };
        out.push((slot, cap_display(&sys::sanitize_display(&name), 128)));
    }
    out
}

/// Shorten a PCI vendor string for display.
fn short_vendor(raw: &str) -> String {
    let text = raw.trim();
    if text.contains("[AMD/ATI]") {
        return "AMD".to_string();
    }
    let mut short = text.to_string();
    for suffix in [
        " Corporation",
        ", Inc.",
        " Inc.",
        " Technologies",
        " Computer Inc.",
        " Co., Ltd.",
    ] {
        if let Some(stripped) = short.strip_suffix(suffix) {
            short = stripped.to_string();
        }
    }
    short.trim().to_string()
}

/// The marketing name inside a PCI device string:
/// "GA104 [GeForce RTX 3070]" reads as "GeForce RTX 3070".
fn device_name(raw: &str) -> String {
    let text = raw.trim();
    if let (Some(open), Some(close)) = (text.find('['), text.rfind(']')) {
        if close > open + 1 {
            return text[open + 1..close].trim().to_string();
        }
    }
    text.to_string()
}

/// A sysfs slot carries the PCI domain ("0000:01:00.0");
/// lspci omits a zero domain ("01:00.0").
fn slot_matches(sysfs_slot: &str, lspci_slot: &str) -> bool {
    sysfs_slot == lspci_slot || sysfs_slot.ends_with(&format!(":{}", lspci_slot))
}

/// Sanitize and cap a display string, in characters.
fn cap_display(raw: &str, max_chars: usize) -> String {
    let clean = sys::sanitize_display(raw);
    if clean.chars().count() <= max_chars {
        clean
    } else {
        clean.chars().take(max_chars).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CPUINFO_X86: &str = "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Core(TM) i7-12700K CPU @ 3.60GHz\nphysical id\t: 0\ncore id\t: 0\ncpu cores\t: 2\nflags\t\t: fpu vme de hypervisor avx2\n\nprocessor\t: 1\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Core(TM) i7-12700K CPU @ 3.60GHz\nphysical id\t: 0\ncore id\t: 1\ncpu cores\t: 2\nflags\t\t: fpu vme de hypervisor avx2\n\nprocessor\t: 2\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Core(TM) i7-12700K CPU @ 3.60GHz\nphysical id\t: 0\ncore id\t: 0\ncpu cores\t: 2\nflags\t\t: fpu vme de hypervisor avx2\n\nprocessor\t: 3\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Core(TM) i7-12700K CPU @ 3.60GHz\nphysical id\t: 0\ncore id\t: 1\ncpu cores\t: 2\nflags\t\t: fpu vme de hypervisor avx2\n";

    fn base_input() -> HardwareInput {
        HardwareInput {
            now_unix: 1_796_601_600,
            ..Default::default()
        }
    }

    #[test]
    fn cpuinfo_x86_counts_cores_and_cleans_model() {
        let cpu = parse_cpuinfo(CPUINFO_X86, &[], Some(5_000_000)).unwrap();
        assert_eq!(cpu.model.as_deref(), Some("Intel Core i7-12700K"));
        assert_eq!(cpu.threads, 4);
        // Two (socket, core) pairs across four threads.
        assert_eq!(cpu.physical_cores, Some(2));
        assert_eq!(cpu.max_mhz, Some(5000));
        assert!(cpuinfo_hypervisor(CPUINFO_X86));
    }

    #[test]
    fn cpuinfo_topology_wins_over_cpuinfo_pairs() {
        let topology = vec![(0, 0), (0, 1), (0, 2), (0, 3)];
        let cpu = parse_cpuinfo(CPUINFO_X86, &topology, None).unwrap();
        assert_eq!(cpu.physical_cores, Some(4));
        assert_eq!(cpu.max_mhz, None);
    }

    #[test]
    fn cpuinfo_arm_model_and_threads() {
        let text = "processor\t: 0\nFeatures\t: fp asimd evtstrm\n\nprocessor\t: 1\nFeatures\t: fp asimd evtstrm\n\nHardware\t: BCM2835\nModel\t\t: Raspberry Pi 4 Model B Rev 1.4\n";
        let cpu = parse_cpuinfo(text, &[], None).unwrap();
        assert_eq!(cpu.threads, 2);
        // The board Model outranks the coarse Hardware
        // family name.
        assert_eq!(cpu.model.as_deref(), Some("Raspberry Pi 4 Model B Rev 1.4"));
        assert_eq!(cpu.physical_cores, None);
    }

    #[test]
    fn cpuinfo_without_processors_is_none() {
        assert!(parse_cpuinfo("garbage\n", &[], None).is_none());
        assert!(parse_cpuinfo("", &[], None).is_none());
    }

    #[test]
    fn meminfo_reads_totals() {
        let mem = parse_meminfo(
            "MemTotal:       16384000 kB\nMemFree: 1 kB\nSwapTotal:      4194304 kB\n",
        )
        .unwrap();
        assert_eq!(mem.total_bytes, 16_384_000 * 1024);
        assert_eq!(mem.swap_total_bytes, 4_194_304 * 1024);
        assert!(parse_meminfo("MemFree: 1 kB\n").is_none());
        assert!(parse_meminfo("MemTotal: 0 kB\n").is_none());
    }

    #[test]
    fn root_disk_mapping() {
        assert_eq!(root_disk_name("/dev/nvme0n1p2").as_deref(), Some("nvme0n1"));
        assert_eq!(root_disk_name("/dev/nvme0n1").as_deref(), Some("nvme0n1"));
        assert_eq!(root_disk_name("/dev/mmcblk0p1").as_deref(), Some("mmcblk0"));
        assert_eq!(root_disk_name("/dev/sda1").as_deref(), Some("sda"));
        assert_eq!(root_disk_name("/dev/vdb").as_deref(), Some("vdb"));
        assert_eq!(root_disk_name("/dev/mapper/vg-root"), None);
        assert_eq!(root_disk_name("overlay"), None);
        assert_eq!(root_disk_name("/dev/dm-0"), None);
    }

    #[test]
    fn root_source_finds_slash() {
        let mounts =
            "proc /proc proc rw 0 0\n/dev/sda2 / ext4 rw 0 0\n/dev/sda1 /boot vfat rw 0 0\n";
        assert_eq!(root_source(mounts).as_deref(), Some("/dev/sda2"));
        assert_eq!(root_source("proc /proc proc rw 0 0\n"), None);
    }

    #[test]
    fn bios_date_parses_and_rejects() {
        let (iso, unix) = parse_bios_date("03/15/2024").unwrap();
        assert_eq!(iso, "2024-03-15");
        assert_eq!(unix, sys::unix_from_civil(2024, 3, 15, 0, 0, 0).unwrap());
        assert!(parse_bios_date("2024-03-15").is_none());
        assert!(parse_bios_date("13/40/2024").is_none());
        assert!(parse_bios_date("").is_none());
    }

    #[test]
    fn chassis_and_placeholders() {
        assert_eq!(chassis_words("9").as_deref(), Some("Laptop"));
        assert_eq!(chassis_words("23").as_deref(), Some("Rack mount"));
        assert_eq!(chassis_words("2"), None);
        assert_eq!(chassis_words("abc"), None);
        assert_eq!(clean_dmi_value("To be filled by O.E.M."), None);
        assert_eq!(clean_dmi_value("To Be Filled By O.E.M"), None);
        assert_eq!(clean_dmi_value("System Manufacturer"), None);
        assert_eq!(clean_dmi_value("Not Settable"), None);
        assert_eq!(clean_dmi_value("  None "), None);
        assert_eq!(clean_dmi_value("0"), None);
        assert_eq!(
            clean_dmi_value("ThinkPad X1 Carbon").as_deref(),
            Some("ThinkPad X1 Carbon")
        );
    }

    #[test]
    fn virtual_machine_detection() {
        let qemu = DmiInput {
            sys_vendor: Some("QEMU".to_string()),
            product_name: Some("Standard PC (Q35 + ICH9, 2009)".to_string()),
            ..Default::default()
        };
        assert_eq!(
            detect_virtual_machine(&qemu, false).as_deref(),
            Some("QEMU/KVM")
        );
        let surface = DmiInput {
            sys_vendor: Some("Microsoft Corporation".to_string()),
            product_name: Some("Surface Laptop 5".to_string()),
            ..Default::default()
        };
        assert_eq!(detect_virtual_machine(&surface, false), None);
        let hyperv = DmiInput {
            sys_vendor: Some("Microsoft Corporation".to_string()),
            product_name: Some("Virtual Machine".to_string()),
            ..Default::default()
        };
        assert_eq!(
            detect_virtual_machine(&hyperv, false).as_deref(),
            Some("Microsoft Hyper-V")
        );
        let bare = DmiInput::default();
        assert_eq!(
            detect_virtual_machine(&bare, true).as_deref(),
            Some("virtual machine")
        );
        assert_eq!(detect_virtual_machine(&bare, false), None);
    }

    #[test]
    fn disk_kinds() {
        assert_eq!(disk_kind("nvme0n1", Some(false)), DiskKind::Nvme);
        assert_eq!(disk_kind("sda", Some(true)), DiskKind::Hdd);
        assert_eq!(disk_kind("sda", Some(false)), DiskKind::Ssd);
        assert_eq!(disk_kind("sda", None), DiskKind::Unknown);
        assert_eq!(disk_kind("vda", Some(true)), DiskKind::Virtual);
        assert_eq!(disk_kind("mmcblk0", None), DiskKind::Flash);
        assert!(is_disk_name("nvme0n1"));
        assert!(is_disk_name("sda"));
        assert!(!is_disk_name("loop0"));
        assert!(!is_disk_name("dm-0"));
        assert!(!is_disk_name("sr0"));
    }

    #[test]
    fn lspci_names_parse() {
        let text = "00:02.0 \"VGA compatible controller\" \"Intel Corporation\" \"UHD Graphics 620\" -r07 \"Dell\" \"UHD Graphics 620\"\n01:00.0 \"VGA compatible controller\" \"NVIDIA Corporation\" \"GA104 [GeForce RTX 3070]\" -r01 \"NVIDIA Corporation\" \"GA104\"\n02:00.0 \"Network controller\" \"Intel Corporation\" \"Wi-Fi 6 AX200\"\n03:00.0 \"3D controller\" \"Advanced Micro Devices, Inc. [AMD/ATI]\" \"Navi 23 [Radeon RX 6600]\"\n";
        let names = parse_lspci(text);
        assert_eq!(names.len(), 3);
        assert_eq!(names[0].1, "Intel UHD Graphics 620");
        assert_eq!(names[1].1, "NVIDIA GeForce RTX 3070");
        assert_eq!(names[2].1, "AMD Radeon RX 6600");
        assert!(slot_matches("0000:01:00.0", "01:00.0"));
        assert!(slot_matches("0000:01:00.0", "0000:01:00.0"));
        assert!(!slot_matches("0000:02:00.0", "01:00.0"));
    }

    #[test]
    fn report_marks_system_disk_and_skips_empty_readers() {
        let mut input = base_input();
        input.mounts = Some("/dev/sda2 / ext4 rw 0 0\n".to_string());
        input.disks = vec![
            DiskInput {
                name: "sdb".to_string(),
                size_sectors: Some(0),
                rotational: Some(false),
                removable: true,
                model: None,
                vendor: None,
            },
            DiskInput {
                name: "nvme0n1".to_string(),
                size_sectors: Some(3_906_250_000),
                rotational: Some(false),
                removable: false,
                model: Some("Samsung SSD 990 PRO".to_string()),
                vendor: None,
            },
            DiskInput {
                name: "sda".to_string(),
                size_sectors: Some(1_953_525_168),
                rotational: Some(true),
                removable: false,
                model: Some("WDC WD10EZEX".to_string()),
                vendor: None,
            },
        ];
        let report = collect_from(input);
        assert_eq!(report.disks.len(), 2);
        // System disk first even though the NVMe is larger.
        assert_eq!(report.disks[0].name, "sda");
        assert!(report.disks[0].holds_system);
        assert_eq!(report.disks[0].kind, DiskKind::Hdd);
        assert_eq!(report.disks[1].kind, DiskKind::Nvme);
        // Spinning system disk is a look.
        assert_eq!(report.verdict, "Worth a look");
        assert!(report.notes[0].text.contains("spinning hard drive"));
    }

    #[test]
    fn report_nvme_system_disk_is_good() {
        let mut input = base_input();
        input.cpuinfo = Some(CPUINFO_X86.to_string());
        input.meminfo = Some("MemTotal: 33554432 kB\nSwapTotal: 0 kB\n".to_string());
        input.mounts = Some("/dev/nvme0n1p2 / ext4 rw 0 0\n".to_string());
        input.osrelease = Some("6.8.0-45-generic".to_string());
        input.architecture = Some("x86_64".to_string());
        input.disks = vec![DiskInput {
            name: "nvme0n1".to_string(),
            size_sectors: Some(3_906_250_000),
            rotational: Some(false),
            removable: false,
            model: None,
            vendor: None,
        }];
        input.pci_display = vec![PciInput {
            slot: "0000:01:00.0".to_string(),
            vendor_id: "0x10de".to_string(),
            device_id: "0x2206".to_string(),
            driver: Some("nvidia".to_string()),
        }];
        input.lspci = Some(
            "01:00.0 \"VGA compatible controller\" \"NVIDIA Corporation\" \"GA104 [GeForce RTX 3070]\"\n"
                .to_string(),
        );
        let report = collect_from(input);
        assert_eq!(report.verdict, "All quiet");
        assert_eq!(
            report.graphics[0].name.as_deref(),
            Some("NVIDIA GeForce RTX 3070")
        );
        assert_eq!(report.graphics[0].vendor, "NVIDIA");
        assert!(report
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Good && n.text.contains("NVMe")));
        assert_eq!(report.kernel.as_ref().unwrap().version, "6.8.0-45-generic");
    }

    #[test]
    fn report_low_memory_and_old_firmware() {
        let mut input = base_input();
        input.meminfo = Some("MemTotal: 3145728 kB\nSwapTotal: 1048576 kB\n".to_string());
        input.dmi = DmiInput {
            sys_vendor: Some("Dell Inc.".to_string()),
            product_name: Some("OptiPlex 7010".to_string()),
            bios_version: Some("A29".to_string()),
            bios_date: Some("06/12/2019".to_string()),
            chassis_type: Some("3".to_string()),
            ..Default::default()
        };
        let report = collect_from(input);
        assert_eq!(report.verdict, "Worth a look");
        let system = report.system.as_ref().unwrap();
        assert_eq!(system.chassis.as_deref(), Some("Desktop"));
        assert_eq!(system.firmware_date.as_deref(), Some("2019-06-12"));
        assert!(report
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Look && n.text.contains("memory")));
        assert!(report
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Watch && n.text.contains("2019")));
    }

    #[test]
    fn report_secure_boot_states_become_notes() {
        use crate::secure_boot::{SecureBootState, SecureBootSummary};
        let summary = |state: SecureBootState, detail: &str| SecureBootSummary {
            state,
            secure_boot_enabled: None,
            setup_mode: None,
            container: false,
            detail: detail.to_string(),
        };

        // Off: a look note, and the verdict follows it.
        let mut input = base_input();
        input.meminfo = Some("MemTotal: 16777216 kB\n".to_string());
        input.secure_boot = summary(SecureBootState::Off, "off");
        let report = collect_from(input);
        assert_eq!(report.verdict, "Worth a look");
        assert!(report
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Look && n.text.contains("Secure Boot is switched off")));

        // Enforcing: a good note naming the fact.
        let mut input = base_input();
        input.meminfo = Some("MemTotal: 16777216 kB\n".to_string());
        input.secure_boot = summary(SecureBootState::Enforcing, "on");
        let report = collect_from(input);
        assert!(report
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Good && n.text.contains("Secure Boot is on")));

        // Unknown with a real reason rides the unavailable
        // list; the not-collected default stays silent.
        let mut input = base_input();
        input.meminfo = Some("MemTotal: 16777216 kB\n".to_string());
        input.secure_boot = summary(SecureBootState::Unknown, "the store is not mounted");
        let report = collect_from(input);
        assert!(report
            .unavailable
            .iter()
            .any(|u| u.starts_with("Secure Boot state:")));
        let mut input = base_input();
        input.meminfo = Some("MemTotal: 16777216 kB\n".to_string());
        let report = collect_from(input);
        assert!(!report
            .unavailable
            .iter()
            .any(|u| u.starts_with("Secure Boot state:")));
    }

    #[test]
    fn report_disk_encryption_states_become_notes() {
        use crate::disk_encryption::{DiskEncryptionSummary, EncryptionVerdict, SwapEncryption};
        let summary =
            |state: EncryptionVerdict, swap: SwapEncryption, detail: &str| DiskEncryptionSummary {
                state,
                system: state,
                home: None,
                swap,
                virtual_machine: false,
                container: false,
                detail: detail.to_string(),
            };

        // Not encrypted: a look note, and the verdict
        // follows it.
        let mut input = base_input();
        input.meminfo = Some("MemTotal: 16777216 kB\n".to_string());
        input.disk_encryption = summary(
            EncryptionVerdict::NotEncrypted,
            SwapEncryption::NoSwap,
            "plain",
        );
        let report = collect_from(input);
        assert_eq!(report.verdict, "Worth a look");
        assert!(report
            .notes
            .iter()
            .any(|n| { n.level == NoteLevel::Look && n.text.contains("not encrypted") }));

        // Encrypted: a good note naming the fact. Plain
        // swap beside it is its own look note.
        let mut input = base_input();
        input.meminfo = Some("MemTotal: 16777216 kB\n".to_string());
        input.disk_encryption = summary(
            EncryptionVerdict::Encrypted,
            SwapEncryption::NotEncrypted,
            "encrypted",
        );
        let report = collect_from(input);
        assert!(report
            .notes
            .iter()
            .any(|n| { n.level == NoteLevel::Good && n.text.contains("Disk encryption is on") }));
        assert!(report.notes.iter().any(|n| {
            n.level == NoteLevel::Look && n.text.contains("Swap sits on an unencrypted disk")
        }));

        // Unknown with a real reason rides the
        // unavailable list; the not-collected default
        // stays silent.
        let mut input = base_input();
        input.meminfo = Some("MemTotal: 16777216 kB\n".to_string());
        input.disk_encryption = summary(
            EncryptionVerdict::Unknown,
            SwapEncryption::Unknown,
            "virtual disk",
        );
        let report = collect_from(input);
        assert!(report
            .unavailable
            .iter()
            .any(|u| u.starts_with("Disk encryption state:")));
        let mut input = base_input();
        input.meminfo = Some("MemTotal: 16777216 kB\n".to_string());
        let report = collect_from(input);
        assert!(!report
            .unavailable
            .iter()
            .any(|u| u.starts_with("Disk encryption state:")));
    }

    #[test]
    fn report_udev_rules_states_become_notes() {
        use crate::udev_rules::{UdevRulesState, UdevRulesSummary};
        let summary = |state: UdevRulesState, detail: &str| UdevRulesSummary {
            state,
            detail: detail.to_string(),
            ..UdevRulesSummary::default()
        };

        // Broken: a look note leads the read, and the
        // verdict follows it.
        let mut input = base_input();
        input.meminfo = Some("MemTotal: 16777216 kB\n".to_string());
        input.udev_rules = summary(
            UdevRulesState::Broken,
            "the admin-written udev rules have 1 fault",
        );
        let report = collect_from(input);
        assert_eq!(report.verdict, "Worth a look");
        assert_eq!(report.notes[0].level, NoteLevel::Look);
        assert!(
            report.notes[0]
                .text
                .contains("Device rules that never take effect"),
            "{}",
            report.notes[0].text
        );

        // Healthy: a good note naming the fact.
        let mut input = base_input();
        input.meminfo = Some("MemTotal: 16777216 kB\n".to_string());
        input.udev_rules = summary(
            UdevRulesState::Healthy,
            "no admin-written udev rules were found",
        );
        let report = collect_from(input);
        assert!(report
            .notes
            .iter()
            .any(|n| { n.level == NoteLevel::Good && n.text.contains("Device rules (udev):") }));

        // Unknown with a real reason rides the
        // unavailable list; the not-collected default
        // stays silent.
        let mut input = base_input();
        input.meminfo = Some("MemTotal: 16777216 kB\n".to_string());
        input.udev_rules = summary(UdevRulesState::Unknown, "running in a container");
        let report = collect_from(input);
        assert!(report
            .unavailable
            .iter()
            .any(|u| u.starts_with("Device rules (udev):")));
        let mut input = base_input();
        input.meminfo = Some("MemTotal: 16777216 kB\n".to_string());
        let report = collect_from(input);
        assert!(!report
            .unavailable
            .iter()
            .any(|u| u.starts_with("Device rules (udev):")));
    }

    #[test]
    fn report_bare_input_has_no_data() {
        let report = collect_from(base_input());
        assert_eq!(report.verdict, "No hardware data");
        assert!(report.cpu.is_none());
        assert!(report.disks.is_empty());
        assert!(!report.unavailable.is_empty());
    }

    #[test]
    fn report_graphics_without_lspci_names_the_gap() {
        let mut input = base_input();
        input.meminfo = Some("MemTotal: 16777216 kB\n".to_string());
        input.pci_display = vec![PciInput {
            slot: "0000:00:02.0".to_string(),
            vendor_id: "0x8086".to_string(),
            device_id: "0x5917".to_string(),
            driver: Some("i915".to_string()),
        }];
        let report = collect_from(input);
        assert_eq!(report.graphics[0].name, None);
        assert_eq!(report.graphics[0].vendor, "Intel");
        assert!(report.graphics[0]
            .note
            .as_deref()
            .unwrap()
            .contains("Intel"));
        assert!(report
            .unavailable
            .iter()
            .any(|u| u.contains("lspci is not installed")));
    }

    #[test]
    fn report_simpledrm_is_a_look() {
        let mut input = base_input();
        input.meminfo = Some("MemTotal: 16777216 kB\n".to_string());
        input.pci_display = vec![PciInput {
            slot: "0000:01:00.0".to_string(),
            vendor_id: "0x1002".to_string(),
            device_id: "0x73ff".to_string(),
            driver: Some("simpledrm".to_string()),
        }];
        let report = collect_from(input);
        assert_eq!(report.verdict, "Worth a look");
        assert!(report.notes[0].text.contains("simpledrm"));
    }

    fn health_input() -> HardwareInput {
        HardwareInput {
            cpuinfo: Some(
                "processor\t: 0\nmodel name\t: Fixture CPU\nphysical id\t: 0\ncore id\t: 0\n"
                    .to_string(),
            ),
            meminfo: Some("MemTotal: 16777216 kB\nSwapTotal: 4194304 kB\n".to_string()),
            now_unix: 1_796_601_600,
            ..Default::default()
        }
    }

    fn health_with_drive(
        verdict: crate::hwhealth::HealthVerdict,
    ) -> crate::hwhealth::HardwareHealth {
        crate::hwhealth::HardwareHealth {
            drives: vec![crate::hwhealth::DriveHealthReport {
                name: "sda".to_string(),
                model: Some("FixtureDisk".to_string()),
                verdict,
                reasons: vec!["12 sectors went bad and were replaced by spares".to_string()],
                percentage_used: None,
                tbw_written: None,
                power_on_hours: Some(9000),
                temperature_c: Some(40),
                reallocated: Some(12),
                pending: None,
                wear_remaining_percent: None,
                media_errors: None,
                available_spare: None,
                power_cycles: None,
                unsafe_shutdowns: None,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn replace_soon_drive_raises_a_look_note_and_verdict() {
        let mut input = health_input();
        input.health = health_with_drive(crate::hwhealth::HealthVerdict::ReplaceSoon);
        let report = collect_from(input);
        assert_eq!(report.verdict, "Worth a look");
        assert!(report
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Look && n.text.contains("ready for replacement")));
        // The all-clear note must not sit next to a look note.
        assert!(!report
            .notes
            .iter()
            .any(|n| n.text.starts_with("No hardware concerns stand out")));
    }

    #[test]
    fn watched_drive_raises_a_watch_note() {
        let mut input = health_input();
        input.health = health_with_drive(crate::hwhealth::HealthVerdict::Watch);
        let report = collect_from(input);
        assert!(report
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Watch && n.text.contains("showing wear to watch")));
    }

    #[test]
    fn healthy_health_adds_no_notes() {
        let mut input = health_input();
        input.health = health_with_drive(crate::hwhealth::HealthVerdict::Healthy);
        let report = collect_from(input);
        assert!(!report
            .notes
            .iter()
            .any(|n| n.text.contains("replacement") || n.text.contains("wear to watch")));
    }

    #[test]
    fn health_unavailable_rides_the_unavailable_list() {
        let mut input = health_input();
        input.health = crate::hwhealth::HardwareHealth {
            unavailable: vec![
                "drive health: smartctl is not installed (package smartmontools)".to_string(),
            ],
            ..Default::default()
        };
        let report = collect_from(input);
        assert!(report
            .unavailable
            .iter()
            .any(|u| u.contains("smartctl is not installed")));
    }
}
