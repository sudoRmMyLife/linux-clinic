//! Hardware health: how the parts of this machine are holding up.
//!
//! `hardware` answers what is in the machine. This module answers
//! how those parts are doing: how much of its rated write life a
//! drive has used, how much charge a battery still holds, how hot
//! the sensors run, whether the memory controller has recorded
//! errors, and how busy the graphics processor is. Every section
//! reads the same local records the checks already trust (smartctl
//! JSON for drives, sysfs for batteries, sensors, memory error
//! counters, and graphics), and every verdict comes with plain
//! reasons that name their numbers.
//!
//! The rules stay conservative, in line with the drive and battery
//! checks: a part is only called ready for replacement on signals
//! that predict failure (the drive's own failed verdict, data
//! errors it could not recover, spare blocks at the warning level,
//! a battery under 60 percent of design capacity, memory errors
//! the controller could not correct). Everything weaker lands in
//! the watch bucket with the evidence stated.
//!
//! Serial numbers are never read or stored. smartctl JSON carries
//! a serial_number field; nothing here copies it into a struct.
//! Everything is read-only and local.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::sys;

/// Most drives probed in one collection. Beyond this the report
/// would spend its time on drive cabinets, not the machine.
pub const MAX_SMART_DRIVES: usize = 8;
/// Most batteries kept in the report.
const MAX_BATTERIES: usize = 8;
/// Most temperature sensors kept in the report.
const MAX_SENSORS: usize = 64;
/// Most fans kept in the report.
const MAX_FANS: usize = 32;
/// Most graphics processors kept in the report.
const MAX_GPUS: usize = 8;
/// Read cap for small sysfs files.
const TINY_CAP: u64 = 4096;
/// Read cap for /proc/meminfo.
const MEMINFO_CAP: u64 = 64 * 1024;

/// How a part is holding up, in the three buckets the report
/// uses everywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum HealthVerdict {
    /// No wear or defect signals stand out.
    #[default]
    Healthy,
    /// Worn or warm enough to plan around, not an emergency.
    Watch,
    /// Signals say failure is near or data is already at risk.
    ReplaceSoon,
}

impl HealthVerdict {
    /// Kebab-case spelling, matching the JSON form.
    pub fn as_str(&self) -> &'static str {
        match self {
            HealthVerdict::Healthy => "healthy",
            HealthVerdict::Watch => "watch",
            HealthVerdict::ReplaceSoon => "replace-soon",
        }
    }

    /// Severity order: healthy 0, watch 1, replace soon 2.
    pub fn rank(&self) -> u8 {
        match self {
            HealthVerdict::Healthy => 0,
            HealthVerdict::Watch => 1,
            HealthVerdict::ReplaceSoon => 2,
        }
    }

    /// The worse of two verdicts.
    pub fn worst(self, other: HealthVerdict) -> HealthVerdict {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

// ---- drives ---------------------------------------------------------------

/// The raw evidence extracted from one smartctl JSON document.
/// Field meanings match what smartctl reports; the drive check
/// scores from these same facts, so the check and the hardware
/// report can never disagree about what a drive said.
#[derive(Debug, Clone)]
pub struct DriveFacts {
    pub model: Option<String>,
    /// Powered-on hours, when the drive reports them.
    pub hours: Option<u64>,
    /// smartctl exit status bitmask.
    pub exit_status: u64,
    /// The drive's own pass or fail verdict, when reported.
    pub smart_passed: Option<bool>,
    pub temperature_c: Option<i64>,
    pub ata_attrs: Vec<AtaAttr>,
    pub ata_error_count: Option<u64>,
    pub nvme: Option<NvmeHealth>,
    pub scsi_grown_defects: Option<u64>,
}

/// One ATA SMART attribute row.
#[derive(Debug, Clone)]
pub struct AtaAttr {
    pub id: u64,
    pub name: String,
    pub value: u64,
    pub worst: u64,
    pub thresh: u64,
    pub prefail: bool,
    pub raw: Option<u64>,
}

/// The NVMe health log, as smartctl reports it.
#[derive(Debug, Clone)]
pub struct NvmeHealth {
    pub critical_warning: u64,
    pub percentage_used: Option<u64>,
    pub available_spare: Option<u64>,
    pub spare_threshold: Option<u64>,
    pub media_errors: Option<u64>,
    /// Data units written over the drive's life. One unit is
    /// 512,000 bytes (1000 blocks of 512 bytes) by the NVMe
    /// specification.
    pub data_units_written: Option<u64>,
    pub power_cycles: Option<u64>,
    pub unsafe_shutdowns: Option<u64>,
    /// Extra temperature sensors in Celsius, when the drive
    /// exposes them.
    pub temperature_sensors: Vec<i64>,
}

/// Extract the health facts from one smartctl JSON document.
/// Returns None when the document carries no recognized health
/// section, because then there is nothing honest to report.
pub fn parse_drive_facts(value: &Value, exit_status: u64) -> Option<DriveFacts> {
    let model = value["model_name"]
        .as_str()
        .or_else(|| value["scsi_model_name"].as_str())
        .map(|m| sys::sanitize_display(&m.chars().take(60).collect::<String>()))
        .filter(|m| !m.trim().is_empty() && !m.eq_ignore_ascii_case("unknown"));
    let hours = value["power_on_time"]["hours"].as_u64();
    let smart_passed = value["smart_status"]["passed"].as_bool();
    let temperature_c = value["temperature"]["current"].as_i64();

    let mut ata_attrs = Vec::new();
    if let Some(table) = value["ata_smart_attributes"]["table"].as_array() {
        for attr in table {
            let Some(id) = attr["id"].as_u64() else {
                continue;
            };
            ata_attrs.push(AtaAttr {
                id,
                name: attr["name"].as_str().unwrap_or("").to_string(),
                value: attr["value"].as_u64().unwrap_or(0),
                worst: attr["worst"].as_u64().unwrap_or(0),
                thresh: attr["thresh"].as_u64().unwrap_or(0),
                prefail: attr["flags"]["prefail"].as_bool().unwrap_or(false),
                raw: attr["raw"]["value"].as_u64(),
            });
        }
    }
    let ata_error_count = value["ata_smart_error_log"]["summary"]["count"].as_u64();
    let nvme = value.get("nvme_smart_health_information_log").map(|log| {
        let temperature_sensors = log["temperature_sensors"]
            .as_array()
            .map(|sensors| sensors.iter().filter_map(|s| s.as_i64()).collect())
            .unwrap_or_default();
        NvmeHealth {
            critical_warning: log["critical_warning"].as_u64().unwrap_or(0),
            percentage_used: log["percentage_used"].as_u64(),
            available_spare: log["available_spare"].as_u64(),
            spare_threshold: log["available_spare_threshold"].as_u64(),
            media_errors: log["media_errors"].as_u64(),
            data_units_written: log["data_units_written"].as_u64(),
            power_cycles: log["power_cycles"].as_u64(),
            unsafe_shutdowns: log["unsafe_shutdowns"].as_u64(),
            temperature_sensors,
        }
    });
    let scsi_grown_defects = value["scsi_grown_defect_list"].as_u64();

    // Without at least one recognized health section there is
    // nothing honest to report about this drive.
    if smart_passed.is_none()
        && ata_attrs.is_empty()
        && nvme.is_none()
        && scsi_grown_defects.is_none()
    {
        return None;
    }
    Some(DriveFacts {
        model,
        hours,
        exit_status,
        smart_passed,
        temperature_c,
        ata_attrs,
        ata_error_count,
        nvme,
        scsi_grown_defects,
    })
}

/// What probing one drive concluded.
pub enum DriveProbe {
    Reading(Box<DriveFacts>),
    /// smartctl could not open the device for lack of permission.
    PermissionDenied,
    /// No usable SMART data: unsupported drive, odd bridge, garbage.
    Unreadable,
}

/// Classify one smartctl run: parse its JSON, honor the exit
/// bits, and extract facts. Shared by the drive check and the
/// hardware health collection so both read a probe the same way.
pub fn probe_drive_output(out: &sys::CmdOutput) -> DriveProbe {
    let stderr_permission = out
        .stderr
        .to_ascii_lowercase()
        .contains("permission denied");
    let Ok(value) = serde_json::from_str::<Value>(&out.stdout) else {
        return if stderr_permission {
            DriveProbe::PermissionDenied
        } else {
            DriveProbe::Unreadable
        };
    };
    let exit_status = value["smartctl"]["exit_status"].as_u64().unwrap_or(0);
    let messages_permission = value["smartctl"]["messages"]
        .as_array()
        .map(|messages| {
            messages.iter().any(|m| {
                m["string"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains("permission denied")
            })
        })
        .unwrap_or(false);
    // Exit bit 1: the device could not be opened at all.
    if exit_status & 0x02 != 0 {
        return if messages_permission || stderr_permission {
            DriveProbe::PermissionDenied
        } else {
            DriveProbe::Unreadable
        };
    }
    // Exit bit 0: our own command line was rejected. Nothing to read.
    if exit_status & 0x01 != 0 {
        return DriveProbe::Unreadable;
    }
    // A drive that says SMART is unavailable has no diary to read.
    if value["smart_support"]["available"].as_bool() == Some(false) {
        return DriveProbe::Unreadable;
    }
    match parse_drive_facts(&value, exit_status) {
        Some(facts) => DriveProbe::Reading(Box::new(facts)),
        None => DriveProbe::Unreadable,
    }
}

/// Run smartctl against one drive and capture its JSON. A dying
/// drive can stall reads; five seconds is plenty for a healthy
/// one and keeps a bad one from hanging the report.
pub fn run_smartctl_probe(name: &str) -> Option<sys::CmdOutput> {
    let device = format!("/dev/{}", name);
    sys::run_capture_timeout(
        "smartctl",
        &["-j", "-H", "-A", "-l", "error", &device],
        std::time::Duration::from_secs(5),
    )
}

/// Whole-disk device names under a block root that can carry
/// SMART data: sd and hd disks, and NVMe namespaces. Partitions,
/// virtual disks, loops, and device-mapper entries never match.
pub fn discover_smart_drives(block_root: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(block_root) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| is_smart_candidate(n))
        .collect();
    names.sort();
    names.truncate(MAX_SMART_DRIVES);
    names
}

/// True for whole-disk names that can carry SMART data.
pub fn is_smart_candidate(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("nvme") {
        // nvme0n1 yes; nvme0 (controller) and nvme0n1p1 (partition) no.
        let mut split = rest.splitn(2, 'n');
        let controller = split.next().unwrap_or("");
        let namespace = split.next().unwrap_or("");
        return !controller.is_empty()
            && controller.chars().all(|c| c.is_ascii_digit())
            && !namespace.is_empty()
            && namespace.chars().all(|c| c.is_ascii_digit());
    }
    for prefix in ["sd", "hd"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_lowercase());
        }
    }
    false
}

/// ATA attributes whose normalized value reports remaining write
/// life as a percentage counting down from 100. The name check
/// keeps vendor repurposing of these ids from alarming anyone.
pub fn is_wear_attr(attr: &AtaAttr) -> bool {
    if !matches!(attr.id, 173 | 177 | 202 | 231 | 233) {
        return false;
    }
    let name = attr.name.to_ascii_lowercase();
    name.contains("wear") || name.contains("life") || name.contains("remain")
}

/// Remaining rated write life in percent, from the lowest ATA
/// life reading. Some drives report two of them; the lowest is
/// the honest one.
pub fn wear_remaining_percent(facts: &DriveFacts) -> Option<u64> {
    facts
        .ata_attrs
        .iter()
        .filter(|attr| is_wear_attr(attr) && attr.value <= 100)
        .map(|attr| attr.value)
        .min()
}

/// Highest raw count among attribute rows with the given id.
/// Drives occasionally repeat a row; the largest count is the
/// one that matters.
fn attr_raw_max(facts: &DriveFacts, id: u64) -> Option<u64> {
    facts
        .ata_attrs
        .iter()
        .filter(|attr| attr.id == id)
        .filter_map(|attr| attr.raw)
        .max()
}

/// Reallocated sector count (attribute 5), when reported.
pub fn reallocated_count(facts: &DriveFacts) -> Option<u64> {
    attr_raw_max(facts, 5)
}

/// Pending sector count (attribute 197), when reported.
pub fn pending_count(facts: &DriveFacts) -> Option<u64> {
    attr_raw_max(facts, 197)
}

/// True when a prefail attribute sits at or below its maker
/// warning line.
fn crossed_threshold(attr: &AtaAttr) -> bool {
    attr.prefail && attr.thresh > 0 && attr.value <= attr.thresh
}

/// True when NVMe spare blocks are at the drive's warning level.
fn spare_low(nvme: &NvmeHealth) -> bool {
    match (nvme.available_spare, nvme.spare_threshold) {
        (Some(spare), Some(threshold)) if threshold > 0 => spare <= threshold,
        (Some(spare), _) => spare == 0,
        _ => false,
    }
}

/// Total bytes written over an NVMe drive's life, in plain
/// words. One data unit is 512,000 bytes.
pub fn tbw_written_display(data_units_written: u64) -> String {
    sys::human_bytes(data_units_written.saturating_mul(512_000))
}

/// Judge one drive from its facts. Thresholds match the drive
/// check's scoring: the drive's own failed verdict, unrecovered
/// data errors, 50 or more reallocated sectors, a rated write
/// life used up, or spare blocks at the warning level mean
/// replace soon; 80 percent of write life used, 20 percent or
/// less remaining, any reallocated or pending sectors, or 60
/// degrees or more mean watch. Reasons state the numbers in
/// plain words, worst first.
pub fn drive_verdict(facts: &DriveFacts) -> (HealthVerdict, Vec<String>) {
    let mut replace: Vec<String> = Vec::new();
    let mut watch: Vec<String> = Vec::new();

    // The drive's own verdict. Exit bit 3 carries the same news
    // when the JSON verdict field is missing.
    if facts.smart_passed == Some(false) || facts.exit_status & 0x08 != 0 {
        replace.push("the drive is failing its own health test".to_string());
    }

    if let Some(nvme) = &facts.nvme {
        if let Some(errors) = nvme.media_errors.filter(|e| *e > 0) {
            replace.push(format!(
                "the drive has recorded {} unrecovered data error{}",
                errors,
                if errors == 1 { "" } else { "s" }
            ));
        }
        if let Some(used) = nvme.percentage_used {
            if used >= 100 {
                replace.push(format!(
                    "the drive has used {}% of its rated write life",
                    used
                ));
            } else if used >= 80 {
                watch.push(format!(
                    "the drive has used {}% of its rated write life",
                    used
                ));
            }
        }
        if spare_low(nvme) {
            let spare = nvme.available_spare.unwrap_or(0);
            replace.push(format!(
                "spare blocks are down to {}%, at the drive's warning level",
                spare
            ));
        }
        // The critical warning byte is the drive raising its
        // hand. Bit 0 (spares) is covered above; the rest each
        // get words.
        let warning = nvme.critical_warning;
        if warning != 0 {
            let mut notes: Vec<&str> = Vec::new();
            if warning & 0x01 != 0 && !spare_low(nvme) {
                notes.push("its spare blocks are below the warning level");
            }
            if warning & 0x02 != 0 {
                notes.push("its temperature has passed the maker's limit");
            }
            if warning & 0x04 != 0 {
                notes.push("its reliability is degraded");
            }
            if warning & 0x08 != 0 {
                notes.push("it has switched to read-only to protect its data");
            }
            if warning & 0x10 != 0 {
                notes.push("its power-loss protection has failed");
            }
            if !notes.is_empty() {
                let reason = format!(
                    "the drive itself is raising a critical warning: {}",
                    notes.join("; ")
                );
                if warning & 0x0d != 0 {
                    replace.push(reason);
                } else {
                    watch.push(reason);
                }
            }
        }
    }

    if let Some(reallocated) = reallocated_count(facts).filter(|n| *n > 0) {
        let reason = format!(
            "{} sector{} went bad and {} replaced by spares",
            reallocated,
            if reallocated == 1 { "" } else { "s" },
            if reallocated == 1 { "was" } else { "were" }
        );
        if reallocated >= 50 {
            replace.push(reason);
        } else {
            watch.push(reason);
        }
    }
    if let Some(pending) = pending_count(facts).filter(|n| *n > 0) {
        watch.push(format!(
            "{} sector{} could not be read and {} waiting to be retested",
            pending,
            if pending == 1 { "" } else { "s" },
            if pending == 1 { "is" } else { "are" }
        ));
    }
    for (id, words) in [
        (
            198,
            "failed the drive's own offline checks and could not be corrected",
        ),
        (187, "were reported to the system as uncorrectable errors"),
    ] {
        if let Some(count) = attr_raw_max(facts, id).filter(|n| *n > 0) {
            replace.push(format!("{} sectors {}", count, words));
        }
    }
    if let Some(retries) = attr_raw_max(facts, 10).filter(|n| *n > 0) {
        watch.push(format!(
            "the drive needed {} extra tr{} to spin up",
            retries,
            if retries == 1 { "y" } else { "ies" }
        ));
    }

    // Maker warning lines. A crossed line is the maker saying
    // failure is expected soon; a past dip stays on record.
    let mut crossed_named = false;
    for attr in &facts.ata_attrs {
        let plain_name = sys::sanitize_display(&attr.name.replace('_', " "));
        if crossed_threshold(attr) {
            crossed_named = true;
            replace.push(format!(
                "the drive has crossed the maker's warning line for {} (value {}, threshold {})",
                plain_name, attr.value, attr.thresh
            ));
        } else if attr.prefail && attr.thresh > 0 && attr.worst <= attr.thresh {
            watch.push(format!(
                "the drive's {} measure dipped below the maker's warning line in the past (worst {}, threshold {})",
                plain_name, attr.worst, attr.thresh
            ));
        }
    }
    // Exit bits 4 and 5 repeat the warning-line news at drive
    // level when no attribute above already explained it.
    if facts.exit_status & 0x10 != 0 && !crossed_named {
        replace.push(
            "one of the drive's measures is at or below the maker's warning line".to_string(),
        );
    } else if facts.exit_status & 0x20 != 0 && !watch.iter().any(|r| r.contains("dipped below")) {
        watch.push(
            "one of the drive's measures dipped below the maker's warning line in the past"
                .to_string(),
        );
    }

    if let Some(remaining) = wear_remaining_percent(facts) {
        if remaining == 0 {
            replace.push("the drive reports no rated write life remaining".to_string());
        } else if remaining <= 20 {
            watch.push(format!(
                "about {}% of the drive's rated write life remains",
                remaining
            ));
        }
    }

    if let Some(defects) = facts.scsi_grown_defects.filter(|d| *d > 0) {
        watch.push(format!(
            "the drive has remapped {} defective spots since it was made",
            defects
        ));
    }
    if let Some(count) = facts.ata_error_count.filter(|c| *c > 0) {
        watch.push(format!(
            "the drive's error log holds {} recorded error{}",
            count,
            if count == 1 { "" } else { "s" }
        ));
    } else if facts.exit_status & 0x40 != 0 {
        watch.push("the drive's error log contains recorded errors".to_string());
    }
    if facts.exit_status & 0x80 != 0 {
        watch.push("the drive's self-test log records test errors".to_string());
    }

    if let Some(temp) = facts.temperature_c {
        if temp >= 60 {
            watch.push(format!("the drive is running at {}°C", temp));
        }
    }

    if !replace.is_empty() {
        replace.extend(watch);
        (HealthVerdict::ReplaceSoon, replace)
    } else if !watch.is_empty() {
        (HealthVerdict::Watch, watch)
    } else {
        (
            HealthVerdict::Healthy,
            vec!["no wear or defect signals stand out".to_string()],
        )
    }
}

/// One drive's health summary for the report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveHealthReport {
    /// Kernel device name, for example "nvme0n1" or "sda"
    /// (the device is /dev/<name>).
    pub name: String,
    /// Model name from the drive itself. Null when the drive
    /// reports none.
    pub model: Option<String>,
    pub verdict: HealthVerdict,
    /// Plain-language reasons for the verdict, worst first.
    pub reasons: Vec<String>,
    /// NVMe rated write life used, in percent. Null for ATA
    /// drives and when unreported.
    pub percentage_used: Option<u64>,
    /// Total bytes written over the drive's life, in plain
    /// words ("12 TB"). Null when unreported.
    pub tbw_written: Option<String>,
    pub power_on_hours: Option<u64>,
    pub temperature_c: Option<i64>,
    pub reallocated: Option<u64>,
    pub pending: Option<u64>,
    /// ATA rated write life remaining, in percent. Null for
    /// NVMe drives and when unreported.
    pub wear_remaining_percent: Option<u64>,
    pub media_errors: Option<u64>,
    pub available_spare: Option<u64>,
    pub power_cycles: Option<u64>,
    pub unsafe_shutdowns: Option<u64>,
}

/// Build the report summary for one probed drive.
pub fn drive_health_report(name: &str, facts: &DriveFacts) -> DriveHealthReport {
    let (verdict, reasons) = drive_verdict(facts);
    DriveHealthReport {
        name: name.to_string(),
        model: facts.model.clone(),
        verdict,
        reasons,
        percentage_used: facts.nvme.as_ref().and_then(|n| n.percentage_used),
        tbw_written: facts
            .nvme
            .as_ref()
            .and_then(|n| n.data_units_written)
            .map(tbw_written_display),
        power_on_hours: facts.hours,
        temperature_c: facts.temperature_c,
        reallocated: reallocated_count(facts),
        pending: pending_count(facts),
        wear_remaining_percent: wear_remaining_percent(facts),
        media_errors: facts.nvme.as_ref().and_then(|n| n.media_errors),
        available_spare: facts.nvme.as_ref().and_then(|n| n.available_spare),
        power_cycles: facts.nvme.as_ref().and_then(|n| n.power_cycles),
        unsafe_shutdowns: facts.nvme.as_ref().and_then(|n| n.unsafe_shutdowns),
    }
}

// ---- batteries --------------------------------------------------------------

/// Which capacity figures a battery reports. Energy (watt-hours)
/// measures runtime directly; charge (amp-hours) shifts with
/// voltage, so energy wins when both exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CapacityKind {
    Energy,
    Charge,
}

/// The raw capacity facts from one battery directory. The
/// battery check scores from these same facts.
#[derive(Debug, Clone)]
pub struct BatteryFacts {
    pub name: String,
    pub model: Option<String>,
    /// Full-charge capacity today, in micro units of `kind`.
    pub full_micro: u64,
    /// Design capacity, in the same units.
    pub design_micro: u64,
    pub kind: CapacityKind,
    pub cycles: Option<u64>,
    /// Current charge level in percent, when reported.
    pub charge_percent: Option<u64>,
    /// Charge state ("Charging", "Discharging", "Full", ...),
    /// when reported.
    pub status: Option<String>,
    /// Failure state from the `health` file, when the battery
    /// reports one.
    pub failure: Option<String>,
}

impl BatteryFacts {
    /// Full-charge capacity today as a share of design, in
    /// percent. A new battery can read slightly over 100.
    pub fn health_percent(&self) -> f64 {
        self.full_micro as f64 / self.design_micro as f64 * 100.0
    }

    pub fn full_text(&self) -> String {
        format_capacity_display(self.full_micro, self.kind)
    }

    pub fn design_text(&self) -> String {
        format_capacity_display(self.design_micro, self.kind)
    }
}

/// Capacity in plain words: "25.2 Wh" or "3,900 mAh".
pub fn format_capacity_display(micro: u64, kind: CapacityKind) -> String {
    match kind {
        CapacityKind::Energy => format!("{:.1} Wh", micro as f64 / 1_000_000.0),
        CapacityKind::Charge => format!("{} mAh", format_grouped(micro / 1000)),
    }
}

/// Thousands grouping for plain numbers: 3900 becomes "3,900".
pub fn format_grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    let mut run = 0;
    for c in digits.chars().rev() {
        if run == 3 {
            out.push(',');
            run = 0;
        }
        out.push(c);
        run += 1;
    }
    out.chars().rev().collect()
}

/// Percent for display: floored to one decimal so a battery
/// just under the 80 percent line never displays as 80.0, and
/// capped at 100.
fn battery_percent_display(percent: f64) -> String {
    let floored = (percent * 10.0).floor() / 10.0;
    format!("{:.1}", floored.min(100.0))
}

/// What probing one power supply directory concluded.
pub enum BatteryProbe {
    /// Not a machine battery: an AC adapter, a peripheral, an
    /// empty bay.
    NotBattery,
    /// A machine battery is present but its capacity data is
    /// unusable.
    Unreadable,
    Reading(Box<BatteryFacts>),
}

/// Probe one power supply directory (for example
/// /sys/class/power_supply/BAT0).
pub fn probe_battery(dir: &Path) -> BatteryProbe {
    if !dir.is_dir() {
        return BatteryProbe::NotBattery;
    }
    // Peripheral batteries (mice, keyboards) report scope
    // "Device". They are not the machine battery.
    if let Some(scope) = read_trimmed(dir, "scope") {
        if scope.eq_ignore_ascii_case("device") {
            return BatteryProbe::NotBattery;
        }
    }
    // An empty bay reports present 0. That is no battery, not
    // a bad one.
    if let Some(present) = read_trimmed(dir, "present") {
        if present == "0" {
            return BatteryProbe::NotBattery;
        }
    }
    let capacity = capacity_pair(dir);
    match read_trimmed(dir, "type") {
        Some(t) if t.eq_ignore_ascii_case("battery") => {}
        Some(_) => return BatteryProbe::NotBattery,
        // A few embedded drivers skip the type file. A capacity
        // pair is enough to call the entry a battery; without
        // one it is not.
        None if capacity.is_some() => {}
        None => return BatteryProbe::NotBattery,
    }
    let Some((full_micro, design_micro, kind)) = capacity else {
        return BatteryProbe::Unreadable;
    };
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "battery".to_string());
    let cycles = read_trimmed(dir, "cycle_count")
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|c| *c > 0);
    let model = read_trimmed(dir, "model_name")
        .map(|m| sys::sanitize_display(&m.chars().take(60).collect::<String>()))
        .filter(|m| !m.is_empty() && !m.eq_ignore_ascii_case("unknown"));
    let charge_percent = read_trimmed(dir, "capacity")
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|c| *c <= 100);
    let status = read_trimmed(dir, "status")
        .map(|s| sys::sanitize_display(&s.chars().take(32).collect::<String>()))
        .filter(|s| !s.trim().is_empty());
    let failure = read_trimmed(dir, "health").filter(|h| is_failure_health(h));
    BatteryProbe::Reading(Box::new(BatteryFacts {
        name,
        model,
        full_micro,
        design_micro,
        kind,
        cycles,
        charge_percent,
        status,
        failure,
    }))
}

/// The (full, design, kind) capacity pair for a battery
/// directory. Energy wins over charge when both exist. Both
/// numbers must be present and positive, and the ratio must
/// stay plausible: a full capacity more than double the design
/// means the data is broken, not that the battery doubled in
/// size.
fn capacity_pair(dir: &Path) -> Option<(u64, u64, CapacityKind)> {
    for (full_file, design_file, kind) in [
        ("energy_full", "energy_full_design", CapacityKind::Energy),
        ("charge_full", "charge_full_design", CapacityKind::Charge),
    ] {
        let full = read_positive(dir, full_file);
        let design = read_positive(dir, design_file);
        if let (Some(full), Some(design)) = (full, design) {
            if full <= design.saturating_mul(2) {
                return Some((full, design, kind));
            }
            return None;
        }
    }
    None
}

fn read_positive(dir: &Path, file: &str) -> Option<u64> {
    let value = read_trimmed(dir, file)?.parse::<i64>().ok()?;
    u64::try_from(value).ok().filter(|v| *v > 0)
}

fn read_trimmed(dir: &Path, file: &str) -> Option<String> {
    sys::read_capped(&dir.join(file), TINY_CAP).map(|s| s.trim().to_string())
}

/// Kernel health strings that mean the battery itself is in
/// trouble. Temporary states (overheat, cold) and "good" do
/// not count.
fn is_failure_health(health: &str) -> bool {
    matches!(
        health.trim().to_ascii_lowercase().as_str(),
        "dead"
            | "over voltage"
            | "unspecified failure"
            | "watchdog timer expire"
            | "safety timer expire"
    )
}

/// The outcome of scanning a power supply root.
#[derive(Debug, Default)]
pub struct BatteryScan {
    pub batteries: Vec<BatteryFacts>,
    /// A machine battery was present but its capacity data was
    /// unusable.
    pub saw_unreadable: bool,
    /// The root directory does not exist.
    pub root_missing: bool,
    /// The root directory exists but could not be read.
    pub root_unreadable: bool,
}

/// Scan a power supply root (for example
/// /sys/class/power_supply) for machine batteries. No battery
/// means an empty list; desktops stay quiet.
pub fn scan_batteries(root: &Path) -> BatteryScan {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return BatteryScan {
                root_missing: true,
                ..Default::default()
            };
        }
        Err(_) => {
            return BatteryScan {
                root_unreadable: true,
                ..Default::default()
            };
        }
    };
    let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    dirs.sort();
    let mut scan = BatteryScan::default();
    for dir in &dirs {
        if scan.batteries.len() >= MAX_BATTERIES {
            break;
        }
        match probe_battery(dir) {
            BatteryProbe::NotBattery => {}
            BatteryProbe::Unreadable => scan.saw_unreadable = true,
            BatteryProbe::Reading(facts) => scan.batteries.push(*facts),
        }
    }
    scan
}

/// Judge one battery: 80 percent or more of design capacity is
/// healthy (the point where battery makers themselves start
/// calling a battery worn), 60 to 80 is worn, under 60 is
/// heavily worn. A reported failure state overrides the ratio,
/// because such a battery can cut out without warning.
pub fn battery_verdict(facts: &BatteryFacts) -> (HealthVerdict, Vec<String>) {
    let percent = facts.health_percent();
    let shown = battery_percent_display(percent);
    let mut reasons: Vec<String> = Vec::new();
    let verdict = if let Some(failure) = &facts.failure {
        reasons.push(format!(
            "the battery reports its own health as \"{}\"",
            failure
        ));
        reasons.push(format!(
            "it holds {}% of its design capacity ({} of {})",
            shown,
            facts.full_text(),
            facts.design_text()
        ));
        HealthVerdict::ReplaceSoon
    } else if percent >= 80.0 {
        reasons.push(format!(
            "holds {}% of its design capacity ({} of {})",
            shown,
            facts.full_text(),
            facts.design_text()
        ));
        HealthVerdict::Healthy
    } else if percent >= 60.0 {
        reasons.push(format!(
            "the battery is worn: it holds {}% of its design capacity ({} of {})",
            shown,
            facts.full_text(),
            facts.design_text()
        ));
        HealthVerdict::Watch
    } else {
        reasons.push(format!(
            "the battery is heavily worn: it holds {}% of its design capacity ({} of {})",
            shown,
            facts.full_text(),
            facts.design_text()
        ));
        HealthVerdict::ReplaceSoon
    };
    if let Some(cycles) = facts.cycles {
        reasons.push(format!("{} charge cycles recorded", cycles));
    }
    (verdict, reasons)
}

/// One battery's health summary for the report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatteryHealth {
    pub name: String,
    pub model: Option<String>,
    /// Full-charge capacity today as a share of design, in
    /// percent. Null when capacity data is unusable.
    pub health_percent: Option<f64>,
    /// Full-charge capacity today, in plain words ("25.2 Wh"
    /// or "3,900 mAh").
    pub full_display: Option<String>,
    /// Design capacity, in plain words.
    pub design_display: Option<String>,
    pub cycles: Option<u64>,
    /// Current charge level in percent, when reported.
    pub charge_percent: Option<u64>,
    /// Charge state ("Charging", "Discharging", "Full", ...),
    /// when reported.
    pub status: Option<String>,
    /// Failure state from the battery's own health file, when
    /// it reports one.
    pub failure: Option<String>,
    pub verdict: HealthVerdict,
    pub reasons: Vec<String>,
}

impl BatteryHealth {
    pub fn from_facts(facts: &BatteryFacts) -> BatteryHealth {
        let (verdict, reasons) = battery_verdict(facts);
        BatteryHealth {
            name: facts.name.clone(),
            model: facts.model.clone(),
            health_percent: Some(facts.health_percent()),
            full_display: Some(facts.full_text()),
            design_display: Some(facts.design_text()),
            cycles: facts.cycles,
            charge_percent: facts.charge_percent,
            status: facts.status.clone(),
            failure: facts.failure.clone(),
            verdict,
            reasons,
        }
    }
}

/// Collect battery health summaries from a power supply root.
pub fn collect_batteries(root: &Path) -> Vec<BatteryHealth> {
    scan_batteries(root)
        .batteries
        .iter()
        .map(BatteryHealth::from_facts)
        .collect()
}

// ---- thermals ---------------------------------------------------------------

/// What a temperature sensor measures, for threshold purposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SensorKind {
    Cpu,
    Drive,
    Gpu,
    #[default]
    Other,
}

/// How hot one sensor is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TempState {
    #[default]
    Normal,
    Warm,
    Hot,
}

impl TempState {
    /// Severity order: normal 0, warm 1, hot 2.
    pub fn rank(&self) -> u8 {
        match self {
            TempState::Normal => 0,
            TempState::Warm => 1,
            TempState::Hot => 2,
        }
    }

    /// The worse of two states.
    pub fn worst(self, other: TempState) -> TempState {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

/// One temperature sensor reading.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TempSensor {
    pub label: String,
    pub celsius: f64,
    /// The maker's critical limit, when the sensor reports one.
    pub crit_celsius: Option<f64>,
    pub kind: SensorKind,
    pub state: TempState,
}

/// One fan reading.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FanReading {
    pub label: String,
    pub rpm: u64,
}

/// All temperature and fan readings, with the worst sensor as
/// the overall verdict.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ThermalHealth {
    #[serde(default)]
    pub sensors: Vec<TempSensor>,
    #[serde(default)]
    pub fans: Vec<FanReading>,
    /// The worst sensor state. Normal when no sensors read.
    #[serde(default)]
    pub verdict: TempState,
    #[serde(default)]
    pub reasons: Vec<String>,
}

impl ThermalHealth {
    /// True when any sensor is running hot.
    pub fn is_hot(&self) -> bool {
        self.verdict == TempState::Hot
    }

    /// The hottest sensor, when any read.
    pub fn hottest(&self) -> Option<&TempSensor> {
        self.sensors.iter().max_by(|a, b| {
            a.celsius
                .partial_cmp(&b.celsius)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    }
}

/// Judge one sensor. With a critical limit, hot is 5 degrees
/// under it and warm is 20 degrees under it. Without one, the
/// lines are 90/75 for processor and graphics, 65/55 for
/// drives, and 80/70 for everything else.
pub fn sensor_state(celsius: f64, crit_celsius: Option<f64>, kind: SensorKind) -> TempState {
    let (hot_at, warm_at) = match crit_celsius.filter(|c| c.is_finite() && *c > 0.0) {
        Some(crit) => (crit - 5.0, crit - 20.0),
        None => match kind {
            SensorKind::Cpu => (90.0, 75.0),
            SensorKind::Drive => (65.0, 55.0),
            SensorKind::Gpu => (90.0, 75.0),
            SensorKind::Other => (80.0, 70.0),
        },
    };
    if celsius >= hot_at {
        TempState::Hot
    } else if celsius >= warm_at {
        TempState::Warm
    } else {
        TempState::Normal
    }
}

/// Build the thermal summary from sensor and fan readings:
/// the overall verdict is the worst sensor, and warm or hot
/// sensors each get a reason naming their number.
pub fn thermal_health(sensors: Vec<TempSensor>, fans: Vec<FanReading>) -> ThermalHealth {
    let verdict = sensors
        .iter()
        .fold(TempState::Normal, |worst, s| worst.worst(s.state));
    let mut reasons: Vec<String> = Vec::new();
    let mut flagged: Vec<&TempSensor> = sensors
        .iter()
        .filter(|s| s.state != TempState::Normal)
        .collect();
    flagged.sort_by(|a, b| {
        b.state.rank().cmp(&a.state.rank()).then_with(|| {
            b.celsius
                .partial_cmp(&a.celsius)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });
    for sensor in flagged {
        reasons.push(match sensor.state {
            TempState::Hot => format!("{} is running hot at {:.0}°C", sensor.label, sensor.celsius),
            _ => format!(
                "{} is running warm at {:.0}°C",
                sensor.label, sensor.celsius
            ),
        });
    }
    if reasons.is_empty() {
        if let Some(hottest) = sensors.iter().max_by(|a, b| {
            a.celsius
                .partial_cmp(&b.celsius)
                .unwrap_or(std::cmp::Ordering::Equal)
        }) {
            reasons.push(format!(
                "temperatures look comfortable; the hottest sensor ({}) reads {:.0}°C",
                hottest.label, hottest.celsius
            ));
        }
    }
    ThermalHealth {
        sensors,
        fans,
        verdict,
        reasons,
    }
}

/// Sensor kind from an hwmon device name.
fn sensor_kind_from_hwmon(name: &str) -> SensorKind {
    let lowered = name.to_ascii_lowercase();
    match lowered.as_str() {
        "coretemp" | "k10temp" | "zenpower" | "cpu_thermal" | "x86_pkg_temp" => SensorKind::Cpu,
        "nvme" | "drivetemp" => SensorKind::Drive,
        "amdgpu" | "nouveau" | "i915" | "xe" => SensorKind::Gpu,
        _ => {
            if lowered.contains("nvme") {
                SensorKind::Drive
            } else {
                SensorKind::Other
            }
        }
    }
}

/// Sensor kind from a thermal zone type string.
fn sensor_kind_from_zone_type(zone_type: &str) -> SensorKind {
    let lowered = zone_type.to_ascii_lowercase();
    if lowered.contains("cpu") || lowered.contains("x86_pkg") {
        SensorKind::Cpu
    } else if lowered.contains("gpu") {
        SensorKind::Gpu
    } else if lowered.contains("nvme") || lowered.contains("drive") {
        SensorKind::Drive
    } else {
        SensorKind::Other
    }
}

fn read_millidegrees(path: &Path) -> Option<f64> {
    let text = sys::read_capped(path, 256)?;
    let milli: i64 = text.trim().parse().ok()?;
    let celsius = milli as f64 / 1000.0;
    // Sensors sometimes report nonsense when absent; keep
    // plausible values.
    if (-40.0..=150.0).contains(&celsius) {
        Some(celsius)
    } else {
        None
    }
}

fn read_crit_degrees(path: &Path) -> Option<f64> {
    let text = sys::read_capped(path, 256)?;
    let milli: i64 = text.trim().parse().ok()?;
    let celsius = milli as f64 / 1000.0;
    if celsius > 0.0 && celsius <= 250.0 {
        Some(celsius)
    } else {
        None
    }
}

fn clean_label(raw: &str) -> String {
    sys::sanitize_display(raw.trim()).chars().take(64).collect()
}

/// Read temperature sensors and fans from a sys root: hwmon
/// devices under class/hwmon and thermal zones under
/// class/thermal. Fixture-testable: tests point this at a
/// temporary tree.
pub fn collect_thermals(sys_root: &Path) -> ThermalHealth {
    let mut sensors: Vec<TempSensor> = Vec::new();
    let mut fans: Vec<FanReading> = Vec::new();

    // hwmon sensors: class/hwmon/hwmonN/{name,tempI_input,
    // tempI_label,tempI_crit,fanI_input,fanI_label}
    let hwmon = sys_root.join("class").join("hwmon");
    if let Ok(entries) = std::fs::read_dir(&hwmon) {
        let mut devices: Vec<_> = entries.flatten().collect();
        devices.sort_by_key(|e| e.file_name());
        for entry in devices {
            if sensors.len() >= MAX_SENSORS && fans.len() >= MAX_FANS {
                break;
            }
            let dir = entry.path();
            let device = sys::read_capped(&dir.join("name"), 256)
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| entry.file_name().to_string_lossy().into_owned());
            let kind = sensor_kind_from_hwmon(&device);
            for i in 1..=16 {
                if sensors.len() >= MAX_SENSORS {
                    break;
                }
                if let Some(celsius) = read_millidegrees(&dir.join(format!("temp{}_input", i))) {
                    let label = sys::read_capped(&dir.join(format!("temp{}_label", i)), 256)
                        .map(|t| clean_label(&t))
                        .filter(|t| !t.is_empty())
                        .unwrap_or_else(|| format!("{} temp{}", device, i));
                    let crit = read_crit_degrees(&dir.join(format!("temp{}_crit", i)));
                    sensors.push(TempSensor {
                        label,
                        celsius,
                        crit_celsius: crit,
                        kind,
                        state: sensor_state(celsius, crit, kind),
                    });
                }
            }
            for i in 1..=8 {
                if fans.len() >= MAX_FANS {
                    break;
                }
                if let Some(rpm) = sys::read_capped(&dir.join(format!("fan{}_input", i)), 256)
                    .and_then(|t| t.trim().parse::<u64>().ok())
                {
                    let label = sys::read_capped(&dir.join(format!("fan{}_label", i)), 256)
                        .map(|t| clean_label(&t))
                        .filter(|t| !t.is_empty())
                        .unwrap_or_else(|| format!("{} fan{}", device, i));
                    fans.push(FanReading { label, rpm });
                }
            }
        }
    }

    // Thermal zones: class/thermal/thermal_zoneN/{type,temp,
    // trip_pointI_type,trip_pointI_temp}
    let thermal = sys_root.join("class").join("thermal");
    if let Ok(entries) = std::fs::read_dir(&thermal) {
        let mut zones: Vec<_> = entries.flatten().collect();
        zones.sort_by_key(|e| e.file_name());
        for entry in zones {
            if sensors.len() >= MAX_SENSORS {
                break;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("thermal_zone") {
                continue;
            }
            let dir = entry.path();
            if let Some(celsius) = read_millidegrees(&dir.join("temp")) {
                let zone_type = sys::read_capped(&dir.join("type"), 256)
                    .map(|t| clean_label(&t))
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| name.clone());
                let kind = sensor_kind_from_zone_type(&zone_type);
                let crit = (0..=9).find_map(|i| {
                    let trip_type =
                        sys::read_capped(&dir.join(format!("trip_point{}_type", i)), 256)?;
                    if trip_type.trim().eq_ignore_ascii_case("critical") {
                        read_crit_degrees(&dir.join(format!("trip_point{}_temp", i)))
                    } else {
                        None
                    }
                });
                sensors.push(TempSensor {
                    label: zone_type,
                    celsius,
                    crit_celsius: crit,
                    kind,
                    state: sensor_state(celsius, crit, kind),
                });
            }
        }
    }

    thermal_health(sensors, fans)
}

// ---- memory -----------------------------------------------------------------

/// Memory health: how much room is left, whether swap is under
/// pressure, and whether the memory controller has recorded
/// errors (ECC counters, where the hardware exposes them).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryHealth {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    /// Corrected memory errors recorded by the controller.
    /// Null when the machine exposes no error counters.
    pub ecc_corrected: Option<u64>,
    /// Uncorrected memory errors. Null like `ecc_corrected`.
    pub ecc_uncorrected: Option<u64>,
    pub verdict: HealthVerdict,
    pub reasons: Vec<String>,
}

/// Parse memory health from meminfo text plus error counter
/// totals. Returns None when MemTotal cannot be read.
pub fn parse_memory_health(
    meminfo: &str,
    ecc_corrected: Option<u64>,
    ecc_uncorrected: Option<u64>,
) -> Option<MemoryHealth> {
    let field = |name: &str| -> Option<u64> {
        for line in meminfo.lines() {
            if let Some((key, rest)) = line.split_once(':') {
                if key.trim() == name {
                    let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
                    return Some(kb.saturating_mul(1024));
                }
            }
        }
        None
    };
    let total_bytes = field("MemTotal").filter(|t| *t > 0)?;
    let available_bytes = field("MemAvailable")
        .or_else(|| field("MemFree"))
        .unwrap_or(0)
        .min(total_bytes);
    let swap_total_bytes = field("SwapTotal").unwrap_or(0);
    let swap_free = field("SwapFree").unwrap_or(0);
    let swap_used_bytes = swap_total_bytes.saturating_sub(swap_free);

    let mut verdict = HealthVerdict::Healthy;
    let mut reasons: Vec<String> = Vec::new();
    if let Some(uncorrected) = ecc_uncorrected.filter(|n| *n > 0) {
        verdict = HealthVerdict::ReplaceSoon;
        reasons.push(format!(
            "the memory controller recorded {} error{} it could not correct; faulty memory can corrupt data silently",
            uncorrected,
            if uncorrected == 1 { "" } else { "s" }
        ));
    }
    if let Some(corrected) = ecc_corrected.filter(|n| *n > 0) {
        verdict = verdict.worst(HealthVerdict::Watch);
        reasons.push(format!(
            "the memory controller has corrected {} memory error{}",
            corrected,
            if corrected == 1 { "" } else { "s" }
        ));
    }
    // Swap pressure: swap mostly used while memory is nearly
    // full. Either figure alone is unremarkable.
    let swap_pressure = swap_total_bytes > 0
        && swap_used_bytes.saturating_mul(2) > swap_total_bytes
        && available_bytes.saturating_mul(10) < total_bytes;
    if swap_pressure {
        verdict = verdict.worst(HealthVerdict::Watch);
        reasons.push(format!(
            "swap is {:.0}% used while only {:.0}% of memory is available, so the machine is under memory pressure",
            swap_used_bytes as f64 / swap_total_bytes as f64 * 100.0,
            available_bytes as f64 / total_bytes as f64 * 100.0
        ));
    }
    if reasons.is_empty() {
        reasons.push(format!(
            "{:.0}% of memory is available ({} of {})",
            available_bytes as f64 / total_bytes as f64 * 100.0,
            sys::human_bytes(available_bytes),
            sys::human_bytes(total_bytes)
        ));
        if ecc_corrected == Some(0) && ecc_uncorrected == Some(0) {
            reasons.push("no memory errors recorded by the memory controller".to_string());
        }
    }
    Some(MemoryHealth {
        total_bytes,
        available_bytes,
        swap_total_bytes,
        swap_used_bytes,
        ecc_corrected,
        ecc_uncorrected,
        verdict,
        reasons,
    })
}

/// Sum the EDAC error counters under a sys root
/// (devices/system/edac/mc/mcN/ce_count and ue_count).
/// Returns (corrected, uncorrected); each is None when no
/// counters could be read.
pub fn read_edac_counts(sys_root: &Path) -> (Option<u64>, Option<u64>) {
    let mc_root = sys_root
        .join("devices")
        .join("system")
        .join("edac")
        .join("mc");
    let Ok(entries) = std::fs::read_dir(&mc_root) else {
        return (None, None);
    };
    let mut corrected: Option<u64> = None;
    let mut uncorrected: Option<u64> = None;
    for entry in entries.flatten() {
        let dir = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("mc") {
            continue;
        }
        if let Some(count) = read_count(&dir.join("ce_count")) {
            corrected = Some(corrected.unwrap_or(0).saturating_add(count));
        }
        if let Some(count) = read_count(&dir.join("ue_count")) {
            uncorrected = Some(uncorrected.unwrap_or(0).saturating_add(count));
        }
    }
    (corrected, uncorrected)
}

fn read_count(path: &Path) -> Option<u64> {
    sys::read_capped(path, 256).and_then(|t| t.trim().parse::<u64>().ok())
}

/// Collect memory health from explicit proc and sys roots.
pub fn collect_memory_health(proc_root: &Path, sys_root: &Path) -> Option<MemoryHealth> {
    let meminfo = sys::read_capped(&proc_root.join("meminfo"), MEMINFO_CAP)?;
    let (corrected, uncorrected) = read_edac_counts(sys_root);
    parse_memory_health(&meminfo, corrected, uncorrected)
}

// ---- graphics ---------------------------------------------------------------

/// One graphics processor's health readings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuHealth {
    /// DRM card name, for example "card0".
    pub name: String,
    /// Kernel driver bound to the card, when it can be read.
    pub driver: Option<String>,
    pub temperature_c: Option<f64>,
    /// How busy the graphics processor is, 0 to 100, where
    /// the driver exposes it.
    pub busy_percent: Option<u64>,
    pub verdict: HealthVerdict,
    pub reasons: Vec<String>,
}

/// Judge one graphics processor from its temperature. Heat
/// here means cooling work, not replacement, so hot and warm
/// both land in watch with different words.
pub fn gpu_verdict(
    temperature_c: Option<f64>,
    busy_percent: Option<u64>,
) -> (HealthVerdict, Vec<String>) {
    let mut reasons: Vec<String> = Vec::new();
    let verdict = match temperature_c {
        Some(temp) if temp >= 90.0 => {
            reasons.push(format!(
                "the graphics processor is running hot at {:.0}°C",
                temp
            ));
            HealthVerdict::Watch
        }
        Some(temp) if temp >= 75.0 => {
            reasons.push(format!(
                "the graphics processor is running warm at {:.0}°C",
                temp
            ));
            HealthVerdict::Watch
        }
        Some(temp) => {
            reasons.push(format!("the graphics processor is at {:.0}°C", temp));
            HealthVerdict::Healthy
        }
        None => {
            if let Some(busy) = busy_percent {
                reasons.push(format!("the graphics processor is {}% busy", busy));
            }
            HealthVerdict::Healthy
        }
    };
    if let (Some(_), Some(busy)) = (temperature_c, busy_percent) {
        reasons.push(format!("the graphics processor is {}% busy", busy));
    }
    (verdict, reasons)
}

/// Read graphics health from a sys root: temperature from
/// class/drm/cardN/device/hwmon and busy percent from
/// device/gpu_busy_percent. Cards exposing neither are left
/// out, so headless machines stay quiet.
pub fn collect_gpus(sys_root: &Path) -> Vec<GpuHealth> {
    let drm = sys_root.join("class").join("drm");
    let Ok(entries) = std::fs::read_dir(&drm) else {
        return Vec::new();
    };
    let mut cards: Vec<_> = entries.flatten().collect();
    cards.sort_by_key(|e| e.file_name());
    let mut out: Vec<GpuHealth> = Vec::new();
    for entry in cards {
        if out.len() >= MAX_GPUS {
            break;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_card = name
            .strip_prefix("card")
            .map(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
            .unwrap_or(false);
        if !is_card {
            continue;
        }
        let device = entry.path().join("device");
        let temperature_c = read_gpu_temperature(&device);
        let busy_percent = sys::read_capped(&device.join("gpu_busy_percent"), 256)
            .and_then(|t| t.trim().parse::<u64>().ok())
            .filter(|b| *b <= 100);
        if temperature_c.is_none() && busy_percent.is_none() {
            continue;
        }
        let driver = read_gpu_driver(&device);
        let (verdict, reasons) = gpu_verdict(temperature_c, busy_percent);
        out.push(GpuHealth {
            name,
            driver,
            temperature_c,
            busy_percent,
            verdict,
            reasons,
        });
    }
    out
}

fn read_gpu_temperature(device: &Path) -> Option<f64> {
    let hwmon_root = device.join("hwmon");
    let entries = std::fs::read_dir(&hwmon_root).ok()?;
    let mut dirs: Vec<_> = entries.flatten().collect();
    dirs.sort_by_key(|e| e.file_name());
    for entry in dirs {
        if let Some(temp) = read_millidegrees(&entry.path().join("temp1_input")) {
            return Some(temp);
        }
    }
    None
}

fn read_gpu_driver(device: &Path) -> Option<String> {
    if let Ok(target) = std::fs::read_link(device.join("driver")) {
        if let Some(name) = target.file_name().and_then(|n| n.to_str()) {
            return Some(name.to_string());
        }
    }
    let uevent = sys::read_capped(&device.join("uevent"), TINY_CAP)?;
    for line in uevent.lines() {
        if let Some(driver) = line.strip_prefix("DRIVER=") {
            let driver = driver.trim();
            if !driver.is_empty() {
                return Some(driver.to_string());
            }
        }
    }
    None
}

// ---- the aggregate ------------------------------------------------------------

/// The full hardware health picture: drives, batteries,
/// thermals, memory, and graphics, plus what could not be
/// read and why.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HardwareHealth {
    #[serde(default)]
    pub drives: Vec<DriveHealthReport>,
    #[serde(default)]
    pub batteries: Vec<BatteryHealth>,
    #[serde(default)]
    pub thermals: ThermalHealth,
    pub memory: Option<MemoryHealth>,
    #[serde(default)]
    pub gpus: Vec<GpuHealth>,
    /// Parts that could not be read, with the reason.
    #[serde(default)]
    pub unavailable: Vec<String>,
}

impl HardwareHealth {
    /// True when no section read anything at all.
    pub fn is_empty(&self) -> bool {
        self.drives.is_empty()
            && self.batteries.is_empty()
            && self.thermals.sensors.is_empty()
            && self.memory.is_none()
            && self.gpus.is_empty()
    }

    /// The worst verdict across drives, batteries, memory, and
    /// graphics. Hot thermals count as watch here; the report
    /// layer decides what hot means for the headline.
    pub fn worst_verdict(&self) -> HealthVerdict {
        let mut worst = HealthVerdict::Healthy;
        for drive in &self.drives {
            worst = worst.worst(drive.verdict);
        }
        for battery in &self.batteries {
            worst = worst.worst(battery.verdict);
        }
        if let Some(memory) = &self.memory {
            worst = worst.worst(memory.verdict);
        }
        for gpu in &self.gpus {
            worst = worst.worst(gpu.verdict);
        }
        if self.thermals.verdict != TempState::Normal {
            worst = worst.worst(HealthVerdict::Watch);
        }
        worst
    }
}

/// Raw inputs for a fixture health collection, mirroring the
/// hardware report's input style: tests pass fixture roots and
/// canned smartctl output so the result is deterministic on
/// any machine.
pub struct HealthInput {
    /// Sys root holding block, class/power_supply,
    /// class/hwmon, class/thermal, class/drm, and
    /// devices/system/edac.
    pub sys_root: PathBuf,
    /// Proc root holding meminfo.
    pub proc_root: PathBuf,
    /// smartctl output per drive name. A missing entry or a
    /// None output means the probe did not answer.
    pub drive_outputs: Vec<(String, Option<sys::CmdOutput>)>,
    /// False when smartctl is not installed.
    pub smartctl_available: bool,
}

impl Default for HealthInput {
    fn default() -> Self {
        HealthInput {
            sys_root: PathBuf::from("/sys"),
            proc_root: PathBuf::from("/proc"),
            drive_outputs: Vec::new(),
            smartctl_available: true,
        }
    }
}

/// Collect hardware health from the real system.
pub fn collect_health() -> HardwareHealth {
    let smartctl_available = sys::which("smartctl");
    let drive_outputs = if smartctl_available {
        discover_smart_drives(Path::new("/sys/block"))
            .into_iter()
            .map(|name| {
                let output = run_smartctl_probe(&name);
                (name, output)
            })
            .collect()
    } else {
        Vec::new()
    };
    collect_health_from(HealthInput {
        sys_root: PathBuf::from("/sys"),
        proc_root: PathBuf::from("/proc"),
        drive_outputs,
        smartctl_available,
    })
}

/// Build the health picture from fixture inputs.
pub fn collect_health_from(input: HealthInput) -> HardwareHealth {
    let mut unavailable: Vec<String> = Vec::new();

    // Drives.
    let candidates = discover_smart_drives(&input.sys_root.join("block"));
    let mut drives: Vec<DriveHealthReport> = Vec::new();
    if !input.smartctl_available {
        if !candidates.is_empty() {
            unavailable.push(
                "drive health: smartctl is not installed (package smartmontools)".to_string(),
            );
        }
    } else {
        for name in &candidates {
            let output = input
                .drive_outputs
                .iter()
                .find(|(drive_name, _)| drive_name == name)
                .and_then(|(_, output)| output.as_ref());
            let Some(output) = output else {
                unavailable.push(format!(
                    "drive health for /dev/{}: smartctl did not answer",
                    name
                ));
                continue;
            };
            match probe_drive_output(output) {
                DriveProbe::Reading(facts) => drives.push(drive_health_report(name, &facts)),
                DriveProbe::PermissionDenied => unavailable.push(format!(
                    "drive health for /dev/{}: needs administrator access (smartctl could not open the drive)",
                    name
                )),
                DriveProbe::Unreadable => unavailable.push(format!(
                    "drive health for /dev/{}: no SMART data could be read",
                    name
                )),
            }
        }
    }

    // Batteries. No battery means an empty list; desktops and
    // virtual machines stay quiet.
    let battery_scan = scan_batteries(&input.sys_root.join("class").join("power_supply"));
    if battery_scan.saw_unreadable {
        unavailable.push("battery health: battery capacity data could not be read".to_string());
    }
    let batteries: Vec<BatteryHealth> = battery_scan
        .batteries
        .iter()
        .map(BatteryHealth::from_facts)
        .collect();

    // Thermals.
    let thermals = collect_thermals(&input.sys_root);
    if thermals.sensors.is_empty() {
        unavailable.push(
            "temperatures: no temperature sensors were readable (common in containers and virtual machines)"
                .to_string(),
        );
    }

    // Memory.
    let memory = collect_memory_health(&input.proc_root, &input.sys_root);
    if memory.is_none() {
        unavailable.push("memory health: /proc/meminfo could not be read".to_string());
    }

    // Graphics.
    let gpus = collect_gpus(&input.sys_root);

    HardwareHealth {
        drives,
        batteries,
        thermals,
        memory,
        gpus,
        unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn nvme_doc(used: u64, spare: u64, threshold: u64, warning: u64, media_errors: u64) -> Value {
        json!({
            "smartctl": {"exit_status": 0},
            "model_name": "FastNVMe 2TB",
            "serial_number": "SHOULD-NEVER-APPEAR",
            "power_on_time": {"hours": 20000},
            "temperature": {"current": 40},
            "smart_status": {"passed": true},
            "nvme_smart_health_information_log": {
                "critical_warning": warning,
                "temperature": 40,
                "available_spare": spare,
                "available_spare_threshold": threshold,
                "percentage_used": used,
                "data_units_written": 40000000,
                "power_cycles": 1200,
                "unsafe_shutdowns": 30,
                "media_errors": media_errors,
                "temperature_sensors": [40, 45]
            }
        })
    }

    fn ata_doc(attrs: &[(u64, &str, u64, u64, u64, bool, u64)], temp: i64) -> Value {
        let table: Vec<Value> = attrs
            .iter()
            .map(|(id, name, value, worst, thresh, prefail, raw)| {
                json!({
                    "id": id, "name": name, "value": value, "worst": worst, "thresh": thresh,
                    "flags": {"prefail": prefail}, "raw": {"value": raw}
                })
            })
            .collect();
        json!({
            "smartctl": {"exit_status": 0},
            "model_name": "TestDisk 1000",
            "power_on_time": {"hours": 5000},
            "temperature": {"current": temp},
            "smart_status": {"passed": true},
            "ata_smart_attributes": {"table": table},
            "ata_smart_error_log": {"summary": {"count": 0}}
        })
    }

    fn facts(doc: &Value) -> DriveFacts {
        parse_drive_facts(doc, 0).expect("fixture must parse")
    }

    #[test]
    fn nvme_healthy_is_healthy() {
        let f = facts(&nvme_doc(12, 100, 10, 0, 0));
        let (verdict, reasons) = drive_verdict(&f);
        assert_eq!(verdict, HealthVerdict::Healthy);
        assert!(reasons[0].contains("no wear or defect signals"));
        // Extended fields parse.
        let nvme = f.nvme.as_ref().unwrap();
        assert_eq!(nvme.data_units_written, Some(40_000_000));
        assert_eq!(nvme.power_cycles, Some(1200));
        assert_eq!(nvme.unsafe_shutdowns, Some(30));
        assert_eq!(nvme.temperature_sensors, vec![40, 45]);
        let report = drive_health_report("nvme0n1", &f);
        assert_eq!(report.percentage_used, Some(12));
        assert_eq!(report.power_on_hours, Some(20000));
        assert_eq!(report.temperature_c, Some(40));
        // 40,000,000 units * 512,000 bytes, in the clinic's
        // binary units.
        assert_eq!(report.tbw_written.as_deref(), Some("18.6 TB"));
        assert_eq!(report.power_cycles, Some(1200));
        assert_eq!(report.unsafe_shutdowns, Some(30));
        // The serial number never lands in a report.
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("SHOULD-NEVER-APPEAR"));
    }

    #[test]
    fn nvme_worn_is_watch() {
        let f = facts(&nvme_doc(92, 100, 10, 0, 0));
        let (verdict, reasons) = drive_verdict(&f);
        assert_eq!(verdict, HealthVerdict::Watch);
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("used 92% of its rated write life")),
            "{:?}",
            reasons
        );
    }

    #[test]
    fn nvme_failing_is_replace_soon() {
        let media = facts(&nvme_doc(50, 100, 10, 0, 3));
        let (verdict, reasons) = drive_verdict(&media);
        assert_eq!(verdict, HealthVerdict::ReplaceSoon);
        assert!(reasons
            .iter()
            .any(|r| r.contains("unrecovered data errors")));

        let used_up = facts(&nvme_doc(100, 100, 10, 0, 0));
        assert_eq!(drive_verdict(&used_up).0, HealthVerdict::ReplaceSoon);

        let low_spare = facts(&nvme_doc(50, 8, 10, 0, 0));
        let (verdict, reasons) = drive_verdict(&low_spare);
        assert_eq!(verdict, HealthVerdict::ReplaceSoon);
        assert!(reasons
            .iter()
            .any(|r| r.contains("spare blocks are down to 8%")));
    }

    #[test]
    fn smart_failure_is_replace_soon() {
        let mut doc = nvme_doc(12, 100, 10, 0, 0);
        doc["smart_status"]["passed"] = json!(false);
        let f = facts(&doc);
        assert_eq!(drive_verdict(&f).0, HealthVerdict::ReplaceSoon);
    }

    #[test]
    fn ata_reallocated_verdicts() {
        let clean = facts(&ata_doc(
            &[(5, "Reallocated_Sector_Ct", 100, 100, 10, true, 0)],
            35,
        ));
        assert_eq!(drive_verdict(&clean).0, HealthVerdict::Healthy);
        assert_eq!(reallocated_count(&clean), Some(0));

        let few = facts(&ata_doc(
            &[(5, "Reallocated_Sector_Ct", 95, 95, 10, true, 5)],
            35,
        ));
        let (verdict, reasons) = drive_verdict(&few);
        assert_eq!(verdict, HealthVerdict::Watch);
        assert!(reasons.iter().any(|r| r.contains("5 sectors went bad")));

        let many = facts(&ata_doc(
            &[(5, "Reallocated_Sector_Ct", 60, 60, 10, true, 80)],
            35,
        ));
        assert_eq!(drive_verdict(&many).0, HealthVerdict::ReplaceSoon);
    }

    #[test]
    fn ata_pending_wear_and_heat_watch() {
        let pending = facts(&ata_doc(
            &[(197, "Current_Pending_Sector", 90, 90, 0, false, 2)],
            35,
        ));
        assert_eq!(drive_verdict(&pending).0, HealthVerdict::Watch);
        assert_eq!(pending_count(&pending), Some(2));

        let worn = facts(&ata_doc(
            &[(231, "SSD_Life_Left", 15, 15, 0, false, 85)],
            35,
        ));
        let (verdict, reasons) = drive_verdict(&worn);
        assert_eq!(verdict, HealthVerdict::Watch);
        assert!(reasons
            .iter()
            .any(|r| r.contains("15% of the drive's rated write life remains")));
        assert_eq!(wear_remaining_percent(&worn), Some(15));

        let hot = facts(&ata_doc(
            &[(5, "Reallocated_Sector_Ct", 100, 100, 10, true, 0)],
            63,
        ));
        let (verdict, reasons) = drive_verdict(&hot);
        assert_eq!(verdict, HealthVerdict::Watch);
        assert!(reasons.iter().any(|r| r.contains("running at 63°C")));
    }

    fn write(dir: &Path, file: &str, value: &str) {
        std::fs::write(dir.join(file), value).unwrap();
    }

    fn battery_fixture(files: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("power_supply");
        let bat = root.join("BAT0");
        std::fs::create_dir_all(&bat).unwrap();
        for (file, value) in files {
            write(&bat, file, value);
        }
        (tmp, root)
    }

    #[test]
    fn battery_verdicts_by_capacity() {
        // 92 percent: healthy.
        let (_tmp, root) = battery_fixture(&[
            ("type", "Battery\n"),
            ("present", "1\n"),
            ("charge_full", "4784000\n"),
            ("charge_full_design", "5200000\n"),
            ("capacity", "87\n"),
            ("status", "Discharging\n"),
            ("cycle_count", "210\n"),
        ]);
        let batteries = collect_batteries(&root);
        assert_eq!(batteries.len(), 1);
        let b = &batteries[0];
        assert_eq!(b.verdict, HealthVerdict::Healthy);
        assert!((b.health_percent.unwrap() - 92.0).abs() < 0.1);
        assert_eq!(b.full_display.as_deref(), Some("4,784 mAh"));
        assert_eq!(b.design_display.as_deref(), Some("5,200 mAh"));
        assert_eq!(b.charge_percent, Some(87));
        assert_eq!(b.status.as_deref(), Some("Discharging"));
        assert_eq!(b.cycles, Some(210));

        // 71 percent: worn, watch.
        let (_tmp, root) = battery_fixture(&[
            ("type", "Battery\n"),
            ("present", "1\n"),
            ("energy_full", "39760000\n"),
            ("energy_full_design", "56000000\n"),
        ]);
        let batteries = collect_batteries(&root);
        assert_eq!(batteries[0].verdict, HealthVerdict::Watch);
        assert!(batteries[0].reasons[0].contains("71.0%"));
        assert_eq!(batteries[0].full_display.as_deref(), Some("39.8 Wh"));

        // 45 percent: replace soon.
        let (_tmp, root) = battery_fixture(&[
            ("type", "Battery\n"),
            ("present", "1\n"),
            ("energy_full", "25200000\n"),
            ("energy_full_design", "56000000\n"),
        ]);
        let batteries = collect_batteries(&root);
        assert_eq!(batteries[0].verdict, HealthVerdict::ReplaceSoon);
        assert!(batteries[0].reasons[0].contains("heavily worn"));
    }

    #[test]
    fn battery_failure_state_overrides_ratio() {
        let (_tmp, root) = battery_fixture(&[
            ("type", "Battery\n"),
            ("present", "1\n"),
            ("charge_full", "4800000\n"),
            ("charge_full_design", "5200000\n"),
            ("health", "Dead\n"),
        ]);
        let batteries = collect_batteries(&root);
        assert_eq!(batteries[0].verdict, HealthVerdict::ReplaceSoon);
        assert_eq!(batteries[0].failure.as_deref(), Some("Dead"));
    }

    #[test]
    fn no_battery_is_empty_and_quiet() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("power_supply");
        std::fs::create_dir_all(root.join("AC")).unwrap();
        write(&root.join("AC"), "type", "Mains\n");
        assert!(collect_batteries(&root).is_empty());
        let scan = scan_batteries(&root);
        assert!(!scan.saw_unreadable);
        assert!(!scan.root_missing);
        // A missing root is quiet too.
        assert!(collect_batteries(Path::new("/nonexistent-power-supply")).is_empty());
    }

    #[test]
    fn battery_implausible_ratio_is_unreadable() {
        let (_tmp, root) = battery_fixture(&[
            ("type", "Battery\n"),
            ("present", "1\n"),
            ("charge_full", "15600000\n"),
            ("charge_full_design", "5200000\n"),
        ]);
        let scan = scan_batteries(&root);
        assert!(scan.batteries.is_empty());
        assert!(scan.saw_unreadable);
    }

    fn sys_fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let sys_root = tmp.path().join("sys");
        let proc_root = tmp.path().join("proc");
        std::fs::create_dir_all(&sys_root).unwrap();
        std::fs::create_dir_all(&proc_root).unwrap();
        (tmp, sys_root, proc_root)
    }

    #[test]
    fn hwmon_hot_cpu_and_warm_drive() {
        let (_tmp, sys_root, _proc) = sys_fixture();
        let cpu = sys_root.join("class/hwmon/hwmon0");
        std::fs::create_dir_all(&cpu).unwrap();
        write(&cpu, "name", "coretemp\n");
        write(&cpu, "temp1_input", "94000\n");
        write(&cpu, "temp1_label", "Package id 0\n");
        write(&cpu, "fan1_input", "2400\n");
        write(&cpu, "fan1_label", "CPU fan\n");
        let drive = sys_root.join("class/hwmon/hwmon1");
        std::fs::create_dir_all(&drive).unwrap();
        write(&drive, "name", "nvme\n");
        write(&drive, "temp1_input", "58000\n");

        let thermals = collect_thermals(&sys_root);
        assert_eq!(thermals.sensors.len(), 2);
        let cpu_sensor = &thermals.sensors[0];
        assert_eq!(cpu_sensor.kind, SensorKind::Cpu);
        assert_eq!(cpu_sensor.celsius, 94.0);
        assert_eq!(cpu_sensor.crit_celsius, None);
        // 94 with no crit reported: past the 90 processor line.
        assert_eq!(cpu_sensor.state, TempState::Hot);
        let drive_sensor = &thermals.sensors[1];
        assert_eq!(drive_sensor.kind, SensorKind::Drive);
        // 58 for a drive without a crit: warm (55 line).
        assert_eq!(drive_sensor.state, TempState::Warm);
        assert_eq!(thermals.verdict, TempState::Hot);
        assert!(thermals.is_hot());
        assert_eq!(thermals.fans.len(), 1);
        assert_eq!(thermals.fans[0].rpm, 2400);
        assert!(thermals.reasons[0].contains("running hot at 94°C"));
    }

    #[test]
    fn sensor_state_thresholds() {
        // No crit: kind lines decide.
        assert_eq!(sensor_state(94.0, None, SensorKind::Cpu), TempState::Hot);
        assert_eq!(sensor_state(80.0, None, SensorKind::Cpu), TempState::Warm);
        assert_eq!(sensor_state(60.0, None, SensorKind::Cpu), TempState::Normal);
        assert_eq!(sensor_state(58.0, None, SensorKind::Drive), TempState::Warm);
        assert_eq!(sensor_state(66.0, None, SensorKind::Drive), TempState::Hot);
        assert_eq!(sensor_state(85.0, None, SensorKind::Gpu), TempState::Warm);
        assert_eq!(sensor_state(72.0, None, SensorKind::Other), TempState::Warm);
        // With a crit, the crit lines decide instead.
        assert_eq!(
            sensor_state(96.0, Some(100.0), SensorKind::Cpu),
            TempState::Hot
        );
        assert_eq!(
            sensor_state(85.0, Some(100.0), SensorKind::Cpu),
            TempState::Warm
        );
        assert_eq!(
            sensor_state(70.0, Some(100.0), SensorKind::Cpu),
            TempState::Normal
        );
    }

    #[test]
    fn thermal_zone_with_critical_trip() {
        let (_tmp, sys_root, _proc) = sys_fixture();
        let zone = sys_root.join("class/thermal/thermal_zone0");
        std::fs::create_dir_all(&zone).unwrap();
        write(&zone, "type", "cpu-thermal\n");
        write(&zone, "temp", "82000\n");
        write(&zone, "trip_point0_type", "passive\n");
        write(&zone, "trip_point0_temp", "70000\n");
        write(&zone, "trip_point1_type", "critical\n");
        write(&zone, "trip_point1_temp", "100000\n");
        let thermals = collect_thermals(&sys_root);
        assert_eq!(thermals.sensors.len(), 1);
        assert_eq!(thermals.sensors[0].kind, SensorKind::Cpu);
        assert_eq!(thermals.sensors[0].crit_celsius, Some(100.0));
        assert_eq!(thermals.sensors[0].state, TempState::Warm);
    }

    #[test]
    fn memory_ecc_and_swap_pressure() {
        let meminfo = "MemTotal: 16384000 kB\nMemAvailable: 819200 kB\nSwapTotal: 4194304 kB\nSwapFree: 1048576 kB\n";
        // Swap 75 percent used, memory 5 percent available.
        let memory = parse_memory_health(meminfo, Some(0), Some(0)).unwrap();
        assert_eq!(memory.verdict, HealthVerdict::Watch);
        assert!(memory.reasons[0].contains("under memory pressure"));
        assert_eq!(memory.swap_used_bytes, (4_194_304 - 1_048_576) * 1024);

        let corrected = parse_memory_health(meminfo, Some(12), Some(0)).unwrap();
        assert_eq!(corrected.verdict, HealthVerdict::Watch);
        assert!(corrected
            .reasons
            .iter()
            .any(|r| r.contains("corrected 12 memory errors")));

        let uncorrected = parse_memory_health(meminfo, Some(12), Some(2)).unwrap();
        assert_eq!(uncorrected.verdict, HealthVerdict::ReplaceSoon);
        assert!(uncorrected.reasons[0].contains("could not correct"));

        let calm = "MemTotal: 16384000 kB\nMemAvailable: 8192000 kB\nSwapTotal: 4194304 kB\nSwapFree: 4194304 kB\n";
        let memory = parse_memory_health(calm, Some(0), Some(0)).unwrap();
        assert_eq!(memory.verdict, HealthVerdict::Healthy);
        assert!(memory.reasons[0].contains("50% of memory is available"));
        assert!(memory.reasons[1].contains("no memory errors"));

        assert!(parse_memory_health("MemFree: 100 kB\n", None, None).is_none());
    }

    #[test]
    fn edac_counts_sum_across_controllers() {
        let (_tmp, sys_root, proc_root) = sys_fixture();
        for (mc, ce, ue) in [("mc0", "3", "0"), ("mc1", "4", "1")] {
            let dir = sys_root.join(format!("devices/system/edac/mc/{}", mc));
            std::fs::create_dir_all(&dir).unwrap();
            write(&dir, "ce_count", &format!("{}\n", ce));
            write(&dir, "ue_count", &format!("{}\n", ue));
        }
        write(
            &proc_root,
            "meminfo",
            "MemTotal: 16384000 kB\nMemAvailable: 8192000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
        );
        let (corrected, uncorrected) = read_edac_counts(&sys_root);
        assert_eq!(corrected, Some(7));
        assert_eq!(uncorrected, Some(1));
        let memory = collect_memory_health(&proc_root, &sys_root).unwrap();
        assert_eq!(memory.verdict, HealthVerdict::ReplaceSoon);
        // No EDAC tree: counters stay null, memory still reads.
        let (_tmp2, bare_sys, _p) = sys_fixture();
        assert_eq!(read_edac_counts(&bare_sys), (None, None));
    }

    #[test]
    fn gpu_temperature_and_busy() {
        let (_tmp, sys_root, _proc) = sys_fixture();
        let device = sys_root.join("class/drm/card0/device");
        let hwmon = device.join("hwmon/hwmon2");
        std::fs::create_dir_all(&hwmon).unwrap();
        write(&hwmon, "temp1_input", "78000\n");
        write(&device, "gpu_busy_percent", "64\n");
        write(&device, "uevent", "DRIVER=amdgpu\nPCI_ID=1002:73FF\n");
        // A connector entry must not be read as a card.
        std::fs::create_dir_all(sys_root.join("class/drm/card0-DP-1")).unwrap();
        // A card with no readings is left out.
        std::fs::create_dir_all(sys_root.join("class/drm/card1/device")).unwrap();

        let gpus = collect_gpus(&sys_root);
        assert_eq!(gpus.len(), 1);
        assert_eq!(gpus[0].name, "card0");
        assert_eq!(gpus[0].driver.as_deref(), Some("amdgpu"));
        assert_eq!(gpus[0].temperature_c, Some(78.0));
        assert_eq!(gpus[0].busy_percent, Some(64));
        assert_eq!(gpus[0].verdict, HealthVerdict::Watch);
        assert!(gpus[0].reasons[0].contains("running warm at 78°C"));
    }

    fn cmd_output(doc: &Value) -> sys::CmdOutput {
        sys::CmdOutput {
            stdout: doc.to_string(),
            stderr: String::new(),
            success: true,
        }
    }

    #[test]
    fn collect_from_fixture_tree() {
        let (_tmp, sys_root, proc_root) = sys_fixture();
        std::fs::create_dir_all(sys_root.join("block/nvme0n1")).unwrap();
        std::fs::create_dir_all(sys_root.join("block/sda")).unwrap();
        std::fs::create_dir_all(sys_root.join("block/loop0")).unwrap();
        let bat = sys_root.join("class/power_supply/BAT0");
        std::fs::create_dir_all(&bat).unwrap();
        write(&bat, "type", "Battery\n");
        write(&bat, "present", "1\n");
        write(&bat, "charge_full", "2600000\n");
        write(&bat, "charge_full_design", "5200000\n");
        let hwmon = sys_root.join("class/hwmon/hwmon0");
        std::fs::create_dir_all(&hwmon).unwrap();
        write(&hwmon, "name", "coretemp\n");
        write(&hwmon, "temp1_input", "55000\n");
        write(
            &proc_root,
            "meminfo",
            "MemTotal: 16384000 kB\nMemAvailable: 8192000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
        );
        let denied = json!({
            "smartctl": {
                "exit_status": 2,
                "messages": [{"string": "Smartctl open device: /dev/sda failed: Permission denied", "severity": "error"}]
            }
        });
        let health = collect_health_from(HealthInput {
            sys_root,
            proc_root,
            drive_outputs: vec![
                (
                    "nvme0n1".to_string(),
                    Some(cmd_output(&nvme_doc(92, 100, 10, 0, 0))),
                ),
                ("sda".to_string(), Some(cmd_output(&denied))),
            ],
            smartctl_available: true,
        });
        assert_eq!(health.drives.len(), 1);
        assert_eq!(health.drives[0].verdict, HealthVerdict::Watch);
        assert_eq!(health.batteries.len(), 1);
        assert_eq!(health.batteries[0].verdict, HealthVerdict::ReplaceSoon);
        assert_eq!(health.thermals.sensors.len(), 1);
        assert!(health.memory.is_some());
        assert!(health
            .unavailable
            .iter()
            .any(|u| u.contains("/dev/sda") && u.contains("administrator access")));
        assert_eq!(health.worst_verdict(), HealthVerdict::ReplaceSoon);
    }

    #[test]
    fn missing_hardware_is_graceful() {
        let (_tmp, sys_root, proc_root) = sys_fixture();
        let health = collect_health_from(HealthInput {
            sys_root,
            proc_root,
            drive_outputs: Vec::new(),
            smartctl_available: false,
        });
        assert!(health.drives.is_empty());
        assert!(health.batteries.is_empty());
        assert!(health.thermals.sensors.is_empty());
        assert!(health.memory.is_none());
        assert!(health.gpus.is_empty());
        assert!(health.is_empty());
        // No drives found, so no smartctl complaint; sensors
        // and memory name their gaps.
        assert!(!health.unavailable.iter().any(|u| u.contains("smartctl")));
        assert!(health
            .unavailable
            .iter()
            .any(|u| u.contains("temperatures")));
        assert!(health
            .unavailable
            .iter()
            .any(|u| u.contains("memory health")));
        // Garbage smartctl output is unreadable, never a panic.
        let garbage = sys::CmdOutput {
            stdout: "not json".to_string(),
            stderr: String::new(),
            success: false,
        };
        assert!(matches!(
            probe_drive_output(&garbage),
            DriveProbe::Unreadable
        ));
        assert!(parse_drive_facts(&json!({"hello": 1}), 0).is_none());
    }

    #[test]
    fn verdict_spellings_and_defaults() {
        assert_eq!(
            serde_json::to_value(HealthVerdict::Healthy).unwrap(),
            "healthy"
        );
        assert_eq!(serde_json::to_value(HealthVerdict::Watch).unwrap(), "watch");
        assert_eq!(
            serde_json::to_value(HealthVerdict::ReplaceSoon).unwrap(),
            "replace-soon"
        );
        assert_eq!(serde_json::to_value(SensorKind::Cpu).unwrap(), "cpu");
        assert_eq!(serde_json::to_value(TempState::Hot).unwrap(), "hot");
        // An empty health object loads with empty sections.
        let health: HardwareHealth = serde_json::from_value(json!({})).unwrap();
        assert!(health.is_empty());
        assert_eq!(health.thermals.verdict, TempState::Normal);
        // Round trip keeps the verdicts.
        let health = HardwareHealth {
            drives: vec![drive_health_report(
                "nvme0n1",
                &facts(&nvme_doc(12, 100, 10, 0, 0)),
            )],
            ..Default::default()
        };
        let value = serde_json::to_value(&health).unwrap();
        let back: HardwareHealth = serde_json::from_value(value).unwrap();
        assert_eq!(back.drives[0].verdict, HealthVerdict::Healthy);
    }
}
