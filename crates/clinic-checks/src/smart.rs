//! Drive health: what each drive's own SMART data says about its
//! remaining life.
//!
//! Every modern drive keeps a health diary (SMART: Self-Monitoring,
//! Analysis and Reporting Technology). It records sectors that went
//! bad and were replaced by spares, sectors it could not read, how
//! much of its rated write life is used up, and a pass or fail
//! verdict of its own. This check reads that diary with `smartctl`
//! and translates the parts that predict failure into plain words.
//!
//! The rules stay conservative, because a false alarm here sends
//! someone shopping for a drive they do not need, and a missed
//! alarm loses data:
//!
//! - The drive's own FAILED verdict, or a maker warning line
//!   crossed, is the strongest signal and scores highest.
//! - Defect counts (reallocated, pending, uncorrectable sectors)
//!   matter at any nonzero value: a healthy drive reports zero.
//!   Larger counts score more.
//! - Wear is judged only from standardized figures: NVMe
//!   percentage used and spare blocks, and the named ATA life
//!   attributes whose normalized value counts down from 100.
//! - One finding per drive. Component points add up and cap at
//!   10, so several weak signals cannot outscore one strong one.
//! - Report only. No software repairs a wearing drive, so the
//!   finding explains the evidence and says plainly: back up,
//!   then plan the replacement.
//!
//! Reading SMART data means opening the drive device, which
//! usually needs administrator access. Without it the check skips
//! with that exact reason instead of guessing. Virtual disks
//! (virtio, loop, device-mapper) have no SMART diary and are not
//! examined. Drives behind RAID controllers often need vendor
//! tools; when smartctl cannot read one, it is left out quietly
//! as long as another drive could be read.

use std::path::Path;

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};
use serde_json::Value;

pub struct SmartHealthCheck;

/// Most drives examined in one checkup. Beyond this the checkup
/// would spend its time on drive cabinets, not the machine.
const MAX_DRIVES: usize = 8;
/// Points cap for one drive, however many signals it shows.
const MAX_POINTS: f32 = 10.0;

impl Check for SmartHealthCheck {
    fn id(&self) -> &'static str {
        "smart-health"
    }

    fn family(&self) -> Family {
        Family::Disk
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        if !sys::which("smartctl") {
            return CheckOutcome::skipped("smartctl is not installed (package smartmontools)");
        }
        evaluate(Path::new("/sys/block"), &run_smartctl)
    }
}

fn run_smartctl(name: &str) -> Option<sys::CmdOutput> {
    let device = format!("/dev/{}", name);
    // A dying drive can stall reads; five seconds is plenty for a
    // healthy one and keeps a bad one from hanging the checkup.
    sys::run_capture_timeout(
        "smartctl",
        &["-j", "-H", "-A", "-l", "error", &device],
        std::time::Duration::from_secs(5),
    )
}

/// What probing one drive concluded.
enum Probe {
    Reading(Box<DriveReading>),
    /// smartctl could not open the device for lack of permission.
    PermissionDenied,
    /// No usable SMART data: unsupported drive, odd bridge, garbage.
    Unreadable,
}

struct DriveReading {
    name: String,
    model: Option<String>,
    hours: Option<u64>,
    components: Vec<Component>,
}

/// One piece of evidence against a drive.
struct Component {
    severity: Severity,
    points: f32,
    /// Completes "Drive /dev/sda ..." when this is the worst signal.
    title_phrase: String,
    /// Short form for the score reason, e.g. "120 reallocated sectors".
    short: String,
    /// Plain-language sentence for the explanation.
    sentence: String,
    /// True only for the temperature signal, so a drive that is
    /// merely hot gets cooling advice instead of backup advice.
    temperature_only: bool,
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

fn evaluate(block_root: &Path, runner: &dyn Fn(&str) -> Option<sys::CmdOutput>) -> CheckOutcome {
    let drives = discover_drives(block_root);
    if drives.is_empty() {
        return CheckOutcome::skipped("no SMART-capable drives found");
    }
    let mut readings: Vec<DriveReading> = Vec::new();
    let mut saw_permission = false;
    for name in &drives {
        let Some(out) = runner(name) else {
            continue;
        };
        match parse_probe(name, &out) {
            Probe::Reading(reading) => readings.push(*reading),
            Probe::PermissionDenied => saw_permission = true,
            Probe::Unreadable => {}
        }
    }
    if readings.is_empty() {
        return if saw_permission {
            CheckOutcome::skipped(
                "disk health data needs administrator access (smartctl could not open the drives)",
            )
        } else {
            CheckOutcome::skipped("no SMART data could be read from the drives")
        };
    }
    let findings: Vec<Finding> = readings.iter().filter_map(finding_for).collect();
    if findings.is_empty() {
        CheckOutcome::clean()
    } else {
        CheckOutcome::findings(findings)
    }
}

/// Whole-disk device names under /sys/block that can carry SMART
/// data: sd and hd disks, and NVMe namespaces. Partitions,
/// virtual disks, loops, and device-mapper entries never match.
fn discover_drives(block_root: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(block_root) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| is_candidate(n))
        .collect();
    names.sort();
    names.truncate(MAX_DRIVES);
    names
}

fn is_candidate(name: &str) -> bool {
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

fn parse_probe(name: &str, out: &sys::CmdOutput) -> Probe {
    let stderr_permission = out
        .stderr
        .to_ascii_lowercase()
        .contains("permission denied");
    let Ok(value) = serde_json::from_str::<Value>(&out.stdout) else {
        return if stderr_permission {
            Probe::PermissionDenied
        } else {
            Probe::Unreadable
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
            Probe::PermissionDenied
        } else {
            Probe::Unreadable
        };
    }
    // Exit bit 0: our own command line was rejected. Nothing to read.
    if exit_status & 0x01 != 0 {
        return Probe::Unreadable;
    }
    // A drive that says SMART is unavailable has no diary to read.
    if value["smart_support"]["available"].as_bool() == Some(false) {
        return Probe::Unreadable;
    }
    let Some(facts) = parse_facts(&value, exit_status) else {
        return Probe::Unreadable;
    };
    let components = assess(&facts);
    Probe::Reading(Box::new(DriveReading {
        name: name.to_string(),
        model: facts.model,
        hours: facts.hours,
        components,
    }))
}

/// The raw evidence extracted from one smartctl JSON document.
struct DriveFacts {
    model: Option<String>,
    hours: Option<u64>,
    exit_status: u64,
    smart_passed: Option<bool>,
    temperature_c: Option<i64>,
    ata_attrs: Vec<AtaAttr>,
    ata_error_count: Option<u64>,
    nvme: Option<NvmeHealth>,
    scsi_grown_defects: Option<u64>,
}

struct AtaAttr {
    id: u64,
    name: String,
    value: u64,
    worst: u64,
    thresh: u64,
    prefail: bool,
    raw: Option<u64>,
}

struct NvmeHealth {
    critical_warning: u64,
    percentage_used: Option<u64>,
    available_spare: Option<u64>,
    spare_threshold: Option<u64>,
    media_errors: Option<u64>,
}

fn parse_facts(value: &Value, exit_status: u64) -> Option<DriveFacts> {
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
    let nvme = value
        .get("nvme_smart_health_information_log")
        .map(|log| NvmeHealth {
            critical_warning: log["critical_warning"].as_u64().unwrap_or(0),
            percentage_used: log["percentage_used"].as_u64(),
            available_spare: log["available_spare"].as_u64(),
            spare_threshold: log["available_spare_threshold"].as_u64(),
            media_errors: log["media_errors"].as_u64(),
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

/// Turn raw evidence into scored components, worst first.
fn assess(facts: &DriveFacts) -> Vec<Component> {
    let mut components: Vec<Component> = Vec::new();

    // The drive's own verdict. Exit bit 3 carries the same news
    // when the JSON verdict field is missing.
    if facts.smart_passed == Some(false) || facts.exit_status & 0x08 != 0 {
        components.push(Component {
            severity: Severity::Critical,
            points: 8.0,
            title_phrase: "is failing its own health test".to_string(),
            short: "SMART health test FAILED".to_string(),
            sentence: "The drive's built-in health test says FAILED. Drives report \
                       this only when their own measurements say failure is near."
                .to_string(),
            temperature_only: false,
        });
    }

    assess_ata(facts, &mut components);
    assess_nvme(facts, &mut components);

    if let Some(defects) = facts.scsi_grown_defects.filter(|d| *d > 0) {
        components.push(Component {
            severity: Severity::Medium,
            points: 3.0,
            title_phrase: "shows signs of wear".to_string(),
            short: format!("{} grown defects", defects),
            sentence: format!(
                "The drive has remapped {} defective spots since it was made \
                 (grown defects). A healthy drive usually reports 0.",
                defects
            ),
            temperature_only: false,
        });
    }

    if let Some(count) = facts.ata_error_count.filter(|c| *c > 0) {
        components.push(Component {
            severity: Severity::Low,
            points: 1.0,
            title_phrase: "has recorded drive errors".to_string(),
            short: format!("{} recorded errors", count),
            sentence: format!(
                "The drive's error log holds {} recorded error{}. Old errors stay \
                 in the log, so this alone is not proof of trouble; it counts \
                 when other signs agree.",
                count,
                if count == 1 { "" } else { "s" }
            ),
            temperature_only: false,
        });
    } else if facts.exit_status & 0x40 != 0 {
        components.push(Component {
            severity: Severity::Low,
            points: 1.0,
            title_phrase: "has recorded drive errors".to_string(),
            short: "errors in the drive log".to_string(),
            sentence: "The drive's error log contains recorded errors. Old errors \
                       stay in the log, so this alone is not proof of trouble; it \
                       counts when other signs agree."
                .to_string(),
            temperature_only: false,
        });
    }
    if facts.exit_status & 0x80 != 0 {
        components.push(Component {
            severity: Severity::Medium,
            points: 2.0,
            title_phrase: "shows signs of wear".to_string(),
            short: "self-test errors".to_string(),
            sentence: "The drive's self-test log records test errors, which means \
                       the drive found problems when it examined itself."
                .to_string(),
            temperature_only: false,
        });
    }

    if let Some(temp) = facts.temperature_c {
        if temp >= 70 {
            components.push(Component {
                severity: Severity::Medium,
                points: 2.0,
                title_phrase: "is running hot".to_string(),
                short: format!("running at {}°C", temp),
                sentence: format!(
                    "The drive is running at {}°C. Sustained heat at this level \
                     shortens drive life and can make it slow itself down to \
                     cope.",
                    temp
                ),
                temperature_only: true,
            });
        } else if temp >= 60 {
            components.push(Component {
                severity: Severity::Low,
                points: 1.0,
                title_phrase: "is running warm".to_string(),
                short: format!("running at {}°C", temp),
                sentence: format!(
                    "The drive is running at {}°C, warmer than it should be. \
                     Sustained heat shortens drive life.",
                    temp
                ),
                temperature_only: true,
            });
        }
    }

    components.sort_by(|a, b| {
        severity_rank(b.severity)
            .cmp(&severity_rank(a.severity))
            .then_with(|| {
                b.points
                    .partial_cmp(&a.points)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });
    components
}

fn assess_ata(facts: &DriveFacts, components: &mut Vec<Component>) {
    // Defect counters with a plain meaning. Each also knows what a
    // crossed maker threshold does to its score.
    for attr in &facts.ata_attrs {
        let crossed = attr.prefail && attr.thresh > 0 && attr.value <= attr.thresh;
        let raw = attr.raw.unwrap_or(0);
        let counted = match attr.id {
            5 if raw > 0 => Some((
                if crossed || raw >= 50 {
                    Severity::High
                } else {
                    Severity::Medium
                },
                if crossed {
                    6.0
                } else if raw >= 50 {
                    5.0
                } else {
                    3.0
                },
                format!("{} reallocated sectors", raw),
                format!(
                    "{} sector{} went bad and {} replaced by spares (reallocated \
                     sectors). A healthy drive usually reports 0. This means the \
                     surface is developing defects; if the number grows between \
                     checkups, the drive is on its way out.",
                    raw,
                    if raw == 1 { "" } else { "s" },
                    if raw == 1 { "was" } else { "were" }
                ),
            )),
            197 if raw > 0 => Some((
                if crossed || raw >= 20 {
                    Severity::High
                } else {
                    Severity::Medium
                },
                if crossed {
                    6.0
                } else if raw >= 20 {
                    5.0
                } else {
                    3.0
                },
                format!("{} pending sectors", raw),
                format!(
                    "{} sector{} could not be read and {} waiting to be retested \
                     (pending sectors). Data stored in those spots may already \
                     be lost.",
                    raw,
                    if raw == 1 { "" } else { "s" },
                    if raw == 1 { "is" } else { "are" }
                ),
            )),
            198 if raw > 0 => Some((
                Severity::High,
                if crossed { 6.0 } else { 4.0 },
                format!("{} uncorrectable sectors", raw),
                format!(
                    "{} sector{} failed the drive's own offline checks and could \
                     not be corrected. The data in those spots is gone or going.",
                    raw,
                    if raw == 1 { "" } else { "s" }
                ),
            )),
            187 if raw > 0 => Some((
                if crossed {
                    Severity::High
                } else {
                    Severity::Medium
                },
                if crossed { 6.0 } else { 3.0 },
                format!("{} reported uncorrectable errors", raw),
                format!(
                    "The drive has reported {} uncorrectable error{} to the \
                     system: reads it could not complete even after retries.",
                    raw,
                    if raw == 1 { "" } else { "s" }
                ),
            )),
            10 if raw > 0 => Some((
                if crossed {
                    Severity::High
                } else {
                    Severity::Medium
                },
                if crossed { 6.0 } else { 2.0 },
                format!("{} spin retries", raw),
                format!(
                    "The drive needed {} extra tr{} to spin up. That can point \
                     to motor or bearing wear, or to a weak power supply.",
                    raw,
                    if raw == 1 { "y" } else { "ies" }
                ),
            )),
            _ => None,
        };
        if let Some((severity, points, short, mut sentence)) = counted {
            if crossed {
                sentence.push_str(&format!(
                    " Its maker warning line for this measure has also been \
                     crossed (value {}, threshold {}).",
                    attr.value, attr.thresh
                ));
            }
            components.push(Component {
                severity,
                points,
                title_phrase: if crossed {
                    "has crossed a maker warning line".to_string()
                } else if severity == Severity::High {
                    "shows serious signs of wear".to_string()
                } else {
                    "shows signs of wear".to_string()
                },
                short,
                sentence,
                temperature_only: false,
            });
            continue;
        }
        // Maker warning lines for every other prefail measure.
        let plain_name = attr.name.replace('_', " ");
        let plain_name = sys::sanitize_display(&plain_name);
        if crossed {
            components.push(Component {
                severity: Severity::High,
                points: 6.0,
                title_phrase: "has crossed a maker warning line".to_string(),
                short: format!("{} below its warning line", plain_name),
                sentence: format!(
                    "The drive's {} measure has crossed the maker's warning \
                     line (value {}, threshold {}). The maker sets that line \
                     as the point where failure is expected soon.",
                    plain_name, attr.value, attr.thresh
                ),
                temperature_only: false,
            });
        } else if attr.prefail && attr.thresh > 0 && attr.worst <= attr.thresh {
            components.push(Component {
                severity: Severity::Medium,
                points: 3.0,
                title_phrase: "shows signs of wear".to_string(),
                short: format!("{} dipped below its warning line", plain_name),
                sentence: format!(
                    "The drive's {} measure dipped below the maker's warning \
                     line in the past (worst {}, threshold {}) and has since \
                     recovered. The dip is on record even though the current \
                     value looks fine.",
                    plain_name, attr.worst, attr.thresh
                ),
                temperature_only: false,
            });
        }
    }

    // SSD write life. Only the named life attributes count, and
    // only the lowest reading: some drives report two of them.
    let wear_remaining = facts
        .ata_attrs
        .iter()
        .filter(|attr| is_wear_attr(attr) && attr.value <= 100)
        .map(|attr| attr.value)
        .min();
    if let Some(remaining) = wear_remaining {
        if remaining <= 10 {
            components.push(Component {
                severity: Severity::High,
                points: 5.0,
                title_phrase: "is near the end of its rated write life".to_string(),
                short: format!("about {}% of write life left", remaining),
                sentence: format!(
                    "The drive reports about {} percent of its rated write life \
                     remaining. Flash memory wears with every write; near the \
                     end of the rating the drive can turn read-only or fail \
                     with little warning.",
                    remaining
                ),
                temperature_only: false,
            });
        } else if remaining <= 25 {
            components.push(Component {
                severity: Severity::Medium,
                points: 3.0,
                title_phrase: "is well into its rated write life".to_string(),
                short: format!("about {}% of write life left", remaining),
                sentence: format!(
                    "The drive reports about {} percent of its rated write life \
                     remaining. That is not an emergency, but the replacement \
                     belongs on the calendar now.",
                    remaining
                ),
                temperature_only: false,
            });
        }
    }

    // Exit bits 4 and 5 repeat the warning-line news at drive
    // level. They only add a component when no attribute above
    // already explained it.
    let explained_now = components
        .iter()
        .any(|c| c.title_phrase == "has crossed a maker warning line");
    if facts.exit_status & 0x10 != 0 && !explained_now {
        components.push(Component {
            severity: Severity::High,
            points: 6.0,
            title_phrase: "has crossed a maker warning line".to_string(),
            short: "a maker warning line crossed".to_string(),
            sentence: "One of the drive's measures is at or below the maker's \
                       warning line, the point where the maker expects failure \
                       soon."
                .to_string(),
            temperature_only: false,
        });
    } else if facts.exit_status & 0x20 != 0
        && !components.iter().any(|c| c.short.contains("dipped below"))
    {
        components.push(Component {
            severity: Severity::Medium,
            points: 3.0,
            title_phrase: "shows signs of wear".to_string(),
            short: "a maker warning line dipped below in the past".to_string(),
            sentence: "One of the drive's measures dipped below the maker's \
                       warning line in the past and has since recovered. The \
                       dip stays on record."
                .to_string(),
            temperature_only: false,
        });
    }
}

/// ATA attributes whose normalized value reports remaining write
/// life as a percentage counting down from 100. The name check
/// keeps vendor repurposing of these ids from alarming anyone.
fn is_wear_attr(attr: &AtaAttr) -> bool {
    if !matches!(attr.id, 173 | 177 | 202 | 231 | 233) {
        return false;
    }
    let name = attr.name.to_ascii_lowercase();
    name.contains("wear") || name.contains("life") || name.contains("remain")
}

fn assess_nvme(facts: &DriveFacts, components: &mut Vec<Component>) {
    let Some(nvme) = &facts.nvme else {
        return;
    };

    if let Some(used) = nvme.percentage_used {
        if used >= 100 {
            components.push(Component {
                severity: Severity::High,
                points: 5.0,
                title_phrase: "is past its rated write life".to_string(),
                short: format!("{}% of rated write life used", used),
                sentence: format!(
                    "The drive has used {} percent of its rated write \
                     endurance. Past 100 percent it is living on borrowed \
                     time: it may keep working, but the maker no longer \
                     stands behind it.",
                    used
                ),
                temperature_only: false,
            });
        } else if used >= 90 {
            components.push(Component {
                severity: Severity::Medium,
                points: 3.0,
                title_phrase: "is near the end of its rated write life".to_string(),
                short: format!("{}% of rated write life used", used),
                sentence: format!(
                    "The drive has used {} percent of its rated write \
                     endurance. The replacement belongs on the calendar now.",
                    used
                ),
                temperature_only: false,
            });
        } else if used >= 80 {
            components.push(Component {
                severity: Severity::Low,
                points: 1.0,
                title_phrase: "is well into its rated write life".to_string(),
                short: format!("{}% of rated write life used", used),
                sentence: format!(
                    "The drive has used {} percent of its rated write \
                     endurance. Nothing to do yet; worth knowing for \
                     planning.",
                    used
                ),
                temperature_only: false,
            });
        }
    }

    let spare_low = match (nvme.available_spare, nvme.spare_threshold) {
        (Some(spare), Some(threshold)) if threshold > 0 => spare <= threshold,
        (Some(spare), _) => spare == 0,
        _ => false,
    };
    if spare_low {
        let spare = nvme.available_spare.unwrap_or(0);
        let threshold_note = match nvme.spare_threshold.filter(|t| *t > 0) {
            Some(threshold) => format!(
                ", at or below the drive's own warning level of {} percent",
                threshold
            ),
            None => String::new(),
        };
        components.push(Component {
            severity: Severity::High,
            points: 6.0,
            title_phrase: "is running low on spare blocks".to_string(),
            short: format!("spare blocks at {}%", spare),
            sentence: format!(
                "Spare blocks are down to {} percent{}. Spares replace blocks \
                 that wear out; when they run out, worn blocks start losing \
                 data.",
                spare, threshold_note
            ),
            temperature_only: false,
        });
    }

    if let Some(errors) = nvme.media_errors.filter(|e| *e > 0) {
        components.push(Component {
            severity: Severity::High,
            points: 4.0,
            title_phrase: "shows serious signs of wear".to_string(),
            short: format!("{} unrecovered data errors", errors),
            sentence: format!(
                "The drive has recorded {} unrecovered data error{}: reads \
                 whose data could not be reconstructed. That is data loss \
                 already happening, not just predicted.",
                errors,
                if errors == 1 { "" } else { "s" }
            ),
            temperature_only: false,
        });
    }

    // The critical warning byte is the drive raising its hand.
    // Bit 0 (spares) is covered above; the rest each get words.
    let warning = nvme.critical_warning;
    if warning != 0 {
        let mut notes: Vec<&str> = Vec::new();
        if warning & 0x01 != 0 && !spare_low {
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
            let serious = warning & 0x0d != 0;
            components.push(Component {
                severity: if serious {
                    Severity::High
                } else {
                    Severity::Medium
                },
                points: if serious { 6.0 } else { 3.0 },
                title_phrase: if warning & 0x08 != 0 {
                    "has switched to read-only to protect its data".to_string()
                } else {
                    "is raising a critical warning".to_string()
                },
                short: "critical warning from the drive".to_string(),
                sentence: format!(
                    "The drive itself is raising a critical warning: {}.",
                    notes.join("; ")
                ),
                temperature_only: false,
            });
        }
    }
}

fn finding_for(reading: &DriveReading) -> Option<Finding> {
    let worst = reading.components.first()?;
    let points: f32 = reading
        .components
        .iter()
        .map(|c| c.points)
        .sum::<f32>()
        .min(MAX_POINTS);
    let shorts: Vec<&str> = reading
        .components
        .iter()
        .take(3)
        .map(|c| c.short.as_str())
        .collect();
    let reason = format!("Drive /dev/{}: {}", reading.name, shorts.join(", "));

    let model_note = match &reading.model {
        Some(model) => format!(" ({})", model),
        None => String::new(),
    };
    let hours_note = match reading.hours.filter(|h| *h > 0) {
        Some(hours) if hours >= 8760 => format!(
            " It reports {} powered-on hours, about {:.1} years of running time.",
            hours,
            hours as f64 / 8760.0
        ),
        Some(hours) => format!(" It reports {} powered-on hours.", hours),
        None => String::new(),
    };
    let sentences: Vec<&str> = reading
        .components
        .iter()
        .map(|c| c.sentence.as_str())
        .collect();
    let heat_only = reading.components.iter().all(|c| c.temperature_only);
    let advice = if heat_only {
        "The clinic offers no automatic fix for this. Check that air can \
         reach the drive, clear dust from vents and filters, and watch \
         whether the temperature falls. Heat alone rarely kills a drive \
         quickly, but months of it add up."
            .to_string()
    } else {
        format!(
            "The clinic offers no automatic fix for this: no software \
             repairs a wearing drive. Back up anything important on this \
             drive now, then plan its replacement. To watch the trend \
             yourself, run `sudo smartctl -H -A /dev/{}` and compare the \
             numbers in a few weeks; growing defect counts mean replace \
             sooner.",
            reading.name
        )
    };
    let explanation = format!(
        "Drive /dev/{}{}.{} {} {}",
        reading.name,
        model_note,
        hours_note,
        sentences.join(" "),
        advice
    );

    Some(
        Finding::new(
            format!("smart-health-{}", reading.name),
            "smart-health",
            Family::Disk,
            format!("Drive /dev/{} {}", reading.name, worst.title_phrase),
            explanation,
            worst.severity,
        )
        .with_deduction(Deduction::new(ScoreCategory::DiskPressure, points, reason)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn out(value: Value) -> sys::CmdOutput {
        sys::CmdOutput {
            stdout: value.to_string(),
            stderr: String::new(),
            success: true,
        }
    }

    fn healthy_ata() -> Value {
        json!({
            "smartctl": {"exit_status": 0},
            "model_name": "TestDisk 1000",
            "power_on_time": {"hours": 5000},
            "temperature": {"current": 35},
            "smart_status": {"passed": true},
            "ata_smart_attributes": {"table": [
                {"id": 5, "name": "Reallocated_Sector_Ct", "value": 100, "worst": 100, "thresh": 10,
                 "flags": {"prefail": true}, "raw": {"value": 0}},
                {"id": 197, "name": "Current_Pending_Sector", "value": 100, "worst": 100, "thresh": 0,
                 "flags": {"prefail": false}, "raw": {"value": 0}},
                {"id": 9, "name": "Power_On_Hours", "value": 98, "worst": 98, "thresh": 0,
                 "flags": {"prefail": false}, "raw": {"value": 5000}}
            ]},
            "ata_smart_error_log": {"summary": {"count": 0}}
        })
    }

    fn ata_with_attr(
        id: u64,
        name: &str,
        value: u64,
        worst: u64,
        thresh: u64,
        prefail: bool,
        raw: u64,
    ) -> Value {
        let mut doc = healthy_ata();
        doc["ata_smart_attributes"]["table"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": id, "name": name, "value": value, "worst": worst, "thresh": thresh,
                "flags": {"prefail": prefail}, "raw": {"value": raw}
            }));
        doc
    }

    fn reading_for(doc: Value) -> DriveReading {
        match parse_probe("sda", &out(doc)) {
            Probe::Reading(reading) => *reading,
            _ => panic!("expected a reading"),
        }
    }

    fn points(reading: &DriveReading) -> f32 {
        finding_for(reading)
            .and_then(|f| f.deduction)
            .map(|d| d.points)
            .unwrap_or(0.0)
    }

    #[test]
    fn discovers_only_whole_smart_disks() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "sda",
            "sdb",
            "nvme0n1",
            "nvme0n1p1",
            "loop0",
            "vda",
            "dm-0",
            "sda1",
            "ram0",
        ] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        assert_eq!(discover_drives(dir.path()), vec!["nvme0n1", "sda", "sdb"]);
    }

    #[test]
    fn healthy_drive_is_clean() {
        let reading = reading_for(healthy_ata());
        assert!(reading.components.is_empty());
        assert!(finding_for(&reading).is_none());
    }

    #[test]
    fn failed_verdict_is_critical() {
        let mut doc = healthy_ata();
        doc["smart_status"]["passed"] = json!(false);
        let reading = reading_for(doc);
        let finding = finding_for(&reading).unwrap();
        assert_eq!(finding.severity, Severity::Critical);
        assert_eq!(points(&reading), 8.0);
        assert!(finding.title.contains("failing its own health test"));
        assert!(finding.explanation.contains("Back up"));
        assert!(finding.fix.is_none());
    }

    #[test]
    fn exit_bit_alone_reports_failure() {
        let mut doc = healthy_ata();
        doc["smartctl"]["exit_status"] = json!(8);
        doc.as_object_mut().unwrap().remove("smart_status");
        let reading = reading_for(doc);
        assert_eq!(finding_for(&reading).unwrap().severity, Severity::Critical);
    }

    #[test]
    fn reallocated_sectors_score_by_count() {
        let few = reading_for(ata_with_attr(
            5,
            "Reallocated_Sector_Ct",
            95,
            95,
            10,
            true,
            4,
        ));
        // The fixture already carries a zero row for id 5; the
        // appended row is the one with defects. Both rows parse,
        // only the nonzero one counts.
        assert_eq!(points(&few), 3.0);
        assert_eq!(finding_for(&few).unwrap().severity, Severity::Medium);

        let many = reading_for(ata_with_attr(
            5,
            "Reallocated_Sector_Ct",
            60,
            60,
            10,
            true,
            120,
        ));
        assert_eq!(points(&many), 5.0);
        assert_eq!(finding_for(&many).unwrap().severity, Severity::High);
    }

    #[test]
    fn crossed_threshold_upgrades_defect_component() {
        let reading = reading_for(ata_with_attr(
            5,
            "Reallocated_Sector_Ct",
            8,
            8,
            10,
            true,
            30,
        ));
        assert_eq!(points(&reading), 6.0);
        let finding = finding_for(&reading).unwrap();
        assert!(finding.title.contains("maker warning line"));
        assert!(finding
            .explanation
            .contains("warning line for this measure"));
    }

    #[test]
    fn pending_and_uncorrectable_add_up_and_cap() {
        let mut doc = ata_with_attr(197, "Current_Pending_Sector", 90, 90, 0, false, 25);
        doc["ata_smart_attributes"]["table"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": 198, "name": "Offline_Uncorrectable", "value": 90, "worst": 90, "thresh": 0,
                "flags": {"prefail": false}, "raw": {"value": 3}
            }));
        doc["smart_status"]["passed"] = json!(false);
        let reading = reading_for(doc);
        // 8 + 5 + 4 would be 17 without the cap.
        assert_eq!(points(&reading), MAX_POINTS);
        let finding = finding_for(&reading).unwrap();
        let reason = finding.deduction.unwrap().reason;
        assert!(reason.contains("SMART health test FAILED"));
        assert!(reason.contains("25 pending sectors"));
    }

    #[test]
    fn past_threshold_dip_is_medium() {
        let reading = reading_for(ata_with_attr(1, "Raw_Read_Error_Rate", 90, 40, 51, true, 0));
        assert_eq!(points(&reading), 3.0);
        assert!(finding_for(&reading)
            .unwrap()
            .explanation
            .contains("dipped below"));
    }

    #[test]
    fn ssd_wear_uses_lowest_life_reading() {
        let worn = reading_for(ata_with_attr(231, "SSD_Life_Left", 8, 8, 0, false, 92));
        assert_eq!(points(&worn), 5.0);
        assert!(finding_for(&worn)
            .unwrap()
            .title
            .contains("rated write life"));

        let fresh = reading_for(ata_with_attr(231, "SSD_Life_Left", 97, 97, 0, false, 3));
        assert!(finding_for(&fresh).is_none());

        // A repurposed id without a life name never counts as wear.
        let odd = reading_for(ata_with_attr(231, "Vendor_Specific", 8, 8, 0, false, 92));
        assert!(finding_for(&odd).is_none());
    }

    #[test]
    fn temperature_alone_gets_cooling_advice() {
        let mut doc = healthy_ata();
        doc["temperature"]["current"] = json!(72);
        let reading = reading_for(doc);
        let finding = finding_for(&reading).unwrap();
        assert_eq!(finding.severity, Severity::Medium);
        assert_eq!(points(&reading), 2.0);
        assert!(finding.title.contains("running hot"));
        assert!(finding.explanation.contains("air can reach the drive"));
        assert!(!finding.explanation.contains("Back up"));
    }

    #[test]
    fn error_log_alone_is_a_low_note() {
        let mut doc = healthy_ata();
        doc["ata_smart_error_log"]["summary"]["count"] = json!(2);
        let reading = reading_for(doc);
        assert_eq!(points(&reading), 1.0);
        assert_eq!(finding_for(&reading).unwrap().severity, Severity::Low);
    }

    fn nvme_doc(used: u64, spare: u64, threshold: u64, warning: u64, media_errors: u64) -> Value {
        json!({
            "smartctl": {"exit_status": 0},
            "model_name": "FastNVMe 2TB",
            "power_on_time": {"hours": 20000},
            "temperature": {"current": 40},
            "smart_status": {"passed": true},
            "nvme_smart_health_information_log": {
                "critical_warning": warning,
                "percentage_used": used,
                "available_spare": spare,
                "available_spare_threshold": threshold,
                "media_errors": media_errors
            }
        })
    }

    #[test]
    fn nvme_endurance_and_spares() {
        let fresh = reading_for(nvme_doc(12, 100, 10, 0, 0));
        assert!(finding_for(&fresh).is_none());

        let used_up = reading_for(nvme_doc(105, 100, 10, 0, 0));
        assert_eq!(points(&used_up), 5.0);
        assert!(finding_for(&used_up)
            .unwrap()
            .title
            .contains("past its rated write life"));

        let low_spare = reading_for(nvme_doc(50, 8, 10, 0, 0));
        assert_eq!(points(&low_spare), 6.0);
        assert!(finding_for(&low_spare)
            .unwrap()
            .title
            .contains("spare blocks"));
    }

    #[test]
    fn nvme_critical_warning_decodes_bits() {
        let readonly = reading_for(nvme_doc(50, 100, 10, 0x08, 0));
        let finding = finding_for(&readonly).unwrap();
        assert_eq!(finding.severity, Severity::High);
        assert!(finding.title.contains("read-only"));

        let hot = reading_for(nvme_doc(50, 100, 10, 0x02, 0));
        assert_eq!(finding_for(&hot).unwrap().severity, Severity::Medium);

        let media = reading_for(nvme_doc(50, 100, 10, 0, 7));
        assert_eq!(points(&media), 4.0);
    }

    #[test]
    fn permission_denied_skips_with_admin_reason() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sda")).unwrap();
        let denied = json!({
            "smartctl": {
                "exit_status": 2,
                "messages": [{"string": "Smartctl open device: /dev/sda failed: Permission denied", "severity": "error"}]
            }
        });
        let outcome = evaluate(dir.path(), &|_| Some(out(denied.clone())));
        let reason = outcome.skipped.expect("should skip");
        assert!(reason.contains("administrator access"), "{}", reason);
    }

    #[test]
    fn no_drives_and_garbage_skip_quietly() {
        let dir = tempfile::tempdir().unwrap();
        let outcome = evaluate(dir.path(), &|_| None);
        assert!(outcome.skipped.unwrap().contains("no SMART-capable drives"));

        std::fs::create_dir(dir.path().join("sda")).unwrap();
        let garbage = sys::CmdOutput {
            stdout: "not json".to_string(),
            stderr: String::new(),
            success: false,
        };
        let outcome = evaluate(dir.path(), &|_| Some(garbage.clone()));
        assert!(outcome
            .skipped
            .unwrap()
            .contains("no SMART data could be read"));
    }

    #[test]
    fn unsupported_drive_is_unreadable_not_a_finding() {
        let doc = json!({
            "smartctl": {"exit_status": 0},
            "smart_support": {"available": false, "enabled": false}
        });
        assert!(matches!(parse_probe("sda", &out(doc)), Probe::Unreadable));
    }

    #[test]
    fn evaluate_reports_one_finding_per_bad_drive() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sda")).unwrap();
        std::fs::create_dir(dir.path().join("sdb")).unwrap();
        let bad = ata_with_attr(197, "Current_Pending_Sector", 90, 90, 0, false, 2);
        let good = healthy_ata();
        let outcome = evaluate(dir.path(), &|name| {
            Some(out(if name == "sda" {
                bad.clone()
            } else {
                good.clone()
            }))
        });
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].id, "smart-health-sda");
        assert_eq!(outcome.findings[0].check_id, "smart-health");
        assert!(outcome.findings[0].explanation.contains("TestDisk 1000"));
    }
}
