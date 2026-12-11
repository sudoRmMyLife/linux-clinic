//! Software RAID health: whether each array still has the
//! spare copy that makes a disk failure survivable.
//!
//! Software RAID (the kernel's md driver) spreads data across
//! several disks with copies or parity, so one disk can fail
//! without losing anything. When a member disk fails or drops
//! out, the array keeps running on the remaining disks with
//! that safety net gone or thinner, and nothing about the
//! machine feels different until a second disk fails and the
//! data is gone. The drive health check judges individual
//! drives; nothing judged the redundancy of the array itself,
//! so a degraded array scored clean.
//!
//! Evidence is the kernel's own array list in /proc/mdstat:
//! each array's level, its member devices (failed members are
//! marked `(F)`), and the working and total member counts
//! with a `U` or `_` per slot. The counts are the ground
//! truth. A recovery or resync line on an array whose counts
//! are whole is normal maintenance and stays quiet; on a
//! degraded array it means a rebuild is already running, and
//! the finding says so and names the progress. A RAID0 array
//! has no redundancy by design, so a whole one stays quiet:
//! striping without copies is the owner's choice, not a
//! fault. A consistency check (scrub) records blocks where
//! the members disagree in the array's mismatch count; a
//! nonzero count on a whole array means possible silent
//! corruption and scores on its own, and on a degraded array
//! it folds into the degraded finding.
//!
//! An array listed but inactive is assembled yet not running,
//! so the data on it is unavailable until it starts. An array
//! whose status line cannot be read is named as not judged
//! rather than counted clean. Report only: the repair is
//! replacing hardware and running mdadm commands the owner
//! controls, so the findings print the exact route and the
//! clinic changes nothing. Containers skip because
//! /proc/mdstat there can show the host machine's arrays.

use std::collections::HashSet;
use std::path::Path;

use clinic_core::firewall::in_container;
use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct RaidHealthCheck;

/// At most this many arrays are examined, so a machine with a
/// long array list stays fast. Arrays past the cap are named
/// as not judged rather than counted clean.
const MAX_ARRAYS: usize = 16;

/// At most this many arrays get their own finding; further
/// faulty arrays share one summary finding.
const MAX_FINDINGS: usize = 5;

struct Member {
    device: String,
    failed: bool,
}

struct ArrayInfo {
    name: String,
    active: bool,
    level: Option<String>,
    members: Vec<Member>,
    total: Option<u32>,
    working: Option<u32>,
    slots_degraded: bool,
    saw_blocks: bool,
    rebuild_percent: Option<f64>,
}

enum Fault {
    Degraded {
        array: ArrayInfo,
        mismatch: Option<u64>,
    },
    Inactive {
        array: ArrayInfo,
    },
    Mismatch {
        array: ArrayInfo,
        mismatch: u64,
    },
}

impl Fault {
    fn array(&self) -> &ArrayInfo {
        match self {
            Fault::Degraded { array, .. } => array,
            Fault::Inactive { array } => array,
            Fault::Mismatch { array, .. } => array,
        }
    }

    fn severity_rank(&self) -> u8 {
        match self {
            Fault::Degraded { .. } => 3,
            Fault::Inactive { .. } | Fault::Mismatch { .. } => 2,
        }
    }
}

impl Check for RaidHealthCheck {
    fn id(&self) -> &'static str {
        "raid-health"
    }

    fn family(&self) -> Family {
        Family::Disk
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let mdstat = sys::read_capped(Path::new("/proc/mdstat"), 1024 * 1024);
        self.run_with(mdstat.as_deref(), &read_mismatch_count, in_container())
    }
}

impl RaidHealthCheck {
    fn run_with(
        &self,
        mdstat: Option<&str>,
        mismatches: &dyn Fn(&str) -> Option<u64>,
        container: bool,
    ) -> CheckOutcome {
        if container {
            return CheckOutcome::skipped(
                "running in a container; /proc/mdstat there can show the host \
                 machine's RAID arrays, so array health was not judged",
            );
        }
        let Some(mdstat) = mdstat else {
            return CheckOutcome::skipped(
                "the software RAID list in /proc/mdstat could not be read, \
                 so RAID array health was not judged",
            );
        };

        let arrays = parse_mdstat(mdstat);
        if arrays.is_empty() {
            return CheckOutcome::skipped("no software RAID arrays found on this machine");
        }

        let mut faults: Vec<Fault> = Vec::new();
        let mut unjudged: Vec<String> = Vec::new();
        let mut judged = 0usize;
        for array in arrays.iter().take(MAX_ARRAYS) {
            match judge(array, mismatches) {
                Judgement::Fault(fault) => {
                    judged += 1;
                    faults.push(fault);
                }
                Judgement::Healthy => judged += 1,
                Judgement::Unjudged => unjudged.push(display_name(&array.name)),
            }
        }
        for array in arrays.iter().skip(MAX_ARRAYS) {
            unjudged.push(display_name(&array.name));
        }

        if faults.is_empty() {
            if unjudged.is_empty() {
                return CheckOutcome::clean();
            }
            let names = unjudged.join(", ");
            let reason = if judged == 0 {
                format!(
                    "software RAID arrays are listed ({}) but their status could \
                     not be read, so their health was not judged",
                    names
                )
            } else {
                format!(
                    "{} listed RAID array(s) could not be judged ({}), so their \
                     health was not judged",
                    unjudged.len(),
                    names
                )
            };
            return CheckOutcome::skipped(reason);
        }

        faults.sort_by(|a, b| {
            b.severity_rank()
                .cmp(&a.severity_rank())
                .then_with(|| a.array().name.cmp(&b.array().name))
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
                    "\nNot judged: these listed arrays could not be judged here, \
                     so their health was not judged: {}",
                    unjudged.join(", ")
                ));
            }
        }
        CheckOutcome::findings(findings)
    }
}

enum Judgement {
    Fault(Fault),
    Healthy,
    Unjudged,
}

/// Judge one parsed array. The member counts are the ground
/// truth: a recovery line on an array with whole counts is
/// maintenance, not damage.
fn judge(array: &ArrayInfo, mismatches: &dyn Fn(&str) -> Option<u64>) -> Judgement {
    if !array.active {
        return Judgement::Fault(Fault::Inactive {
            array: clone_array(array),
        });
    }
    let (total, working) = match (array.total, array.working) {
        (Some(total), Some(working)) => (total, working),
        _ => {
            // RAID0 and linear arrays carry no redundancy map:
            // a status line with a block count and every member
            // present is a whole array, and a missing member
            // stops the array from running at all, which the
            // inactive rule above already covers.
            if array.saw_blocks && matches!(array.level.as_deref(), Some("raid0" | "linear")) {
                return Judgement::Healthy;
            }
            return Judgement::Unjudged;
        }
    };
    let mismatch = mismatches(&array.name).filter(|n| *n > 0);
    if working < total || array.slots_degraded {
        return Judgement::Fault(Fault::Degraded {
            array: clone_array(array),
            mismatch,
        });
    }
    if let Some(mismatch) = mismatch {
        return Judgement::Fault(Fault::Mismatch {
            array: clone_array(array),
            mismatch,
        });
    }
    Judgement::Healthy
}

fn clone_array(array: &ArrayInfo) -> ArrayInfo {
    ArrayInfo {
        name: array.name.clone(),
        active: array.active,
        level: array.level.clone(),
        members: array
            .members
            .iter()
            .map(|m| Member {
                device: m.device.clone(),
                failed: m.failed,
            })
            .collect(),
        total: array.total,
        working: array.working,
        slots_degraded: array.slots_degraded,
        saw_blocks: array.saw_blocks,
        rebuild_percent: array.rebuild_percent,
    }
}

fn fault_finding(fault: &Fault, used_ids: &mut HashSet<String>) -> Finding {
    let array = fault.array();
    let name = display_name(&array.name);
    let device_path = device_path(&array.name);
    let id = unique_id(&format!("raid-health-{}", slug(&array.name)), used_ids);
    match fault {
        Fault::Degraded { mismatch, .. } => {
            let total = array.total.unwrap_or(0);
            let working = array.working.unwrap_or(0);
            let points = if mismatch.is_some() { 7.0 } else { 6.0 };
            let failed: Vec<String> = array
                .members
                .iter()
                .filter(|m| m.failed)
                .map(|m| sanitize_device(&m.device))
                .collect();
            let failed_note = if failed.is_empty() {
                String::new()
            } else {
                format!(
                    " The failed member{} {}.",
                    if failed.len() == 1 { " is" } else { "s are" },
                    failed.join(", ")
                )
            };
            let rebuild_note = match array.rebuild_percent {
                Some(percent) => format!(
                    " A rebuild is already running, about {} percent done; let it \
                     finish, and do not power the machine off mid-rebuild, because \
                     the array is at its most fragile until the rebuild completes.",
                    format_percent(percent)
                ),
                None => String::new(),
            };
            let mismatch_note = match mismatch {
                Some(count) => format!(
                    " A consistency check also found {} mismatched block{}, places \
                     where the members disagree about the data; that can mean \
                     silent corruption on one of the disks.",
                    count,
                    if *count == 1 { "" } else { "s" }
                ),
                None => String::new(),
            };
            let replace_route = if failed.is_empty() {
                format!(
                    "mark the failed member failed and remove it with \
                     `sudo mdadm --fail {path} <member device>` and \
                     `sudo mdadm --remove {path} <member device>`, fit the new \
                     disk, add it with `sudo mdadm --add {path} <new device>`, \
                     and watch the rebuild in `cat /proc/mdstat`",
                    path = device_path
                )
            } else {
                let first = &failed[0];
                format!(
                    "mark the failed member failed and remove it with \
                     `sudo mdadm --fail {path} /dev/{first}` and \
                     `sudo mdadm --remove {path} /dev/{first}`, fit the new \
                     disk, add it with `sudo mdadm --add {path} <new device>`, \
                     and watch the rebuild in `cat /proc/mdstat`",
                    path = device_path,
                    first = first
                )
            };
            let explanation = format!(
                "Array {path} is {level} built from {total} member disks, and only \
                 {working} of them {verb} working now. Software RAID keeps copies \
                 or parity across disks so one disk can fail without losing \
                 anything; with a member missing, that safety net is gone, and one \
                 more disk failure loses the data on this array.{failed_note}\
                 {rebuild_note}{mismatch_note} Back up anything important on this \
                 array first. To see the array's own report, run `cat /proc/mdstat` \
                 and `sudo mdadm --detail {path}`. Then replace the failed disk: \
                 {replace_route}. The clinic does not repair arrays itself, because \
                 the fix involves replacing hardware and the owner runs those \
                 commands.",
                path = device_path,
                level = level_phrase(array.level.as_deref()),
                total = total,
                working = working,
                verb = if working == 1 { "is" } else { "are" },
                failed_note = failed_note,
                rebuild_note = rebuild_note,
                mismatch_note = mismatch_note,
                replace_route = replace_route,
            );
            let mut reason = format!(
                "RAID array {} degraded: {} of {} members working",
                name, working, total
            );
            if let Some(count) = mismatch {
                reason.push_str(&format!(", {} mismatched blocks", count));
            }
            Finding::new(
                id,
                "raid-health",
                Family::Disk,
                format!(
                    "RAID array {} has lost a disk and its safety net with it",
                    name
                ),
                explanation,
                Severity::High,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::DiskPressure,
                points,
                reason,
            ))
        }
        Fault::Inactive { .. } => {
            let explanation = format!(
                "Array {path} is listed in /proc/mdstat but is not running: it is \
                 assembled yet stopped, or it failed to start, so the data on it is \
                 unavailable until it starts. To see why, run `cat /proc/mdstat` \
                 and `sudo mdadm --detail {path}`, and check that every member disk \
                 is present and healthy. When the members are all there, \
                 `sudo mdadm --assemble --scan` starts the arrays the machine knows \
                 about. The clinic does not repair arrays itself, because starting \
                 an array whose member disks may have failed is a judgement call \
                 for the owner, and the repair can involve replacing hardware.",
                path = device_path,
            );
            Finding::new(
                id,
                "raid-health",
                Family::Disk,
                format!("RAID array {} is assembled but not running", name),
                explanation,
                Severity::Medium,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::DiskPressure,
                3.0,
                format!("RAID array {} is not running", name),
            ))
        }
        Fault::Mismatch { mismatch, .. } => {
            let explanation = format!(
                "Array {path} is running with all {total} of its member disks, but \
                 its last consistency check found {count} mismatched block{plural}: \
                 places where the copies or parity on the members disagree about \
                 the data. That can mean silent corruption, a disk returning wrong \
                 data without reporting an error, and until the disagreement is \
                 resolved the array cannot say which copy is right. Back up \
                 anything important on this array first. Then look at the array \
                 with `cat /proc/mdstat` and `sudo mdadm --detail {path}`, check \
                 each member disk's own health with `sudo smartctl -H -A \
                 /dev/<member device>`, and run a fresh consistency check with \
                 `echo check | sudo tee /sys/block/{name}/md/sync_action`, watching \
                 the result in /proc/mdstat. If mismatches keep appearing, replace \
                 the member disk whose health data looks wrong. The clinic does \
                 not repair arrays itself, because the fix involves replacing \
                 hardware and the owner runs those commands.",
                path = device_path,
                total = array.total.unwrap_or(0),
                count = mismatch,
                plural = if *mismatch == 1 { "" } else { "s" },
                name = name,
            );
            Finding::new(
                id,
                "raid-health",
                Family::Disk,
                format!(
                    "RAID array {} has blocks that disagree between its disks",
                    name
                ),
                explanation,
                Severity::Medium,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::DiskPressure,
                3.0,
                format!("RAID array {} has {} mismatched blocks", name, mismatch),
            ))
        }
    }
}

fn overflow_finding(rest: &[Fault]) -> Finding {
    let names: Vec<String> = rest
        .iter()
        .take(10)
        .map(|f| display_name(&f.array().name))
        .collect();
    let mut listing = names.join(", ");
    if rest.len() > names.len() {
        listing.push_str(&format!(", and {} more", rest.len() - names.len()));
    }
    Finding::new(
        "raid-health-more",
        "raid-health",
        Family::Disk,
        format!("{} more RAID arrays need attention", rest.len()),
        format!(
            "Beyond the arrays above, {} more software RAID arrays are degraded, \
             stopped, or holding mismatched blocks: {}. Run `cat /proc/mdstat` \
             to see every array's state, back up anything important on them \
             first, and work through the same repair route as the findings \
             above: `sudo mdadm --detail` on each array, then replace the \
             failed member disk and watch the rebuild. The findings above \
             cover the first {}.",
            rest.len(),
            listing,
            MAX_FINDINGS
        ),
        Severity::Low,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::DiskPressure,
        1.0,
        format!("{} more RAID arrays need attention", rest.len()),
    ))
}

/// The array's mismatch count from sysfs, when readable. The
/// name reaches this from parsed text, so only names in the
/// plain device-name set may build a path.
fn read_mismatch_count(name: &str) -> Option<u64> {
    if !path_safe_name(name) {
        return None;
    }
    let text = sys::read_capped(
        Path::new(&format!("/sys/block/{}/md/mismatch_cnt", name)),
        4096,
    )?;
    text.trim().parse::<u64>().ok()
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

/// The name to show for an array. Names come from parsed
/// text, so anything outside the plain device-name set is
/// replaced with plain words.
fn display_name(name: &str) -> String {
    if path_safe_name(name) {
        name.to_string()
    } else {
        "a RAID array".to_string()
    }
}

/// The /dev path to print for an array, with the same
/// guard as the display name.
fn device_path(name: &str) -> String {
    if path_safe_name(name) {
        format!("/dev/{}", name)
    } else {
        "the array device".to_string()
    }
}

/// A member device name fit to print and to place in a
/// command: plain device-name characters only, capped in
/// length, never option-like. Anything else reads as plain
/// words instead of the raw parsed text.
fn sanitize_device(raw: &str) -> String {
    let safe = !raw.is_empty()
        && raw.len() <= 64
        && !raw.starts_with('-')
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'));
    if safe {
        raw.to_string()
    } else {
        "a member device".to_string()
    }
}

/// Plain words for an array level: "a RAID1 array", or a
/// generic phrase when the level is missing or unrecognized.
fn level_phrase(level: Option<&str>) -> String {
    match level {
        Some(level) if level.starts_with("raid") && level.len() > 4 => {
            format!("a RAID{} array", &level[4..])
        }
        Some("linear") => "a linear array".to_string(),
        Some("multipath") => "a multipath array".to_string(),
        _ => "a software RAID array".to_string(),
    }
}

/// A rebuild percentage without a trailing ".0".
fn format_percent(percent: f64) -> String {
    let text = format!("{:.1}", percent);
    text.strip_suffix(".0").unwrap_or(&text).to_string()
}

/// Finding id slug from an array name: "md0" stays "md0",
/// anything outside the id set becomes a dash.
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
        "array".to_string()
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

/// Parse /proc/mdstat into arrays. Array headers start at
/// the left margin (`md0 : active raid1 sda1[0] sdb1[1]`);
/// indented lines belong to the array above them. The
/// `Personalities` and `unused devices` lines are not
/// arrays and are passed over.
fn parse_mdstat(text: &str) -> Vec<ArrayInfo> {
    let mut arrays: Vec<ArrayInfo> = Vec::new();
    for line in text.lines() {
        if let Some(array) = parse_header(line) {
            arrays.push(array);
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with(char::is_whitespace) {
            if let Some(array) = arrays.last_mut() {
                parse_status_line(array, line);
            }
        }
    }
    arrays
}

/// An array header line, or None for any other line. The
/// name is the token before ` : `, and the words after it
/// must start with `active` or `inactive`, which is what
/// separates a header from the `Personalities` line.
fn parse_header(line: &str) -> Option<ArrayInfo> {
    if line.starts_with(char::is_whitespace) {
        return None;
    }
    let (name, rest) = line.split_once(" : ")?;
    let name = name.trim();
    if name.is_empty() || name.chars().any(char::is_whitespace) {
        return None;
    }
    let mut tokens = rest.split_whitespace().peekable();
    let state = tokens.next()?;
    let active = match state {
        "active" => true,
        "inactive" => false,
        _ => return None,
    };
    if tokens.peek() == Some(&"(auto-read-only)") {
        tokens.next();
    }
    let mut level = None;
    let mut members = Vec::new();
    for token in tokens {
        if level.is_none() && is_level_token(token) {
            level = Some(token.to_string());
            continue;
        }
        if let Some(member) = parse_member(token) {
            members.push(member);
        }
    }
    Some(ArrayInfo {
        name: name.to_string(),
        active,
        level,
        members,
        total: None,
        working: None,
        slots_degraded: false,
        saw_blocks: false,
        rebuild_percent: None,
    })
}

fn is_level_token(token: &str) -> bool {
    matches!(token, "linear" | "multipath")
        || (token.starts_with("raid")
            && token.len() > 4
            && token[4..].chars().all(|c| c.is_ascii_digit()))
}

/// A member token such as `sda1[0]`, `sdb1[1](F)`, or
/// `sdf1[3](S)`. The device name sits before the bracket;
/// a parenthesized flag after it marks failed (`F`) and
/// spare (`S`) members.
fn parse_member(token: &str) -> Option<Member> {
    let (device, rest) = token.split_once('[')?;
    if device.is_empty() {
        return None;
    }
    let (_, flags) = rest.split_once(']')?;
    let failed = flags
        .strip_prefix('(')
        .and_then(|f| f.strip_suffix(')'))
        .is_some_and(|f| f.contains('F'));
    Some(Member {
        device: device.to_string(),
        failed,
    })
}

/// Read one indented line under an array header: the status
/// line with the member counts (`[2/2] [UU]`), and the
/// progress lines for a running rebuild.
fn parse_status_line(array: &mut ArrayInfo, line: &str) {
    if line.contains("blocks") {
        array.saw_blocks = true;
    }
    for group in bracket_groups(line) {
        if let Some((total, working)) = parse_counts(&group) {
            array.total = Some(total);
            array.working = Some(working);
        } else if !group.is_empty() && group.chars().all(|c| c == 'U' || c == '_') {
            if group.contains('_') {
                array.slots_degraded = true;
            }
            if array.total.is_none() {
                array.total = Some(group.len() as u32);
                array.working = Some(group.chars().filter(|c| *c == 'U').count() as u32);
            }
        }
    }
    if array.rebuild_percent.is_none() && (line.contains("recovery =") || line.contains("resync ="))
    {
        array.rebuild_percent = parse_percent(line);
    }
}

/// Every `[...]` group in a line, in order.
fn bracket_groups(line: &str) -> Vec<String> {
    let mut groups = Vec::new();
    let mut rest = line;
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        let Some(close) = after.find(']') else {
            break;
        };
        groups.push(after[..close].to_string());
        rest = &after[close + 1..];
    }
    groups
}

/// A `[total/working]` counts group.
fn parse_counts(group: &str) -> Option<(u32, u32)> {
    let (total, working) = group.split_once('/')?;
    Some((total.parse().ok()?, working.parse().ok()?))
}

/// The percent in a progress line such as
/// `recovery = 12.3% (123/456) finish=...`. The percent
/// follows the rebuild word, not the first `=` on the line:
/// the progress bar itself (`[==>...]`) carries one too.
fn parse_percent(line: &str) -> Option<f64> {
    let word = ["recovery =", "resync ="]
        .iter()
        .find_map(|word| line.find(word))?;
    let after = &line[word..];
    let (_, after) = after.split_once('=')?;
    let token = after.split_whitespace().next()?;
    token.strip_suffix('%')?.parse::<f64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn mdstat(body: &str) -> String {
        format!(
            "Personalities : [raid1] [raid6] [raid5] [raid4] [raid0]\n\
             {}\n\
             unused devices: <none>\n",
            body
        )
    }

    fn run(
        mdstat: Option<&str>,
        mismatches: &HashMap<String, u64>,
        container: bool,
    ) -> CheckOutcome {
        RaidHealthCheck.run_with(mdstat, &|name| mismatches.get(name).copied(), container)
    }

    fn no_mismatches() -> HashMap<String, u64> {
        HashMap::new()
    }

    const HEALTHY_RAID1: &str = "md0 : active raid1 sda1[0] sdb1[1]\n      \
        976630464 blocks super 1.2 [2/2] [UU]\n";

    #[test]
    fn healthy_raid1_is_clean() {
        let outcome = run(Some(&mdstat(HEALTHY_RAID1)), &no_mismatches(), false);
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.is_none());
    }

    #[test]
    fn degraded_raid1_scores_high_and_names_the_failed_disk() {
        let text = mdstat(
            "md0 : active raid1 sda1[0] sdb1[1](F)\n      \
             976630464 blocks super 1.2 [2/1] [U_]\n",
        );
        let outcome = run(Some(&text), &no_mismatches(), false);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.id, "raid-health-md0");
        assert_eq!(f.check_id, "raid-health");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.deduction.as_ref().unwrap().points, 6.0);
        assert_eq!(
            f.deduction.as_ref().unwrap().category,
            ScoreCategory::DiskPressure
        );
        assert!(f.fix.is_none(), "report only: no fix plan");
        assert!(
            f.explanation.contains("safety net is gone"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("The failed member is sdb1"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("sudo mdadm --detail /dev/md0"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation
                .contains("sudo mdadm --fail /dev/md0 /dev/sdb1"),
            "{}",
            f.explanation
        );
        assert!(f.explanation.contains("Back up"), "{}", f.explanation);
        assert!(
            f.explanation.contains("does not repair arrays itself"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn degraded_raid5_with_recovery_names_the_progress() {
        let text = mdstat(
            "md1 : active raid5 sdc1[0] sdd1[1] sde1[2](F) sdf1[3](S)\n      \
             1953262080 blocks super 1.2 level 5, 512k chunk, algorithm 2 [3/2] [UU_]\n      \
             [==>..................]  recovery = 42.5% (1000/2353) finish=31.2min speed=51234K/sec\n",
        );
        let outcome = run(Some(&text), &no_mismatches(), false);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.deduction.as_ref().unwrap().points, 6.0);
        assert!(f.explanation.contains("a RAID5 array"), "{}", f.explanation);
        assert!(
            f.explanation.contains("only 2 of them are working"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("about 42.5 percent done"),
            "{}",
            f.explanation
        );
        assert!(f.explanation.contains("let it finish"), "{}", f.explanation);
        assert!(
            f.explanation.contains("do not power the machine off"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn inactive_array_scores_medium() {
        let text =
            mdstat("md0 : inactive sda1[0](S) sdb1[1](S)\n      976630464 blocks super 1.2\n");
        let outcome = run(Some(&text), &no_mismatches(), false);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.deduction.as_ref().unwrap().points, 3.0);
        assert!(f.title.contains("not running"), "{}", f.title);
        assert!(
            f.explanation.contains("sudo mdadm --assemble --scan"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("sudo mdadm --detail /dev/md0"),
            "{}",
            f.explanation
        );
        assert!(f.fix.is_none());
    }

    #[test]
    fn mismatch_on_a_healthy_array_scores_medium() {
        let mut mismatches = HashMap::new();
        mismatches.insert("md0".to_string(), 128);
        let outcome = run(Some(&mdstat(HEALTHY_RAID1)), &mismatches, false);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.deduction.as_ref().unwrap().points, 3.0);
        assert!(
            f.explanation.contains("128 mismatched blocks"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("silent corruption"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn mismatch_folds_into_a_degraded_finding_with_one_more_point() {
        let text = mdstat(
            "md0 : active raid1 sda1[0] sdb1[1](F)\n      \
             976630464 blocks super 1.2 [2/1] [U_]\n",
        );
        let mut mismatches = HashMap::new();
        mismatches.insert("md0".to_string(), 7);
        let outcome = run(Some(&text), &mismatches, false);
        assert_eq!(outcome.findings.len(), 1, "one finding, not two");
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.deduction.as_ref().unwrap().points, 7.0);
        assert!(
            f.explanation.contains("7 mismatched blocks"),
            "{}",
            f.explanation
        );
        assert!(
            f.deduction
                .as_ref()
                .unwrap()
                .reason
                .contains("mismatched blocks"),
            "{}",
            f.deduction.as_ref().unwrap().reason
        );
    }

    #[test]
    fn raid0_without_redundancy_stays_quiet() {
        let text = mdstat(
            "md0 : active raid0 sda1[0] sdb1[1]\n      \
             1953262080 blocks super 1.2 512k chunks\n",
        );
        let outcome = run(Some(&text), &no_mismatches(), false);
        assert!(outcome.findings.is_empty());
        assert!(
            outcome.skipped.is_none(),
            "a whole raid0 array is clean, not skipped"
        );
    }

    #[test]
    fn resync_and_recovery_on_a_whole_array_stay_quiet() {
        let resync = mdstat(&format!(
            "{}      [==>..................]  resync = 10.0% (1/10) finish=5min speed=1K/sec\n",
            HEALTHY_RAID1
        ));
        let outcome = run(Some(&resync), &no_mismatches(), false);
        assert!(outcome.findings.is_empty() && outcome.skipped.is_none());

        let recovery = mdstat(&format!(
            "{}      [==>..................]  recovery = 10.0% (1/10) finish=5min speed=1K/sec\n",
            HEALTHY_RAID1
        ));
        let outcome = run(Some(&recovery), &no_mismatches(), false);
        assert!(
            outcome.findings.is_empty() && outcome.skipped.is_none(),
            "the counts are the ground truth"
        );

        let check = mdstat(&format!(
            "{}      [==>..................]  check = 10.0% (1/10) finish=5min speed=1K/sec\n",
            HEALTHY_RAID1
        ));
        let outcome = run(Some(&check), &no_mismatches(), false);
        assert!(outcome.findings.is_empty() && outcome.skipped.is_none());
    }

    #[test]
    fn no_arrays_skips() {
        let outcome = run(Some(&mdstat("")), &no_mismatches(), false);
        assert!(outcome.findings.is_empty());
        assert_eq!(
            outcome.skipped.as_deref(),
            Some("no software RAID arrays found on this machine")
        );
    }

    #[test]
    fn unreadable_mdstat_skips() {
        let outcome = run(None, &no_mismatches(), false);
        assert!(outcome.findings.is_empty());
        let reason = outcome.skipped.expect("skipped");
        assert!(reason.contains("/proc/mdstat"), "{}", reason);
    }

    #[test]
    fn containers_skip_with_the_reason_named() {
        let outcome = run(Some(&mdstat(HEALTHY_RAID1)), &no_mismatches(), true);
        assert!(outcome.findings.is_empty());
        let reason = outcome.skipped.expect("skipped");
        assert!(reason.contains("container"), "{}", reason);
        assert!(reason.contains("host"), "{}", reason);
    }

    #[test]
    fn unjudged_array_skips_instead_of_claiming_clean() {
        let garbled = mdstat("md0 : active raid1 sda1[0] sdb1[1]\n      status unreadable here\n");
        let outcome = run(Some(&garbled), &no_mismatches(), false);
        assert!(outcome.findings.is_empty());
        let reason = outcome.skipped.expect("skipped, never clean");
        assert!(reason.contains("md0"), "{}", reason);
        assert!(reason.contains("not judged"), "{}", reason);

        let mixed = mdstat(&format!(
            "{}\nmd3 : active raid1 sdc1[0] sdd1[1]\n      status unreadable here\n",
            HEALTHY_RAID1
        ));
        let outcome = run(Some(&mixed), &no_mismatches(), false);
        assert!(outcome.findings.is_empty());
        let reason = outcome.skipped.expect("skipped beside a healthy array");
        assert!(reason.contains("md3"), "{}", reason);
    }

    #[test]
    fn unjudged_arrays_are_named_beside_a_finding() {
        let text = mdstat(
            "md0 : active raid1 sda1[0] sdb1[1](F)\n      \
             976630464 blocks super 1.2 [2/1] [U_]\n\n\
             md3 : active raid1 sdc1[0] sdd1[1]\n      status unreadable here\n",
        );
        let outcome = run(Some(&text), &no_mismatches(), false);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert!(f.explanation.contains("Not judged:"), "{}", f.explanation);
        assert!(f.explanation.contains("md3"), "{}", f.explanation);
    }

    #[test]
    fn findings_cap_at_five_with_a_summary() {
        let mut body = String::new();
        for n in 0..7 {
            body.push_str(&format!(
                "md{n} : active raid1 sd{n}a[0] sd{n}b[1](F)\n      \
                 976630464 blocks super 1.2 [2/1] [U_]\n\n",
                n = n
            ));
        }
        let outcome = run(Some(&mdstat(&body)), &no_mismatches(), false);
        assert_eq!(outcome.findings.len(), MAX_FINDINGS + 1);
        let summary = outcome.findings.last().unwrap();
        assert_eq!(summary.id, "raid-health-more");
        assert_eq!(summary.severity, Severity::Low);
        assert_eq!(summary.deduction.as_ref().unwrap().points, 1.0);
        assert!(summary.title.contains("2 more"), "{}", summary.title);
        assert!(
            summary.explanation.contains("md5"),
            "{}",
            summary.explanation
        );
        assert!(
            summary.explanation.contains("md6"),
            "{}",
            summary.explanation
        );
    }

    #[test]
    fn hostile_device_names_are_not_printed_raw() {
        let text = mdstat(
            "md0 : active raid1 sda1[0] sd<b>1[1](F)\n      \
             976630464 blocks super 1.2 [2/1] [U_]\n",
        );
        let outcome = run(Some(&text), &no_mismatches(), false);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert!(
            f.explanation.contains("a member device"),
            "{}",
            f.explanation
        );
        assert!(!f.explanation.contains("sd<b>1"), "{}", f.explanation);

        assert_eq!(sanitize_device("sdb1"), "sdb1");
        assert_eq!(sanitize_device("nvme0n1p1"), "nvme0n1p1");
        assert_eq!(sanitize_device("-rf"), "a member device");
        assert_eq!(sanitize_device(""), "a member device");
        assert_eq!(sanitize_device(&"a".repeat(100)), "a member device");
    }

    #[test]
    fn auto_read_only_headers_parse() {
        let text = mdstat(
            "md127 : active (auto-read-only) raid1 sda1[0] sdb1[1](F)\n      \
             976630464 blocks super 1.2 [2/1] [U_]\n",
        );
        let outcome = run(Some(&text), &no_mismatches(), false);
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].id, "raid-health-md127");
        assert_eq!(outcome.findings[0].severity, Severity::High);
    }

    #[test]
    fn zero_mismatch_count_is_quiet() {
        let mut mismatches = HashMap::new();
        mismatches.insert("md0".to_string(), 0);
        let outcome = run(Some(&mdstat(HEALTHY_RAID1)), &mismatches, false);
        assert!(outcome.findings.is_empty() && outcome.skipped.is_none());
    }
}
