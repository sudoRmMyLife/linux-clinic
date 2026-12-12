//! `clinic logs`: a digest of recent system errors, grouped and explained.
//!
//! Raw logs are hard to read: the same error repeats hundreds of times and
//! the useful line hides in noise. This module reads recent errors, groups
//! repeats of the same message together, and adds a plain-language hint
//! plus a suggested next command for each group. Suggested commands are
//! only ever printed, never run.
//!
//! Sources, in order:
//! 1. The systemd journal (`journalctl -p err -o json`), bounded by a line
//!    cap and a time window.
//! 2. Plain log files (`/var/log/syslog`, `/var/log/messages`,
//!    `/var/log/auth.log`, `/var/log/kern.log`), tail-read with a byte cap
//!    and filtered to error-like lines.
//! 3. The kernel ring buffer (`dmesg`), when readable.
//!
//! When none of these are available (common in containers), the digest
//! says so plainly and explains what would make logs readable. Nothing
//! here makes network calls or changes the system. The digest also
//! carries the log rotation summary beside the errors, because
//! unrotated logs are where errors pile up; the logrotate check
//! scores the same summary.

use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::logrotate::LogrotateSummary;
use crate::sys;

const MAX_JOURNAL_LINES: usize = 10_000;
const LOG_FILE_TAIL_BYTES: u64 = 512 * 1024;
const LOG_FILES: [&str; 4] = [
    "/var/log/syslog",
    "/var/log/messages",
    "/var/log/auth.log",
    "/var/log/kern.log",
];

#[derive(Debug, Clone)]
pub struct LogOptions {
    /// Time window passed to `journalctl --since`. Journal source only.
    pub since: String,
    /// Maximum journal entries to scan.
    pub lines: usize,
    /// Maximum groups to show.
    pub limit: usize,
    /// Restrict to one systemd unit or syslog identifier.
    pub unit: Option<String>,
}

impl Default for LogOptions {
    fn default() -> Self {
        LogOptions {
            since: "24 hours ago".to_string(),
            lines: 2000,
            limit: 12,
            unit: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogSource {
    Journal,
    LogFiles,
    KernelLog,
    None,
}

impl LogSource {
    pub fn label(&self) -> &'static str {
        match self {
            LogSource::Journal => "systemd journal",
            LogSource::LogFiles => "log files in /var/log",
            LogSource::KernelLog => "kernel log (dmesg)",
            LogSource::None => "no readable log source",
        }
    }
}

/// One error entry, from any source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp_unix: Option<u64>,
    pub timestamp_text: String,
    pub unit: String,
    /// Syslog priority: 0 emergency, 1 alert, 2 critical, 3 error,
    /// 4 warning, and so on.
    pub priority: u8,
    pub message: String,
}

/// A set of entries that say the same thing, with a hint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogGroup {
    pub unit: String,
    /// The message with numbers and ids blanked out, so repeats group.
    pub signature: String,
    pub count: usize,
    pub worst_priority: u8,
    /// When the first entry in the group was seen, as display text.
    /// The text shape follows the source (journal entries use
    /// RFC 3339 UTC, classic log files keep their own date text,
    /// kernel lines say "boot +Ns"), so scripts should use
    /// `first_seen_unix` for arithmetic.
    pub first_seen: String,
    /// When the last entry in the group was seen, as display text.
    pub last_seen: String,
    /// Unix seconds of the first entry, when the source carries a
    /// real timestamp. Null for log-file and kernel sources.
    #[serde(default)]
    pub first_seen_unix: Option<u64>,
    /// Unix seconds of the last entry, when the source carries a
    /// real timestamp. Null for log-file and kernel sources.
    #[serde(default)]
    pub last_seen_unix: Option<u64>,
    /// One real example line, unmodified.
    pub sample: String,
    pub hint: String,
    /// A command the user can run to dig deeper. Printed, never run.
    pub suggested_command: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogDigest {
    /// JSON schema version for scripts and CI. Bumped only when a
    /// change breaks existing consumers; see docs/JSON.md.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub generated_at: String,
    pub source: LogSource,
    pub source_detail: String,
    pub window: String,
    /// Entries scanned before grouping.
    pub scanned: usize,
    /// Error entries kept after filtering.
    pub total_errors: usize,
    pub groups: Vec<LogGroup>,
    /// Groups beyond the display limit.
    pub hidden_groups: usize,
    pub busiest_unit: Option<BusiestUnit>,
    /// Whether the log rotation rules name paths that
    /// exist. Additive in schema version 1: reports
    /// written before this section existed load with
    /// the not-collected summary.
    #[serde(default)]
    pub logrotate: LogrotateSummary,
    pub notes: Vec<String>,
    pub unavailable: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BusiestUnit {
    pub unit: String,
    pub count: usize,
}

fn default_schema_version() -> u32 {
    1
}

pub fn priority_label(priority: u8) -> &'static str {
    match priority {
        0 => "emergency",
        1 => "alert",
        2 => "critical",
        3 => "error",
        4 => "warning",
        5 => "notice",
        6 => "info",
        _ => "debug",
    }
}

/// Collect the digest from the real system.
pub fn collect_logs(options: &LogOptions) -> LogDigest {
    let mut digest = collect_digest(options);
    digest.logrotate = crate::logrotate::collect_logrotate();
    digest
}

fn collect_digest(options: &LogOptions) -> LogDigest {
    let mut unavailable: Vec<String> = Vec::new();

    if let Some((entries, detail)) = read_journal(options) {
        let window = match &options.unit {
            Some(u) => format!("unit {}, since {}", u, options.since),
            None => format!("since {}", options.since),
        };
        return build_digest(entries, LogSource::Journal, detail, window, options.limit);
    }
    unavailable.push(
        "The systemd journal could not be read (journalctl missing, no journal files, or no permission). Trying plain log files instead."
            .to_string(),
    );

    if let Some((entries, detail)) = read_log_files(options) {
        let window = match &options.unit {
            Some(u) => format!("unit {}, most recent lines", u),
            None => "most recent lines".to_string(),
        };
        let mut digest = build_digest(entries, LogSource::LogFiles, detail, window, options.limit);
        digest.unavailable = unavailable;
        return digest;
    }
    unavailable.push(
        "No readable log files were found in /var/log. Trying the kernel log instead.".to_string(),
    );

    if let Some((entries, detail)) = read_kernel_log(options) {
        let mut digest = build_digest(
            entries,
            LogSource::KernelLog,
            detail,
            "kernel ring buffer".to_string(),
            options.limit,
        );
        digest.unavailable = unavailable;
        return digest;
    }
    unavailable.push(
        "The kernel log (dmesg) could not be read either. On many systems it needs root: `sudo dmesg` shows it directly."
            .to_string(),
    );

    let now = sys::now_unix();
    LogDigest {
        schema_version: default_schema_version(),
        generated_at_unix: now,
        generated_at: sys::format_datetime_z(now),
        source: LogSource::None,
        source_detail: "No log source was readable on this system.".to_string(),
        window: format!("since {}", options.since),
        scanned: 0,
        total_errors: 0,
        groups: Vec::new(),
        hidden_groups: 0,
        busiest_unit: None,
        logrotate: LogrotateSummary::default(),
        notes: vec![
            "No logs could be read, so there is nothing to digest. This is common in containers, which usually send logs to the container runtime instead of keeping them inside. On a regular install, `journalctl -p err` or the files in /var/log hold this information; some need sudo to read."
                .to_string(),
        ],
        unavailable,
    }
}

/// Build a digest from already-collected entries. Pure apart from the
/// timestamp, and the unit filter is applied by the readers.
pub fn build_digest(
    entries: Vec<LogEntry>,
    source: LogSource,
    source_detail: String,
    window: String,
    limit: usize,
) -> LogDigest {
    let scanned = entries.len();
    let (groups, hidden_groups) = group_entries(&entries, limit.clamp(1, 100));
    let busiest_unit = busiest_unit(&entries);
    let notes = digest_notes(&entries, &groups, hidden_groups);
    let now = sys::now_unix();
    LogDigest {
        schema_version: default_schema_version(),
        generated_at_unix: now,
        generated_at: sys::format_datetime_z(now),
        source,
        source_detail,
        window,
        scanned,
        total_errors: scanned,
        groups,
        hidden_groups,
        busiest_unit,
        logrotate: LogrotateSummary::default(),
        notes,
        unavailable: Vec::new(),
    }
}

fn busiest_unit(entries: &[LogEntry]) -> Option<BusiestUnit> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for e in entries {
        *counts.entry(e.unit.as_str()).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .max_by_key(|(_, c)| *c)
        .map(|(unit, count)| BusiestUnit {
            unit: unit.to_string(),
            count,
        })
}

fn digest_notes(entries: &[LogEntry], groups: &[LogGroup], hidden_groups: usize) -> Vec<String> {
    let mut notes = Vec::new();
    if entries.is_empty() {
        notes.push(
            "No errors were found in this window. Routine messages and warnings are not shown here, so an empty digest is a good sign. Widen the window with --since if you are hunting for something older."
                .to_string(),
        );
        return notes;
    }
    if let Some(top) = groups.iter().max_by_key(|g| g.count) {
        let share = top.count as f64 / entries.len() as f64 * 100.0;
        if share >= 60.0 && entries.len() >= 10 {
            notes.push(format!(
                "Most of this is one repeated message from {} ({} of {} entries). Repeated identical errors usually have a single cause, so start with that group.",
                top.unit,
                top.count,
                entries.len()
            ));
        }
    }
    let distinct = groups.len() + hidden_groups;
    if distinct > 1 {
        notes.push(format!(
            "{} error entries group into {} distinct issue(s). Groups are ordered by severity first, then by how often they repeat.",
            entries.len(),
            distinct
        ));
    }
    if entries.iter().any(|e| e.priority <= 2) {
        notes.push(
            "A few entries are marked critical by the system itself. They appear in the groups with the lowest priority numbers; the hint under each group says what to check first."
                .to_string(),
        );
    }
    if hidden_groups > 0 {
        notes.push(format!(
            "{} quieter group(s) are not shown. Raise --limit to see them.",
            hidden_groups
        ));
    }
    notes
}

// ---- grouping -------------------------------------------------------------

/// Group entries by unit and normalized message. Returns the groups to
/// show (severity, then frequency, then recency) and how many were hidden.
pub fn group_entries(entries: &[LogEntry], limit: usize) -> (Vec<LogGroup>, usize) {
    struct Acc {
        unit: String,
        signature: String,
        count: usize,
        worst_priority: u8,
        first: LogEntry,
        last: LogEntry,
    }
    let mut map: HashMap<(String, String), Acc> = HashMap::new();
    for entry in entries {
        let signature = normalize_message(&entry.message);
        let key = (entry.unit.clone(), signature.clone());
        match map.get_mut(&key) {
            Some(acc) => {
                acc.count += 1;
                acc.worst_priority = acc.worst_priority.min(entry.priority);
                if entry.timestamp_unix >= acc.last.timestamp_unix {
                    acc.last = entry.clone();
                }
                if entry.timestamp_unix < acc.first.timestamp_unix {
                    acc.first = entry.clone();
                }
            }
            None => {
                map.insert(
                    key,
                    Acc {
                        unit: entry.unit.clone(),
                        signature,
                        count: 1,
                        worst_priority: entry.priority,
                        first: entry.clone(),
                        last: entry.clone(),
                    },
                );
            }
        }
    }
    let mut groups: Vec<LogGroup> = map
        .into_values()
        .map(|acc| {
            let (hint, suggested_command) =
                hint_for(&acc.unit, &acc.last.message, acc.worst_priority);
            LogGroup {
                unit: acc.unit,
                signature: acc.signature,
                count: acc.count,
                worst_priority: acc.worst_priority,
                first_seen: acc.first.timestamp_text.clone(),
                last_seen: acc.last.timestamp_text.clone(),
                first_seen_unix: acc.first.timestamp_unix,
                last_seen_unix: acc.last.timestamp_unix,
                sample: acc.last.message.clone(),
                hint,
                suggested_command,
            }
        })
        .collect();
    groups.sort_by(|a, b| {
        a.worst_priority
            .cmp(&b.worst_priority)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| b.last_seen.cmp(&a.last_seen))
    });
    let hidden = groups.len().saturating_sub(limit);
    groups.truncate(limit);
    (groups, hidden)
}

/// Blank out the parts of a message that change between repeats (numbers,
/// hex ids, addresses, login usernames) so identical problems group
/// together. "Failed password for root" and "for admin" are the same
/// issue knocking on the same door.
pub fn normalize_message(message: &str) -> String {
    let message = &blank_login_username(message);
    let mut out = String::new();
    let mut chars = message.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '0' && matches!(chars.peek(), Some('x') | Some('X')) {
            chars.next();
            while matches!(chars.peek(), Some(h) if h.is_ascii_hexdigit()) {
                chars.next();
            }
            out.push_str("0x#");
        } else if c.is_ascii_digit() {
            while matches!(chars.peek(), Some(d) if d.is_ascii_digit()) {
                chars.next();
            }
            out.push('#');
        } else if c.is_whitespace() {
            if !out.ends_with(' ') && !out.is_empty() {
                out.push(' ');
            }
        } else {
            out.push(c);
        }
    }
    let trimmed = out.trim();
    if trimmed.chars().count() > 140 {
        let cut: String = trimmed.chars().take(137).collect();
        format!("{}...", cut)
    } else {
        trimmed.to_string()
    }
}

/// Replace the username in login-failure messages with "#", so attempts
/// against different accounts group as one issue.
fn blank_login_username(message: &str) -> String {
    for marker in [
        "Failed password for ",
        "Invalid user ",
        "authentication failure for ",
    ] {
        if let Some(pos) = message.find(marker) {
            let start = pos + marker.len();
            let rest = &message[start..];
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            if end > 0 {
                return format!("{}#{}", &message[..start], &rest[end..]);
            }
        }
    }
    message.to_string()
}

/// A plain-language hint and an optional command to dig deeper. The
/// command is text for the user; the clinic never runs it.
pub fn hint_for(unit: &str, message: &str, _priority: u8) -> (String, Option<String>) {
    let m = message.to_lowercase();
    let u = unit.to_lowercase();
    let unit_cmd = |verb: &str| -> Option<String> {
        if unit.is_empty() || unit == "kernel" {
            None
        } else {
            Some(format!("{} {}", verb, unit))
        }
    };

    if m.contains("no space left") {
        return (
            "A disk or filesystem filled up while something was writing. `clinic check` shows what is using space and offers safe cleanups.".to_string(),
            Some("clinic check".to_string()),
        );
    }
    if m.contains("out of memory") || m.contains("oom") || m.contains("killed process") {
        return (
            "The kernel ran out of memory and closed a program to protect the system. `clinic vitals` shows current memory pressure and the largest programs.".to_string(),
            Some("clinic vitals".to_string()),
        );
    }
    if m.contains("i/o error")
        || m.contains("input/output error")
        || m.contains("ext4-fs error")
        || m.contains("xfs") && m.contains("error")
        || m.contains("ata") && m.contains("error")
        || m.contains("buffer i/o")
    {
        return (
            "Storage reported a read or write problem. It can be a loose cable, a failing disk, or a filesystem issue, and it is worth checking soon rather than later. List disks first, then ask the disk for its own health report.".to_string(),
            Some("lsblk".to_string()),
        );
    }
    if m.contains("segfault") || m.contains("core dump") || m.contains("dumped core") {
        return (
            "A program crashed. The system usually keeps a core dump with details; the command below lists recent crashes and their backtraces.".to_string(),
            Some("coredumpctl list".to_string()),
        );
    }
    if m.contains("start request repeated too quickly") || m.contains("restart counter") {
        return (
            "A service is crashing and being restarted in a loop. Its status shows the last error and how often it has restarted.".to_string(),
            unit_cmd("systemctl status"),
        );
    }
    if m.contains("failed to start")
        || m.contains("failed with result")
        || m.contains("main process exited")
    {
        return (
            "A service failed to start or exited with an error. Its status page shows the exit code and the last log lines, which usually name the cause (a missing file, a bad config value, a busy port).".to_string(),
            unit_cmd("systemctl status"),
        );
    }
    if m.contains("authentication failure")
        || m.contains("failed password")
        || m.contains("invalid user")
        || m.contains("authentication failed")
    {
        return (
            "A login attempt was refused. A handful is normal background noise on any machine reachable over SSH; a steady stream from one address is worth a firewall rule or fail2ban. Check how frequent they are before worrying.".to_string(),
            if u.contains("ssh") {
                Some(format!("sudo journalctl -u {} -n 50", unit))
            } else {
                None
            },
        );
    }
    if m.contains("permission denied") || m.contains("operation not permitted") {
        return (
            "Something tried to read or write a file it is not allowed to touch. Common causes are changed ownership, a service running as the wrong user, or a security module (AppArmor or SELinux) saying no. The unit journal around this line usually names the path.".to_string(),
            unit_cmd("journalctl -u"),
        );
    }
    if m.contains("connection refused") {
        return (
            "A program tried to reach a service that is not listening. Either the service is stopped, it moved to another port, or it only listens on a different address. `clinic net` shows what is actually listening.".to_string(),
            Some("clinic net".to_string()),
        );
    }
    if m.contains("name resolution") || m.contains("name or service not known") || m.contains("dns")
    {
        return (
            "A hostname could not be looked up. That points at DNS settings or a dropped network connection rather than the program itself. Check the resolver state and whether the network is up.".to_string(),
            Some("resolvectl status".to_string()),
        );
    }
    if m.contains("timed out") || m.contains("timeout") {
        return (
            "Something waited too long for a reply. It can be a busy service, a slow network, or a service that is up but stuck. The unit status shows whether it is running and what it last said.".to_string(),
            unit_cmd("systemctl status"),
        );
    }
    if m.contains("acpi") || m.contains("firmware") || m.contains("microcode") {
        return (
            "Firmware and ACPI messages like this are common and usually harmless; they describe quirks in the machine's firmware tables rather than a problem you caused. They matter mainly when something specific (sleep, fans, a device) misbehaves.".to_string(),
            None,
        );
    }
    if m.contains("temperature") || m.contains("thermal") || m.contains("throttl") {
        return (
            "Heat is involved: the machine is warm enough to slow itself down or complain. `clinic vitals` shows current temperatures and what is using the processor.".to_string(),
            Some("clinic vitals".to_string()),
        );
    }
    if m.contains("usb") && (m.contains("error") || m.contains("disconnect") || m.contains("reset"))
    {
        return (
            "A USB device had trouble, often a cable, port, or power issue. Trying another port or cable is the cheapest test; the kernel log shows whether it keeps happening.".to_string(),
            Some("sudo dmesg | tail -n 50".to_string()),
        );
    }
    if u == "kernel" {
        return (
            "A kernel message. The surrounding lines in the kernel log give context; look for what happened just before this one.".to_string(),
            Some("sudo dmesg | tail -n 50".to_string()),
        );
    }
    (
        "No specific pattern matched this one. The unit's own recent journal lines around this message are the best next step; they usually show what it was doing when it complained.".to_string(),
        unit_cmd("journalctl -u"),
    )
}

// ---- journal source -------------------------------------------------------

fn read_journal(options: &LogOptions) -> Option<(Vec<LogEntry>, String)> {
    let lines = options.lines.clamp(1, MAX_JOURNAL_LINES).to_string();
    let mut args: Vec<&str> = vec![
        "--no-pager",
        "-p",
        "err",
        "--since",
        &options.since,
        "-n",
        &lines,
        "-o",
        "json",
    ];
    if let Some(unit) = &options.unit {
        args.push("-u");
        args.push(unit);
    }
    let out = sys::run_capture("journalctl", &args)?;
    if !out.success {
        return None;
    }
    let entries = parse_journal_json(&out.stdout);
    // journalctl can succeed with no journal behind it (containers). Only
    // claim the journal source when entries exist or journal files do.
    let journal_present =
        Path::new("/var/log/journal").is_dir() || Path::new("/run/log/journal").is_dir();
    if entries.is_empty() && !journal_present {
        return None;
    }
    Some((
        entries,
        "Read with journalctl (priority err and above).".to_string(),
    ))
}

/// Parse `journalctl -o json` output: one JSON object per line.
pub fn parse_journal_json(text: &str) -> Vec<LogEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || !line.starts_with('{') {
            continue;
        }
        let value: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if let Some(entry) = journal_entry(&value) {
            entries.push(entry);
        }
        if entries.len() >= MAX_JOURNAL_LINES {
            break;
        }
    }
    entries
}

fn journal_entry(value: &serde_json::Value) -> Option<LogEntry> {
    let message = match value.get("MESSAGE") {
        Some(serde_json::Value::String(s)) => s.clone(),
        // Non-UTF8 messages arrive as byte arrays.
        Some(serde_json::Value::Array(bytes)) => {
            let raw: Vec<u8> = bytes
                .iter()
                .filter_map(|b| b.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            String::from_utf8_lossy(&raw).into_owned()
        }
        _ => return None,
    };
    let timestamp_unix = value
        .get("__REALTIME_TIMESTAMP")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u64>().ok())
        .map(|micros| micros / 1_000_000);
    let timestamp_text = timestamp_unix
        .map(sys::format_datetime_z)
        .unwrap_or_else(|| "unknown time".to_string());
    let unit = value
        .get("_SYSTEMD_UNIT")
        .and_then(|v| v.as_str())
        .or_else(|| value.get("SYSLOG_IDENTIFIER").and_then(|v| v.as_str()))
        .or_else(|| value.get("_COMM").and_then(|v| v.as_str()))
        .unwrap_or("system")
        .to_string();
    let priority = value
        .get("PRIORITY")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(3);
    Some(LogEntry {
        timestamp_unix,
        timestamp_text,
        unit,
        priority,
        message: message.trim().to_string(),
    })
}

// ---- log file source ------------------------------------------------------

fn read_log_files(options: &LogOptions) -> Option<(Vec<LogEntry>, String)> {
    let mut entries: Vec<LogEntry> = Vec::new();
    let mut used: Vec<&str> = Vec::new();
    for path in LOG_FILES {
        if let Some(text) = sys::read_tail_capped(Path::new(path), LOG_FILE_TAIL_BYTES) {
            let parsed = parse_log_text(&text);
            if !parsed.is_empty() {
                used.push(path);
                entries.extend(parsed);
            }
        }
    }
    if used.is_empty() {
        return None;
    }
    if let Some(unit) = &options.unit {
        entries.retain(|e| e.unit == *unit || e.unit.starts_with(unit.as_str()));
    }
    entries.sort_by_key(|e| e.timestamp_unix);
    let cap = options.lines.clamp(1, MAX_JOURNAL_LINES);
    if entries.len() > cap {
        entries = entries.split_off(entries.len() - cap);
    }
    Some((
        entries,
        format!("Read from {} (error-like lines only).", used.join(", ")),
    ))
}

/// Parse syslog-style text and keep error-like lines.
pub fn parse_log_text(text: &str) -> Vec<LogEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        if let Some(entry) = parse_log_line(line) {
            if is_error_like(&entry.message) {
                entries.push(entry);
            }
        }
    }
    entries
}

const ERROR_WORDS: [&str; 16] = [
    "error",
    "failed",
    "failure",
    "critical",
    "fatal",
    "emerg",
    "alert",
    "denied",
    "segfault",
    "core dump",
    "panic",
    "out of memory",
    "killed process",
    "no space left",
    "i/o error",
    "timed out",
];

fn is_error_like(message: &str) -> bool {
    let m = message.to_lowercase();
    ERROR_WORDS.iter().any(|w| m.contains(w))
}

/// The remainder of `line` after its first `n` whitespace-separated tokens.
fn skip_tokens(line: &str, n: usize) -> Option<&str> {
    let mut rest = line.trim_start();
    for _ in 0..n {
        let end = rest.find(char::is_whitespace)?;
        rest = rest[end..].trim_start();
    }
    Some(rest)
}

/// Parse one syslog line, in either ISO or classic format:
/// `2026-12-04T21:00:01+03:00 host unit[123]: message`
/// `Dec  4 21:00:01 host unit[123]: message`
pub fn parse_log_line(line: &str) -> Option<LogEntry> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let (timestamp_text, rest) = if line.len() > 20 && line.as_bytes().get(4) == Some(&b'-') {
        // ISO timestamp is the first token.
        let mut parts = line.splitn(2, ' ');
        let ts = parts.next()?.to_string();
        let rest = parts.next()?.trim_start();
        (ts, rest.to_string())
    } else {
        // Classic: "Dec  4 21:00:01 host unit: message". The day is
        // space-padded, so tokens are split on runs of whitespace.
        let mut tokens = line.split_whitespace();
        let month = tokens.next()?;
        let day = tokens.next()?;
        let time = tokens.next()?;
        let rest = skip_tokens(line, 3)?.to_string();
        (format!("{} {} {}", month, day, time), rest)
    };
    // rest is "host unit[pid]: message" or "host unit: message".
    let (_host, after_host) = rest.split_once(' ')?;
    let (unit_raw, message) = after_host.split_once(':')?;
    let unit = unit_raw
        .split('[')
        .next()
        .unwrap_or(unit_raw)
        .trim()
        .to_string();
    if unit.is_empty() {
        return None;
    }
    let message = message.trim().to_string();
    let priority = if message.to_lowercase().contains("critical")
        || message.to_lowercase().contains("fatal")
        || message.to_lowercase().contains("emerg")
    {
        2
    } else {
        3
    };
    Some(LogEntry {
        timestamp_unix: None,
        timestamp_text,
        unit,
        priority,
        message,
    })
}

// ---- kernel log source ----------------------------------------------------

fn read_kernel_log(options: &LogOptions) -> Option<(Vec<LogEntry>, String)> {
    let out = sys::run_capture("dmesg", &["--level=err,warn,crit,alert,emerg"])?;
    if !out.success {
        return None;
    }
    let mut entries = parse_dmesg(&out.stdout);
    if entries.is_empty() {
        return None;
    }
    let cap = options.lines.clamp(1, MAX_JOURNAL_LINES);
    if entries.len() > cap {
        entries = entries.split_off(entries.len() - cap);
    }
    Some((entries, "Read from dmesg (kernel messages).".to_string()))
}

/// Parse dmesg output lines like `[ 1234.567890] message`.
pub fn parse_dmesg(text: &str) -> Vec<LogEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (timestamp_text, message) = if line.starts_with('[') {
            match line.find(']') {
                Some(end) => (
                    format!("boot +{}s", line[1..end].trim()),
                    line[end + 1..].trim().to_string(),
                ),
                None => ("kernel".to_string(), line.to_string()),
            }
        } else {
            ("kernel".to_string(), line.to_string())
        };
        if message.is_empty() {
            continue;
        }
        let priority = if is_error_like(&message) { 3 } else { 4 };
        entries.push(LogEntry {
            timestamp_unix: None,
            timestamp_text,
            unit: "kernel".to_string(),
            priority,
            message,
        });
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(unit: &str, message: &str, priority: u8, ts: u64) -> LogEntry {
        LogEntry {
            timestamp_unix: Some(ts),
            timestamp_text: sys::format_datetime_z(ts),
            unit: unit.to_string(),
            priority,
            message: message.to_string(),
        }
    }

    #[test]
    fn parses_journal_json() {
        let text = "{\"__REALTIME_TIMESTAMP\":\"1700000000000000\",\"_SYSTEMD_UNIT\":\"sshd.service\",\"PRIORITY\":\"3\",\"MESSAGE\":\"Failed password for root from 10.0.0.1 port 22\"}\n{\"__REALTIME_TIMESTAMP\":\"1700000060000000\",\"SYSLOG_IDENTIFIER\":\"kernel\",\"PRIORITY\":\"2\",\"MESSAGE\":\"Out of memory: Killed process 1234 (java)\"}\nnot json\n";
        let entries = parse_journal_json(text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].unit, "sshd.service");
        assert_eq!(entries[0].timestamp_unix, Some(1_700_000_000));
        assert_eq!(entries[1].priority, 2);
    }

    #[test]
    fn parses_journal_byte_array_message() {
        let text = "{\"__REALTIME_TIMESTAMP\":\"1700000000000000\",\"_COMM\":\"app\",\"MESSAGE\":[104,105]}\n";
        let entries = parse_journal_json(text);
        assert_eq!(entries[0].message, "hi");
        assert_eq!(entries[0].unit, "app");
    }

    #[test]
    fn normalize_blanks_numbers_and_hex() {
        assert_eq!(
            normalize_message("Failed password for root from 10.0.0.1 port 22 ssh2"),
            "Failed password for # from #.#.#.# port # ssh#"
        );
        assert_eq!(
            normalize_message("error at 0xdeadbeef code 42"),
            "error at 0x# code #"
        );
        assert_eq!(normalize_message("  spaced   out  "), "spaced out");
    }

    #[test]
    fn normalize_blanks_login_usernames() {
        assert_eq!(
            normalize_message("Failed password for root from 10.0.0.1 port 22"),
            "Failed password for # from #.#.#.# port #"
        );
        assert_eq!(
            normalize_message("Invalid user oracle from 10.0.0.1 port 22"),
            "Invalid user # from #.#.#.# port #"
        );
    }

    #[test]
    fn grouping_counts_repeats_and_orders_by_severity() {
        let entries = vec![
            entry(
                "sshd.service",
                "Failed password for root from 10.0.0.1 port 22",
                3,
                100,
            ),
            entry(
                "sshd.service",
                "Failed password for root from 10.0.0.2 port 22",
                3,
                200,
            ),
            entry(
                "sshd.service",
                "Failed password for admin from 10.0.0.3 port 22",
                3,
                300,
            ),
            entry("kernel", "Out of memory: Killed process 99 (java)", 2, 150),
        ];
        let (groups, hidden) = group_entries(&entries, 12);
        assert_eq!(hidden, 0);
        // All three password failures group together, usernames aside.
        assert_eq!(groups.len(), 2);
        // Critical (priority 2) sorts before errors.
        assert_eq!(groups[0].unit, "kernel");
        assert_eq!(groups[0].worst_priority, 2);
        let ssh = groups.iter().find(|g| g.count == 3).unwrap();
        assert_eq!(ssh.unit, "sshd.service");
        assert_eq!(ssh.first_seen, sys::format_datetime_z(100));
        assert_eq!(ssh.last_seen, sys::format_datetime_z(300));
        assert_eq!(ssh.first_seen_unix, Some(100));
        assert_eq!(ssh.last_seen_unix, Some(300));
    }

    #[test]
    fn grouping_respects_limit() {
        // Numbers normalize away, so use distinct words for distinct groups.
        let words = [
            "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
            "juliet", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo",
            "sierra", "tango",
        ];
        let entries: Vec<LogEntry> = words
            .iter()
            .enumerate()
            .map(|(i, w)| entry("app", &format!("failure in {}", w), 3, i as u64))
            .collect();
        let (groups, hidden) = group_entries(&entries, 5);
        assert_eq!(groups.len(), 5);
        assert_eq!(hidden, 15);
    }

    #[test]
    fn hints_match_known_patterns() {
        let (hint, cmd) = hint_for("app.service", "write failed: No space left on device", 3);
        assert!(hint.contains("filled up"));
        assert_eq!(cmd.as_deref(), Some("clinic check"));

        let (hint, cmd) = hint_for("kernel", "Out of memory: Killed process 42", 2);
        assert!(hint.contains("ran out of memory"));
        assert_eq!(cmd.as_deref(), Some("clinic vitals"));

        let (_, cmd) = hint_for(
            "nginx.service",
            "Failed to start A high performance web server",
            3,
        );
        assert_eq!(cmd.as_deref(), Some("systemctl status nginx.service"));

        let (hint, _) = hint_for("sshd.service", "Failed password for root", 3);
        assert!(hint.contains("background noise"));

        let (hint, cmd) = hint_for("app", "connect() failed (111: Connection refused)", 3);
        assert!(hint.contains("not listening"));
        assert_eq!(cmd.as_deref(), Some("clinic net"));

        let (hint, _) = hint_for("kernel", "ACPI Error: AE_NOT_FOUND", 3);
        assert!(hint.contains("usually harmless"));
    }

    #[test]
    fn default_hint_suggests_unit_journal() {
        let (_, cmd) = hint_for("myapp.service", "something odd happened", 3);
        assert_eq!(cmd.as_deref(), Some("journalctl -u myapp.service"));
    }

    #[test]
    fn parses_classic_syslog_line() {
        let e =
            parse_log_line("Dec  4 21:00:01 myhost sshd[1234]: Failed password for root").unwrap();
        assert_eq!(e.unit, "sshd");
        assert_eq!(e.message, "Failed password for root");
        assert_eq!(e.timestamp_text, "Dec 4 21:00:01");
    }

    #[test]
    fn parses_iso_syslog_line() {
        let e =
            parse_log_line("2026-12-04T21:00:01.123456+03:00 myhost cron[99]: some error happened")
                .unwrap();
        assert_eq!(e.unit, "cron");
        assert_eq!(e.message, "some error happened");
    }

    #[test]
    fn log_text_keeps_only_error_lines() {
        let text = "Dec  4 21:00:01 h app[1]: started fine\nDec  4 21:00:02 h app[1]: disk error on /dev/sda\nDec  4 21:00:03 h app[1]: all good again\n";
        let entries = parse_log_text(text);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].unit, "app");
    }

    #[test]
    fn parses_dmesg() {
        let text = "[  123.456] EXT4-fs error (device sda1): ext4_find_entry: reading directory\n[  124.000] usb 1-1: new high-speed USB device\n";
        let entries = parse_dmesg(text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].unit, "kernel");
        assert_eq!(entries[0].priority, 3);
        assert!(entries[0].timestamp_text.contains("123.456"));
    }

    #[test]
    fn digest_notes_call_out_repeats() {
        let mut entries = Vec::new();
        for i in 0..20u64 {
            entries.push(entry(
                "noisy.service",
                "the same failure happened",
                3,
                1000 + i,
            ));
        }
        entries.push(entry("other.service", "a different failure", 3, 2000));
        let digest = build_digest(
            entries,
            LogSource::Journal,
            "test".into(),
            "since test".into(),
            12,
        );
        assert_eq!(digest.total_errors, 21);
        assert_eq!(digest.busiest_unit.as_ref().unwrap().unit, "noisy.service");
        assert!(digest
            .notes
            .iter()
            .any(|n| n.contains("one repeated message")));
    }

    #[test]
    fn empty_digest_is_calm() {
        let digest = build_digest(
            Vec::new(),
            LogSource::Journal,
            "test".into(),
            "w".into(),
            12,
        );
        assert!(digest.groups.is_empty());
        assert!(digest.notes[0].contains("good sign"));
    }

    #[test]
    fn priority_labels() {
        assert_eq!(priority_label(0), "emergency");
        assert_eq!(priority_label(3), "error");
        assert_eq!(priority_label(4), "warning");
    }
}
