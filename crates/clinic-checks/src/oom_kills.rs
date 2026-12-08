//! Memory exhaustion: programs the kernel closed to free memory.
//!
//! When memory and swap fill completely, the kernel protects the
//! system by closing a program. The closed program loses unsaved
//! work, and the minutes before the kill usually feel like a freeze
//! while the kernel looks for memory to free. Users meet this as
//! "my app vanished" or "the machine froze and then recovered", and
//! nothing in the checkup explained it: `clinic vitals` shows memory
//! pressure right now and `clinic logs` groups the error lines, but
//! no check weighed how often memory actually ran out.
//!
//! Evidence comes from the systemd journal's kernel records for the
//! last 7 days, plus systemd-oomd records when that service does the
//! closing instead. The rules stay conservative:
//!
//! - Only proven kills count: the kernel's "Out of memory: Killed
//!   process" record (including the memory-cgroup form) and
//!   systemd-oomd's "Killed ... due to memory pressure" record. The
//!   companion "Killed process ... total-vm" line describes the same
//!   kill and is never counted twice. Programs closed by other
//!   tools (earlyoom and friends) are not counted, and the finding
//!   says so.
//! - One kill in a week is Low. A single leak can cause one kill;
//!   the finding is a heads-up, not an alarm. Repeated kills score
//!   higher because they mean the machine regularly asks for more
//!   memory than it has.
//! - Report only. The lasting fixes (a lighter workload, swap or
//!   zram, more memory) are choices with sizes attached, and a wrong
//!   guess helps nobody, so the finding explains the options and
//!   points at `clinic vitals` instead of changing memory settings.
//! - No journal, no kernel-log access, or a container (kernel logs
//!   stay on the host) skips the check with that exact reason. An
//!   unprivileged journalctl that cannot see system records says so
//!   on stderr; empty output with that hint is "cannot tell", never
//!   "clean".

use std::collections::BTreeMap;
use std::path::Path;

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct OomKillsCheck;

/// How far back the check looks, in days.
const WINDOW_DAYS: u64 = 7;
/// Journal lines read at most. A kill storm can fill the journal;
/// hitting the cap makes the count a floor, and the finding says
/// "at least" instead of pretending the count is exact.
const MAX_LINES: usize = 5000;
/// Victim names listed in the finding at most.
const MAX_VICTIMS: usize = 3;

impl Check for OomKillsCheck {
    fn id(&self) -> &'static str {
        "oom-kills"
    }

    fn family(&self) -> Family {
        Family::Services
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let out = match sys::run_capture(
            "journalctl",
            &[
                "--no-pager",
                "-k",
                "--since",
                "7 days ago",
                "-o",
                "json",
                "-n",
                "5000",
            ],
        ) {
            Some(out) => out,
            None => {
                return CheckOutcome::skipped("systemd journal not found (journalctl unavailable)")
            }
        };
        let journal_present =
            Path::new("/var/log/journal").is_dir() || Path::new("/run/log/journal").is_dir();
        let mem = sys::read_capped(Path::new("/proc/meminfo"), 64 * 1024)
            .and_then(|text| parse_meminfo(&text));
        outcome_from_capture(&out, journal_present, ctx.now_unix, mem)
    }
}

/// Memory figures used to ground the guidance, from /proc/meminfo.
#[derive(Debug, Clone, Copy, PartialEq)]
struct MemInfo {
    total_bytes: u64,
    swap_total_bytes: u64,
}

fn parse_meminfo(text: &str) -> Option<MemInfo> {
    let mut total_kb: Option<u64> = None;
    let mut swap_kb: Option<u64> = None;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(key), Some(value)) = (parts.next(), parts.next()) else {
            continue;
        };
        let parsed = value.parse::<u64>().ok();
        match key {
            "MemTotal:" => total_kb = parsed,
            "SwapTotal:" => swap_kb = parsed,
            _ => {}
        }
    }
    Some(MemInfo {
        total_bytes: total_kb? * 1024,
        swap_total_bytes: swap_kb.unwrap_or(0) * 1024,
    })
}

/// Who closed the program.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Source {
    Kernel,
    Oomd,
}

/// One proven kill.
#[derive(Debug, Clone, PartialEq)]
struct OomEvent {
    unix: Option<u64>,
    victim: String,
    source: Source,
}

/// A raw kill record before the header/detail pairing is resolved.
struct RawKill {
    unix: Option<u64>,
    pid: Option<u32>,
    victim: String,
    /// True for the "Out of memory: Killed process" header record,
    /// false for the companion "Killed process ... total-vm" line.
    header: bool,
}

/// Parse `journalctl -o json` output into proven kill events.
/// Returns the events and whether the line cap was hit.
fn parse_journal_events(text: &str) -> (Vec<OomEvent>, bool) {
    let mut kernel: Vec<RawKill> = Vec::new();
    let mut events: Vec<OomEvent> = Vec::new();
    let mut lines = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || !line.starts_with('{') {
            continue;
        }
        lines += 1;
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(message) = journal_message(&value) else {
            continue;
        };
        let unix = value
            .get("__REALTIME_TIMESTAMP")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u64>().ok())
            .map(|micros| micros / 1_000_000);
        let unit = value
            .get("_SYSTEMD_UNIT")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if unit == "systemd-oomd.service" {
            if let Some(victim) = oomd_victim(&message) {
                events.push(OomEvent {
                    unix,
                    victim,
                    source: Source::Oomd,
                });
            }
            continue;
        }
        if let Some(raw) = kernel_kill(&message, unix) {
            kernel.push(raw);
        }
    }
    // Pair headers with their total-vm companions: a companion line
    // counts only when no header describes the same kill, so one
    // kill is never counted twice.
    let headers: Vec<&RawKill> = kernel.iter().filter(|k| k.header).collect();
    for raw in &kernel {
        if raw.header {
            events.push(OomEvent {
                unix: raw.unix,
                victim: raw.victim.clone(),
                source: Source::Kernel,
            });
            continue;
        }
        let paired = headers.iter().any(|h| {
            h.pid.is_some()
                && h.pid == raw.pid
                && match (h.unix, raw.unix) {
                    (Some(a), Some(b)) => a.abs_diff(b) <= 10,
                    _ => true,
                }
        });
        if !paired {
            events.push(OomEvent {
                unix: raw.unix,
                victim: raw.victim.clone(),
                source: Source::Kernel,
            });
        }
    }
    events.sort_by_key(|e| e.unix.unwrap_or(0));
    (events, lines >= MAX_LINES)
}

fn journal_message(value: &serde_json::Value) -> Option<String> {
    match value.get("MESSAGE") {
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(serde_json::Value::Array(bytes)) => {
            let raw: Vec<u8> = bytes
                .iter()
                .filter_map(|b| b.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            Some(String::from_utf8_lossy(&raw).into_owned())
        }
        _ => None,
    }
}

/// Recognize a kernel kill record in one message.
fn kernel_kill(message: &str, unix: Option<u64>) -> Option<RawKill> {
    let lower = message.to_lowercase();
    let header = lower.contains("out of memory: killed process")
        || lower.contains("out of memory: kill process");
    let detail = lower.contains("killed process") && lower.contains("total-vm");
    if !header && !detail {
        return None;
    }
    let (pid, victim) = parse_killed_process(message);
    Some(RawKill {
        unix,
        pid,
        victim,
        header,
    })
}

/// Pull the pid and program name out of "Killed process 1234 (java)".
fn parse_killed_process(message: &str) -> (Option<u32>, String) {
    let lower = message.to_lowercase();
    let Some(at) = lower.find("killed process") else {
        return (None, "a program".to_string());
    };
    let rest = message[at + "killed process".len()..].trim_start();
    let mut parts = rest.splitn(2, char::is_whitespace);
    let pid = parts.next().and_then(|t| t.parse::<u32>().ok());
    let victim = parts
        .next()
        .and_then(|tail| {
            let open = tail.find('(')?;
            let close = tail[open + 1..].find(')')? + open + 1;
            Some(clean_victim(&tail[open + 1..close]))
        })
        .unwrap_or_else(|| "a program".to_string());
    (pid, victim)
}

/// Recognize a systemd-oomd kill and name what it closed.
fn oomd_victim(message: &str) -> Option<String> {
    if !message.contains("due to memory pressure") {
        return None;
    }
    let at = message.find("Killed ")?;
    let rest = &message[at + "Killed ".len()..];
    let end = rest.find(" due to").unwrap_or(rest.len());
    let path = rest[..end].trim();
    let leaf = path.rsplit('/').next().unwrap_or(path);
    if leaf.ends_with(".slice") {
        return Some("a program group".to_string());
    }
    let mut name = leaf;
    for suffix in [".scope", ".service"] {
        if let Some(stripped) = name.strip_suffix(suffix) {
            name = stripped;
        }
    }
    if let Some(stripped) = name.strip_prefix("app-") {
        name = stripped;
    }
    // systemd escapes a dash inside a unit name as \x2d.
    let name = name.replace("\\x2d", "-");
    Some(clean_victim(&name))
}

/// Program names come from kernel and journal text: strip control
/// characters, cap the length, and never return an empty name.
fn clean_victim(raw: &str) -> String {
    let cleaned: String = sys::sanitize_display(raw).trim().chars().take(40).collect();
    if cleaned.is_empty() {
        "a program".to_string()
    } else {
        cleaned
    }
}

/// What the events add up to.
struct Summary {
    count: usize,
    capped: bool,
    last_unix: Option<u64>,
    /// Victims with their kill counts, most killed first.
    victims: Vec<(String, usize)>,
    oomd_count: usize,
}

fn summarize(events: &[OomEvent], capped: bool) -> Summary {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for event in events {
        *counts.entry(event.victim.as_str()).or_insert(0) += 1;
    }
    let mut victims: Vec<(String, usize)> = counts
        .into_iter()
        .map(|(n, c)| (n.to_string(), c))
        .collect();
    victims.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    victims.truncate(MAX_VICTIMS);
    Summary {
        count: events.len(),
        capped,
        last_unix: events.iter().filter_map(|e| e.unix).max(),
        victims,
        oomd_count: events.iter().filter(|e| e.source == Source::Oomd).count(),
    }
}

/// Severity and score points for a kill count. One kill in a week is
/// a heads-up; repeated kills mean the machine regularly runs dry.
fn classify(count: usize) -> (Severity, f32) {
    match count {
        0 => (Severity::Info, 0.0),
        1 => (Severity::Low, 2.0),
        2..=4 => (Severity::Medium, 4.0),
        _ => (Severity::High, 6.0),
    }
}

fn outcome_from_capture(
    out: &sys::CmdOutput,
    journal_present: bool,
    now: u64,
    mem: Option<MemInfo>,
) -> CheckOutcome {
    if !out.success {
        let stderr = out.stderr.to_lowercase();
        if stderr.contains("permission") || stderr.contains("access denied") {
            return CheckOutcome::skipped("kernel log needs administrator access");
        }
        return CheckOutcome::skipped("systemd journal could not be read");
    }
    let (events, capped) = parse_journal_events(&out.stdout);
    if events.is_empty() {
        // An unprivileged journalctl that cannot see system records
        // says so on stderr. Empty output with that hint means the
        // check cannot tell, so it skips instead of claiming clean.
        if out.stderr.contains("not seeing messages") {
            return CheckOutcome::skipped(
                "kernel log needs administrator access (systemd-journal group or sudo)",
            );
        }
        if !journal_present {
            return CheckOutcome::skipped("systemd journal not found on this machine");
        }
        return CheckOutcome::clean();
    }
    let summary = summarize(&events, capped);
    CheckOutcome::findings(vec![finding_for(&summary, now, mem)])
}

fn finding_for(summary: &Summary, now: u64, mem: Option<MemInfo>) -> Finding {
    let (severity, points) = classify(summary.count);
    let at_least = if summary.capped { "at least " } else { "" };
    let times = if summary.count == 1 { "time" } else { "times" };
    let title = format!(
        "Memory ran out {at_least}{} {times} in the last {WINDOW_DAYS} days",
        summary.count
    );

    let victims_text = summary
        .victims
        .iter()
        .map(|(name, count)| {
            if *count == 1 {
                format!("{name} (once)")
            } else {
                format!("{name} ({count} times)")
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let last_text = summary
        .last_unix
        .map(|unix| format!(", most recently {}", when_text(unix, now)))
        .unwrap_or_default();
    let oomd_text = if summary.oomd_count > 0 {
        format!(
            " {} of the kills came from systemd-oomd, which closes programs early to stop a freeze.",
            summary.oomd_count
        )
    } else {
        String::new()
    };
    let mem_text = match mem {
        Some(m) if m.swap_total_bytes == 0 => format!(
            " This machine has {} of memory and no swap, so a sudden spike has nowhere to spill.",
            sys::human_bytes(m.total_bytes)
        ),
        Some(m) => format!(
            " This machine has {} of memory and {} of swap.",
            sys::human_bytes(m.total_bytes),
            sys::human_bytes(m.swap_total_bytes)
        ),
        None => String::new(),
    };
    let swap_guidance = match mem {
        Some(m) if m.swap_total_bytes == 0 => {
            "A swap file or zram gives memory somewhere to spill before programs die; your distribution's documentation covers both. "
        }
        _ => {
            "If memory stays tight with swap already working hard, the lasting fixes are a lighter workload or more memory. "
        }
    };
    let top_victim = summary
        .victims
        .first()
        .map(|(name, count)| {
            format!(
                "Start with {name}, closed {}: fewer open tabs, a smaller build, or closing it when idle may be enough. ",
                if *count == 1 {
                    "once".to_string()
                } else {
                    format!("{count} times")
                }
            )
        })
        .unwrap_or_default();

    let explanation = format!(
        "When memory and swap fill completely, the kernel closes a program to protect the system. \
         This is called an out-of-memory kill. It happened {at_least}{count} {times} in the last \
         {WINDOW_DAYS} days{last_text}. Closed most often: {victims_text}.{oomd_text}\n\n\
         A closed program loses unsaved work, and the minutes before a kill usually feel like a \
         freeze while the kernel looks for memory to free. Repeated kills mean the machine \
         regularly asks for more memory than it has.{mem_text}\n\n\
         {top_victim}{swap_guidance}`clinic vitals` shows how close memory runs right now, and \
         `clinic logs` shows the errors around each kill. See the records with \
         `journalctl -k --since \"7 days ago\"`.\n\n\
         The clinic does not add swap or change memory settings itself: the right size and kind \
         depend on the machine, and a wrong guess helps nobody. This check counts kernel \
         out-of-memory kills and systemd-oomd kills; programs closed by other tools are not counted.",
        count = summary.count,
    );

    Finding::new(
        "oom-kills",
        "oom-kills",
        Family::Services,
        title,
        explanation,
        severity,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::FailedServices,
        points,
        format!(
            "Memory ran out {at_least}{} {times} in {WINDOW_DAYS} days",
            summary.count
        ),
    ))
}

/// "on 2026-12-07 (yesterday)" style recency for the latest kill.
fn when_text(unix: u64, now: u64) -> String {
    let date = sys::format_date(unix);
    let days = now.saturating_sub(unix) / 86_400;
    match days {
        0 => format!("today ({date})"),
        1 => format!("yesterday ({date})"),
        _ => format!("on {date}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn journal_line(unix: u64, unit: &str, message: &str) -> String {
        format!(
            "{{\"__REALTIME_TIMESTAMP\":\"{}000000\",\"_SYSTEMD_UNIT\":\"{unit}\",\"MESSAGE\":\"{message}\"}}",
            unix
        )
    }

    fn capture(stdout: &str, stderr: &str, success: bool) -> sys::CmdOutput {
        sys::CmdOutput {
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
            success,
        }
    }

    #[test]
    fn parses_a_kernel_kill_with_its_victim() {
        let text = journal_line(
            1_700_000_000,
            "kernel",
            "Out of memory: Killed process 1234 (java) total-vm:8388608kB, anon-rss:4194304kB",
        );
        let (events, capped) = parse_journal_events(&text);
        assert!(!capped);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].victim, "java");
        assert_eq!(events[0].source, Source::Kernel);
        assert_eq!(events[0].unix, Some(1_700_000_000));
    }

    #[test]
    fn header_and_companion_lines_count_once() {
        let text = [
            journal_line(
                1_700_000_000,
                "kernel",
                "Out of memory: Killed process 1234 (java)",
            ),
            journal_line(
                1_700_000_001,
                "kernel",
                "Killed process 1234 (java) total-vm:8388608kB, anon-rss:4194304kB",
            ),
        ]
        .join("\n");
        let (events, _) = parse_journal_events(&text);
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn a_companion_line_alone_still_counts() {
        let text = journal_line(
            1_700_000_000,
            "kernel",
            "Killed process 77 (cc1plus) total-vm:2097152kB, anon-rss:1048576kB",
        );
        let (events, _) = parse_journal_events(&text);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].victim, "cc1plus");
    }

    #[test]
    fn two_kills_of_the_same_pid_at_different_times_count_twice() {
        let text = [
            journal_line(
                1_700_000_000,
                "kernel",
                "Out of memory: Killed process 1234 (java)",
            ),
            journal_line(
                1_700_100_000,
                "kernel",
                "Out of memory: Killed process 1234 (java)",
            ),
        ]
        .join("\n");
        let (events, _) = parse_journal_events(&text);
        assert_eq!(events.len(), 2);
    }

    #[test]
    fn cgroup_kills_count_and_victims_keep_spaces() {
        let text = journal_line(
            1_700_000_000,
            "kernel",
            "Memory cgroup out of memory: Killed process 55 (Web Content) total-vm:1048576kB",
        );
        let (events, _) = parse_journal_events(&text);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].victim, "Web Content");
    }

    #[test]
    fn unrelated_kernel_lines_do_not_count() {
        let text = [
            journal_line(
                1_700_000_000,
                "kernel",
                "java invoked oom-killer: gfp_mask=0x140cca",
            ),
            journal_line(
                1_700_000_000,
                "kernel",
                "oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null)",
            ),
            journal_line(
                1_700_000_000,
                "kernel",
                "EXT4-fs (sda1): mounted filesystem",
            ),
            "not json".to_string(),
        ]
        .join("\n");
        let (events, _) = parse_journal_events(&text);
        assert!(events.is_empty());
    }

    #[test]
    fn oomd_kills_name_the_program_from_the_scope() {
        let text = journal_line(
            1_700_000_000,
            "systemd-oomd.service",
            "Killed /user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox.scope due to memory pressure for /user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox.scope",
        );
        let (events, _) = parse_journal_events(&text);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].victim, "firefox");
        assert_eq!(events[0].source, Source::Oomd);
    }

    #[test]
    fn oomd_slice_kills_read_as_a_program_group() {
        let text = journal_line(
            1_700_000_000,
            "systemd-oomd.service",
            "Killed /user.slice/user-1000.slice due to memory pressure for /user.slice",
        );
        let (events, _) = parse_journal_events(&text);
        assert_eq!(events[0].victim, "a program group");
    }

    #[test]
    fn classify_scales_with_the_count() {
        assert_eq!(classify(1), (Severity::Low, 2.0));
        assert_eq!(classify(2), (Severity::Medium, 4.0));
        assert_eq!(classify(4), (Severity::Medium, 4.0));
        assert_eq!(classify(5), (Severity::High, 6.0));
        assert_eq!(classify(40), (Severity::High, 6.0));
    }

    #[test]
    fn summary_ranks_victims_and_caps_the_list() {
        let mk = |victim: &str, unix: u64| OomEvent {
            unix: Some(unix),
            victim: victim.to_string(),
            source: Source::Kernel,
        };
        let events = vec![
            mk("java", 100),
            mk("firefox", 200),
            mk("java", 300),
            mk("cc1plus", 400),
            mk("java", 500),
            mk("firefox", 600),
            mk("node", 700),
        ];
        let summary = summarize(&events, false);
        assert_eq!(summary.count, 7);
        assert_eq!(summary.last_unix, Some(700));
        assert_eq!(
            summary.victims,
            vec![
                ("java".to_string(), 3),
                ("firefox".to_string(), 2),
                ("cc1plus".to_string(), 1),
            ]
        );
    }

    #[test]
    fn one_kill_reads_as_a_heads_up_with_no_swap_guidance() {
        let text = journal_line(
            1_700_000_000,
            "kernel",
            "Out of memory: Killed process 1234 (java) total-vm:8388608kB",
        );
        let mem = MemInfo {
            total_bytes: 8 * 1024 * 1024 * 1024,
            swap_total_bytes: 0,
        };
        let outcome =
            outcome_from_capture(&capture(&text, "", true), true, 1_700_086_400, Some(mem));
        assert!(outcome.skipped.is_none());
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.id, "oom-kills");
        assert_eq!(finding.severity, Severity::Low);
        assert!(finding.title.contains("1 time"), "{}", finding.title);
        assert!(finding.explanation.contains("java (once)"));
        assert!(finding.explanation.contains("yesterday"));
        assert!(finding.explanation.contains("no swap"));
        assert!(finding.explanation.contains("swap file or zram"));
        assert!(finding.fix.is_none(), "report only");
        let deduction = finding.deduction.as_ref().unwrap();
        assert_eq!(deduction.category, ScoreCategory::FailedServices);
        assert_eq!(deduction.points, 2.0);
    }

    #[test]
    fn repeated_kills_score_high_and_name_the_top_victim() {
        let mut lines = Vec::new();
        for i in 0..6u64 {
            lines.push(journal_line(
                1_700_000_000 + i * 1000,
                "kernel",
                "Out of memory: Killed process 1234 (java) total-vm:8388608kB",
            ));
        }
        let mem = MemInfo {
            total_bytes: 16 * 1024 * 1024 * 1024,
            swap_total_bytes: 4 * 1024 * 1024 * 1024,
        };
        let outcome = outcome_from_capture(
            &capture(&lines.join("\n"), "", true),
            true,
            1_700_010_000,
            Some(mem),
        );
        let finding = &outcome.findings[0];
        assert_eq!(finding.severity, Severity::High);
        assert!(finding.title.contains("6 times"), "{}", finding.title);
        assert!(finding.explanation.contains("java (6 times)"));
        assert!(finding.explanation.contains("Start with java"));
        assert!(finding.explanation.contains("of swap"));
        assert_eq!(finding.deduction.as_ref().unwrap().points, 6.0);
    }

    #[test]
    fn clean_journal_is_clean() {
        let text = journal_line(
            1_700_000_000,
            "kernel",
            "EXT4-fs (sda1): mounted filesystem",
        );
        let outcome = outcome_from_capture(&capture(&text, "", true), true, 1_700_000_000, None);
        assert!(outcome.skipped.is_none());
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn empty_output_with_the_privilege_hint_skips() {
        let out = capture(
            "",
            "Hint: You are currently not seeing messages from other users and the system.",
            true,
        );
        let outcome = outcome_from_capture(&out, true, 1_700_000_000, None);
        assert_eq!(
            outcome.skipped.as_deref(),
            Some("kernel log needs administrator access (systemd-journal group or sudo)")
        );
    }

    #[test]
    fn empty_output_without_a_journal_skips() {
        let outcome = outcome_from_capture(&capture("", "", true), false, 1_700_000_000, None);
        assert_eq!(
            outcome.skipped.as_deref(),
            Some("systemd journal not found on this machine")
        );
    }

    #[test]
    fn a_failed_journalctl_skips_with_the_reason() {
        let denied = outcome_from_capture(
            &capture("", "Failed to open journal: Permission denied", false),
            true,
            1_700_000_000,
            None,
        );
        assert_eq!(
            denied.skipped.as_deref(),
            Some("kernel log needs administrator access")
        );
        let other = outcome_from_capture(&capture("", "boom", false), true, 1_700_000_000, None);
        assert_eq!(
            other.skipped.as_deref(),
            Some("systemd journal could not be read")
        );
    }

    #[test]
    fn meminfo_parses_totals_and_tolerates_gaps() {
        let text = "MemTotal:       16384000 kB\nMemFree:         1024000 kB\nSwapTotal:       4194304 kB\n";
        let mem = parse_meminfo(text).unwrap();
        assert_eq!(mem.total_bytes, 16384000 * 1024);
        assert_eq!(mem.swap_total_bytes, 4194304 * 1024);
        assert!(parse_meminfo("MemFree: 1 kB\n").is_none());
        let no_swap = parse_meminfo("MemTotal: 1024 kB\n").unwrap();
        assert_eq!(no_swap.swap_total_bytes, 0);
    }

    #[test]
    fn victim_names_are_sanitized_and_capped() {
        assert_eq!(clean_victim("  java\u{1b}[31m  "), "java [31m");
        assert_eq!(clean_victim(""), "a program");
        assert_eq!(clean_victim(&"x".repeat(80)).len(), 40);
    }
}
