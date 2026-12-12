//! `clinic services`: what is running, explained in plain language.
//!
//! The checkup already judges services: failed-units reports the
//! ones that broke, timers finds the ones that will never fire, and
//! boot-blame names the slow starters that are safe to disable. This
//! tool answers the wider question that comes first: what is running
//! on this machine right now, what does each service do, what is set
//! to start at boot, and is anything out of place. It reads
//! `systemctl` output only, changes nothing, and makes no network
//! calls.
//!
//! The report also judges the enabled services: whether the
//! program each one will run at boot or login still exists and
//! can run, read from the unit files the way systemd reads
//! them. A program uninstalled under a unit file that stayed
//! enabled fails only at the next start, so the services list
//! can look quiet while the next boot is already broken; the
//! unit-programs check scores the same summary.
//!
//! Memory figures come from systemd's own accounting, which is off
//! for many services by default. Where systemd reports no number,
//! the report says so instead of guessing: a missing size is a
//! reporting gap, not a zero.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::boot::unit_note;
use crate::sys;
use crate::unit_programs::{UnitProgramsState, UnitProgramsSummary};
use crate::vitals::{Note, NoteLevel};

/// Running services kept in the report at most. The `--top` option
/// can lower this; it cannot raise it past the cap.
const MAX_RUNNING: usize = 200;
/// Enabled-but-stopped services named in the report.
const MAX_ENABLED_NOT_RUNNING: usize = 50;
/// Failed services named in the report.
const MAX_FAILED: usize = 20;
/// Units detailed with one batched `systemctl show` per scope. The
/// cap keeps the command line bounded on machines with very many
/// service files; running and failed units are detailed first.
const MAX_SHOW_UNITS: usize = 400;
/// A running service at or above this share of total memory is the
/// first place to look when the machine feels short on RAM.
const MEMORY_LOOK_SHARE: f64 = 25.0;
/// A running service at or above this share is worth knowing about.
const MEMORY_WATCH_SHARE: f64 = 10.0;
/// Absolute fallbacks for when the total memory cannot be read.
const MEMORY_LOOK_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MEMORY_WATCH_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct ServicesOptions {
    /// How many running services to list.
    pub top: usize,
}

impl Default for ServicesOptions {
    fn default() -> Self {
        ServicesOptions { top: 15 }
    }
}

/// Which systemd manager owns a service: the system manager, or
/// the per-user manager that starts at login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceScope {
    System,
    User,
}

impl ServiceScope {
    pub fn label(&self) -> &'static str {
        match self {
            ServiceScope::System => "system",
            ServiceScope::User => "user session",
        }
    }
}

/// The state a listed service is in. Running means active (or on
/// its way up); stopped means set to start at boot but inactive
/// now; failed means systemd reports it failed, or refused to
/// load its unit file at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceState {
    Running,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceEntry {
    pub unit: String,
    pub scope: ServiceScope,
    pub state: ServiceState,
    /// systemd's own description of the service, cleaned for
    /// display. Null when systemd reports none.
    pub description: Option<String>,
    /// Plain-language note on what the service does, when the
    /// clinic knows the unit. Null for units it does not
    /// recognize.
    pub note: Option<String>,
    /// True when the service file is enabled, so systemd starts
    /// it at boot (or at login, for user services).
    pub starts_at_boot: bool,
    /// Main process id. Null when the service has no main process
    /// or systemd does not report one.
    pub main_pid: Option<u64>,
    /// Memory in use from systemd's accounting. Null when
    /// accounting is off for this service, which is common.
    pub memory_bytes: Option<u64>,
    /// CPU time used since the service started, in seconds.
    /// Null when systemd does not report it.
    pub cpu_seconds: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServicesSummary {
    /// Service files installed (aliases and templates excluded).
    pub installed: usize,
    /// Services running now, both scopes.
    pub running: usize,
    /// Running system services.
    pub running_system: usize,
    /// Running user-session services.
    pub running_user: usize,
    /// One-shot services that ran and finished cleanly.
    pub finished: usize,
    /// Services set to start at boot or login.
    pub enabled_at_boot: usize,
    /// Enabled services that are not running now.
    pub enabled_not_running: usize,
    /// Services in a failed state, including unit files systemd
    /// refused to load.
    pub failed: usize,
    /// Services blocked from ever starting (masked).
    pub masked: usize,
    /// Running services systemd reports memory for.
    pub memory_known: usize,
    /// Sum of the reported memory figures. Null when no running
    /// service reports memory.
    pub memory_total_bytes: Option<u64>,
    /// Total machine memory. Null when it cannot be read.
    pub total_memory_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServicesReport {
    /// JSON schema version for scripts and CI. Bumped only when a
    /// change breaks existing consumers; see docs/JSON.md.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub generated_at: String,
    /// One-line summary: "All quiet", "Worth a look", or
    /// "No service data".
    pub verdict: String,
    pub notes: Vec<Note>,
    pub summary: ServicesSummary,
    /// Running services, heaviest first where memory is known
    /// (services without a memory figure last), ties by unit
    /// name. At most the `--top` count.
    pub running: Vec<ServiceEntry>,
    /// Running services beyond the `--top` cap.
    pub hidden_running: usize,
    /// Services set to start at boot but not running now, by
    /// unit name. Many start on demand, so stopped is not the
    /// same as broken.
    pub enabled_not_running: Vec<ServiceEntry>,
    /// Enabled-but-stopped services beyond the cap.
    pub hidden_enabled_not_running: usize,
    /// Services in a failed state, by unit name.
    pub failed: Vec<ServiceEntry>,
    /// Failed services beyond the cap.
    pub hidden_failed: usize,
    /// Whether the enabled services name programs that
    /// exist and can run. The unit-programs check scores
    /// it. Older reports without the field load with the
    /// unknown default.
    #[serde(default)]
    pub unit_programs: UnitProgramsSummary,
    /// Parts that could not be read on this system, with the
    /// reason.
    pub unavailable: Vec<String>,
}

fn default_schema_version() -> u32 {
    1
}

/// Raw `systemctl` output for one scope. Tests pass fixture text
/// so classification is deterministic on any machine.
#[derive(Default)]
pub struct ScopeInput<'a> {
    /// `systemctl list-unit-files --type=service` output.
    pub unit_files: Option<&'a str>,
    /// `systemctl list-units --type=service --all` output.
    pub units: Option<&'a str>,
    /// Batched `systemctl show` output for the detailed units.
    pub show: Option<&'a str>,
}

/// One service as the three systemctl views describe it, merged.
#[derive(Default, Clone)]
struct Facts {
    file_state: Option<String>,
    load: Option<String>,
    active: Option<String>,
    sub: Option<String>,
    description: Option<String>,
    main_pid: Option<u64>,
    memory_bytes: Option<u64>,
    cpu_seconds: Option<f64>,
}

impl Facts {
    fn starts_at_boot(&self) -> bool {
        matches!(
            self.file_state.as_deref(),
            Some("enabled" | "enabled-runtime" | "linked" | "linked-runtime")
        )
    }

    fn is_masked(&self) -> bool {
        self.file_state
            .as_deref()
            .is_some_and(|s| s.starts_with("masked"))
    }

    fn is_running(&self) -> bool {
        matches!(
            (self.active.as_deref(), self.sub.as_deref()),
            (Some("active"), Some("running")) | (Some("activating"), _)
        )
    }

    fn is_finished(&self) -> bool {
        self.active.as_deref() == Some("active") && self.sub.as_deref() == Some("exited")
    }

    fn is_failed(&self) -> bool {
        self.active.as_deref() == Some("failed") || self.load.as_deref() == Some("error")
    }
}

/// Collect a services report for the real system.
pub fn collect_services(options: &ServicesOptions) -> ServicesReport {
    let (s_files, s_units, s_show) = scope_texts(false);
    let (u_files, u_units, u_show) = scope_texts(true);
    let mut report = collect_from(
        ScopeInput {
            unit_files: s_files.as_deref(),
            units: s_units.as_deref(),
            show: s_show.as_deref(),
        },
        ScopeInput {
            unit_files: u_files.as_deref(),
            units: u_units.as_deref(),
            show: u_show.as_deref(),
        },
        total_memory_bytes(),
        options,
    );

    // The enabled-program verdict rides along: a service
    // set to start at boot whose program is gone fails at
    // the next start even while the running list looks
    // quiet, so a broken summary leads the read.
    report.unit_programs = crate::unit_programs::collect_unit_programs();
    if report.unit_programs.state == UnitProgramsState::Broken {
        report.notes.insert(
            0,
            Note {
                level: NoteLevel::Look,
                text: format!(
                    "Enabled services cannot start as they stand: {} The list below is what systemd reports now; these services fail at the next boot, login, or restart until the program is restored, the unit file is pointed at the right program, or the service is disabled.",
                    report.unit_programs.detail
                ),
            },
        );
        if report.verdict != "No service data" {
            report.verdict = "Worth a look".to_string();
        }
    }
    report
}

fn scope_texts(user: bool) -> (Option<String>, Option<String>, Option<String>) {
    let files = run_ok(
        user,
        &[
            "list-unit-files",
            "--type=service",
            "--no-legend",
            "--plain",
        ],
    );
    let units = run_ok(
        user,
        &[
            "list-units",
            "--type=service",
            "--all",
            "--no-legend",
            "--plain",
        ],
    );
    let show = match (&files, &units) {
        (Some(f), Some(u)) => show_units(user, f, u),
        _ => None,
    };
    (files, units, show)
}

fn run_ok(user: bool, args: &[&str]) -> Option<String> {
    let mut full: Vec<&str> = Vec::new();
    if user {
        full.push("--user");
    }
    full.extend_from_slice(args);
    match sys::run_capture("systemctl", &full) {
        Some(out) if out.success => Some(out.stdout),
        _ => None,
    }
}

/// Detail the units that matter (running, failed, enabled) with
/// one batched `systemctl show`. systemd prints property blocks
/// for the units it finds and exits nonzero when one is missing,
/// so the output is used whenever it carries blocks.
fn show_units(user: bool, files: &str, units: &str) -> Option<String> {
    let mut names: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut push = |name: &str, names: &mut Vec<String>| {
        if !seen.iter().any(|n| n == name) {
            seen.push(name.to_string());
            names.push(name.to_string());
        }
    };
    // Running and failed first: they carry the report.
    for row in parse_units(units) {
        if row.load != "not-found"
            && (row.active == "active" || row.active == "activating" || row.active == "failed")
        {
            push(&row.unit, &mut names);
        }
    }
    for (name, state) in parse_unit_files(files) {
        if matches!(
            state.as_str(),
            "enabled" | "enabled-runtime" | "linked" | "linked-runtime"
        ) {
            push(&name, &mut names);
        }
    }
    if names.is_empty() {
        return None;
    }
    names.truncate(MAX_SHOW_UNITS);
    let mut args: Vec<&str> = Vec::new();
    if user {
        args.push("--user");
    }
    args.extend([
        "show",
        "-p",
        "Id",
        "-p",
        "Description",
        "-p",
        "ActiveState",
        "-p",
        "SubState",
        "-p",
        "UnitFileState",
        "-p",
        "MainPID",
        "-p",
        "MemoryCurrent",
        "-p",
        "CPUUsageNSec",
        "--",
    ]);
    let name_refs: Vec<&str> = names.iter().map(|n| n.as_str()).collect();
    args.extend(name_refs);
    match sys::run_capture("systemctl", &args) {
        Some(out) if out.stdout.contains("Id=") => Some(out.stdout),
        _ => None,
    }
}

/// Total machine memory from /proc/meminfo.
fn total_memory_bytes() -> Option<u64> {
    let text = sys::read_capped(std::path::Path::new("/proc/meminfo"), 64 * 1024)?;
    parse_mem_total(&text)
}

fn parse_mem_total(meminfo: &str) -> Option<u64> {
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return kb.checked_mul(1024).filter(|b| *b > 0);
        }
    }
    None
}

/// Parse `list-unit-files --type=service --plain` lines:
/// "name.service   enabled   enabled". Aliases are alternate
/// names for another unit and templates (name@.service) are
/// patterns, not services; both are skipped so counts stay
/// honest.
fn parse_unit_files(stdout: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let mut fields = line.split_whitespace();
        let (Some(name), Some(state)) = (fields.next(), fields.next()) else {
            continue;
        };
        if !name.ends_with(".service") || state == "alias" || name.contains("@.") {
            continue;
        }
        out.push((sys::sanitize_display(name), state.to_string()));
    }
    out
}

struct UnitRow {
    unit: String,
    load: String,
    active: String,
    sub: String,
    description: Option<String>,
}

/// Parse `list-units --type=service --all --plain` lines:
/// "name.service loaded active running Description text".
fn parse_units(stdout: &str) -> Vec<UnitRow> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let mut fields = line.split_whitespace();
        let (Some(unit), Some(load), Some(active), Some(sub)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if !unit.ends_with(".service")
            || !unit
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
        {
            continue;
        }
        let rest: Vec<&str> = fields.collect();
        // Units systemd could not find repeat their own name as
        // the description; that is not a description.
        let description = if load == "not-found" || rest.is_empty() {
            None
        } else {
            Some(clean_description(&rest.join(" ")))
        };
        out.push(UnitRow {
            unit: sys::sanitize_display(unit),
            load: load.to_string(),
            active: active.to_string(),
            sub: sub.to_string(),
            description,
        });
    }
    out
}

/// Parse batched `systemctl show` output: property blocks
/// separated by blank lines, each carrying an `Id=` line.
fn parse_show(stdout: &str) -> HashMap<String, Facts> {
    let mut out: HashMap<String, Facts> = HashMap::new();
    for block in stdout.split("\n\n") {
        let mut id: Option<String> = None;
        let mut facts = Facts::default();
        for line in block.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key {
                "Id" => id = Some(sys::sanitize_display(value)),
                "Description" => {
                    if !value.is_empty() {
                        facts.description = Some(clean_description(value));
                    }
                }
                "ActiveState" => facts.active = Some(value.to_string()),
                "SubState" => facts.sub = Some(value.to_string()),
                "UnitFileState" => facts.file_state = Some(value.to_string()),
                "MainPID" => {
                    facts.main_pid = value.parse::<u64>().ok().filter(|p| *p > 0);
                }
                "MemoryCurrent" => {
                    // "[not set]" when accounting is off; a real
                    // figure is a plain byte count.
                    facts.memory_bytes = value.parse::<u64>().ok();
                }
                "CPUUsageNSec" => {
                    facts.cpu_seconds = value
                        .parse::<u64>()
                        .ok()
                        .map(|ns| ns as f64 / 1_000_000_000.0)
                        .filter(|s| s.is_finite());
                }
                _ => {}
            }
        }
        if let Some(id) = id {
            if id.ends_with(".service") {
                out.insert(id, facts);
            }
        }
    }
    out
}

/// Descriptions are untrusted text headed for a terminal and a
/// JSON document: strip control characters and cap the length.
fn clean_description(text: &str) -> String {
    sys::sanitize_display(&text.chars().take(160).collect::<String>())
}

/// Merge the three systemctl views of one scope into per-unit
/// facts. `show` is authoritative where it speaks; the lists
/// cover the units it did not detail.
fn merge_scope(input: &ScopeInput) -> HashMap<String, Facts> {
    let mut map: HashMap<String, Facts> = HashMap::new();
    if let Some(files) = input.unit_files {
        for (name, state) in parse_unit_files(files) {
            map.entry(name).or_default().file_state = Some(state);
        }
    }
    if let Some(units) = input.units {
        for row in parse_units(units) {
            if row.load == "not-found" {
                continue;
            }
            let facts = map.entry(row.unit).or_default();
            facts.load = Some(row.load);
            facts.active = Some(row.active);
            facts.sub = Some(row.sub);
            if facts.description.is_none() {
                facts.description = row.description;
            }
        }
    }
    if let Some(show) = input.show {
        for (name, shown) in parse_show(show) {
            let facts = map.entry(name).or_default();
            if shown.description.is_some() {
                facts.description = shown.description;
            }
            if shown.active.is_some() {
                facts.active = shown.active;
            }
            if shown.sub.is_some() {
                facts.sub = shown.sub;
            }
            if shown.file_state.is_some() {
                facts.file_state = shown.file_state;
            }
            facts.main_pid = shown.main_pid;
            facts.memory_bytes = shown.memory_bytes;
            facts.cpu_seconds = shown.cpu_seconds;
        }
    }
    map
}

fn entry(unit: &str, scope: ServiceScope, state: ServiceState, facts: &Facts) -> ServiceEntry {
    ServiceEntry {
        unit: unit.to_string(),
        scope,
        state,
        description: facts.description.clone(),
        note: unit_note(unit),
        starts_at_boot: facts.starts_at_boot(),
        main_pid: facts.main_pid,
        memory_bytes: facts.memory_bytes,
        cpu_seconds: facts.cpu_seconds,
    }
}

/// Build a services report from command outputs. Tests pass
/// fixture text so the verdict math is deterministic.
pub fn collect_from(
    system: ScopeInput,
    user: ScopeInput,
    total_memory_bytes: Option<u64>,
    options: &ServicesOptions,
) -> ServicesReport {
    let top = options.top.clamp(1, MAX_RUNNING);
    let mut unavailable: Vec<String> = Vec::new();

    let system_read = system.unit_files.is_some() && system.units.is_some();
    let user_read = user.unit_files.is_some() && user.units.is_some();
    if !system_read {
        unavailable.push(
            "System services could not be read (systemctl list-unit-files and list-units). This happens on systems without systemd, such as Alpine with OpenRC, and in minimal containers."
                .to_string(),
        );
    }
    if !user_read && system_read {
        unavailable.push(
            "Your user session services could not be read (systemctl --user). This happens without a login session bus, for example over a bare SSH connection or in a container."
                .to_string(),
        );
    }

    let scopes: [(ServiceScope, HashMap<String, Facts>); 2] = [
        (ServiceScope::System, merge_scope(&system)),
        (ServiceScope::User, merge_scope(&user)),
    ];

    let mut summary = ServicesSummary {
        installed: 0,
        running: 0,
        running_system: 0,
        running_user: 0,
        finished: 0,
        enabled_at_boot: 0,
        enabled_not_running: 0,
        failed: 0,
        masked: 0,
        memory_known: 0,
        memory_total_bytes: None,
        total_memory_bytes,
    };
    let mut running: Vec<ServiceEntry> = Vec::new();
    let mut enabled_not_running: Vec<ServiceEntry> = Vec::new();
    let mut failed: Vec<ServiceEntry> = Vec::new();
    let mut load_errors = 0usize;
    let mut memory_sum: u64 = 0;

    for (scope, map) in &scopes {
        for (unit, facts) in map {
            summary.installed += 1;
            if facts.is_masked() {
                summary.masked += 1;
            }
            if facts.starts_at_boot() {
                summary.enabled_at_boot += 1;
            }
            if facts.load.as_deref() == Some("error") {
                load_errors += 1;
            }
            if facts.is_failed() {
                summary.failed += 1;
                failed.push(entry(unit, *scope, ServiceState::Failed, facts));
            } else if facts.is_running() {
                summary.running += 1;
                match scope {
                    ServiceScope::System => summary.running_system += 1,
                    ServiceScope::User => summary.running_user += 1,
                }
                if let Some(bytes) = facts.memory_bytes {
                    summary.memory_known += 1;
                    memory_sum = memory_sum.saturating_add(bytes);
                }
                running.push(entry(unit, *scope, ServiceState::Running, facts));
            } else if facts.is_finished() {
                summary.finished += 1;
            } else if facts.starts_at_boot() && facts.active.as_deref() == Some("inactive") {
                summary.enabled_not_running += 1;
                enabled_not_running.push(entry(unit, *scope, ServiceState::Stopped, facts));
            }
        }
    }
    if summary.memory_known > 0 {
        summary.memory_total_bytes = Some(memory_sum);
    }

    // Heaviest first where memory is known; services without a
    // figure last. Ties by unit name, then scope, so the order
    // is a contract rather than map iteration order.
    running.sort_by(|a, b| {
        match (a.memory_bytes, b.memory_bytes) {
            (Some(x), Some(y)) => y.cmp(&x),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        }
        .then_with(|| a.unit.cmp(&b.unit))
        .then_with(|| scope_rank(a.scope).cmp(&scope_rank(b.scope)))
    });
    enabled_not_running.sort_by(|a, b| {
        a.unit
            .cmp(&b.unit)
            .then_with(|| scope_rank(a.scope).cmp(&scope_rank(b.scope)))
    });
    failed.sort_by(|a, b| {
        a.unit
            .cmp(&b.unit)
            .then_with(|| scope_rank(a.scope).cmp(&scope_rank(b.scope)))
    });

    let hidden_running = running.len().saturating_sub(top);
    running.truncate(top);
    let hidden_enabled_not_running = enabled_not_running
        .len()
        .saturating_sub(MAX_ENABLED_NOT_RUNNING);
    enabled_not_running.truncate(MAX_ENABLED_NOT_RUNNING);
    let hidden_failed = failed.len().saturating_sub(MAX_FAILED);
    failed.truncate(MAX_FAILED);

    let (verdict, notes) = assess(
        system_read || user_read,
        &summary,
        &running,
        &enabled_not_running,
        &failed,
        load_errors,
    );

    let now = sys::now_unix();
    ServicesReport {
        schema_version: default_schema_version(),
        generated_at_unix: now,
        generated_at: sys::format_datetime_z(now),
        verdict,
        notes,
        summary,
        running,
        hidden_running,
        enabled_not_running,
        hidden_enabled_not_running,
        failed,
        hidden_failed,
        unit_programs: UnitProgramsSummary::default(),
        unavailable,
    }
}

fn scope_rank(scope: ServiceScope) -> u8 {
    match scope {
        ServiceScope::System => 0,
        ServiceScope::User => 1,
    }
}

/// "a, b, c and 4 more" for note text.
fn name_list(entries: &[ServiceEntry], total: usize, cap: usize) -> String {
    let shown: Vec<&str> = entries.iter().take(cap).map(|e| e.unit.as_str()).collect();
    let rest = total.saturating_sub(shown.len());
    if rest > 0 {
        format!("{} and {} more", shown.join(", "), rest)
    } else {
        shown.join(", ")
    }
}

fn assess(
    any_data: bool,
    summary: &ServicesSummary,
    running: &[ServiceEntry],
    enabled_not_running: &[ServiceEntry],
    failed: &[ServiceEntry],
    load_errors: usize,
) -> (String, Vec<Note>) {
    let mut notes: Vec<Note> = Vec::new();
    if !any_data {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: "No service data is available on this system, so there is nothing to explain. The services tool reads systemd's records and needs systemd running as the init system.".to_string(),
        });
        return ("No service data".to_string(), notes);
    }

    let session = if summary.running_user > 0 {
        format!(
            " ({} system, {} from your session)",
            summary.running_system, summary.running_user
        )
    } else {
        String::new()
    };
    let finished = if summary.finished > 0 {
        format!(
            " {} one-shot job(s) ran and finished cleanly.",
            summary.finished
        )
    } else {
        String::new()
    };
    notes.push(Note {
        level: NoteLevel::Good,
        text: format!(
            "{} service(s) are running now{}. {} are set to start at boot or login.{}",
            summary.running, session, summary.enabled_at_boot, finished
        ),
    });

    if summary.failed > 0 {
        let broken = if load_errors > 0 {
            format!(
                " systemd refused to load {} of the unit file(s), so those services cannot start until the file is fixed.",
                load_errors
            )
        } else {
            String::new()
        };
        notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "{} service(s) are in a failed state ({}).{} `clinic check` shows the last error line and offers a restart fix; `clinic logs` has the full story.",
                summary.failed,
                name_list(failed, summary.failed, 5),
                broken
            ),
        });
    }

    // The heaviest service, when memory accounting reports any.
    let mut memory_look = false;
    if summary.memory_known > 0 {
        if let Some(heaviest) = running.iter().find(|e| e.memory_bytes.is_some()) {
            let bytes = heaviest.memory_bytes.unwrap_or(0);
            let (level, share_text) = match summary.total_memory_bytes {
                Some(total) if total > 0 => {
                    let share = bytes as f64 / total as f64 * 100.0;
                    let level = if share >= MEMORY_LOOK_SHARE {
                        NoteLevel::Look
                    } else if share >= MEMORY_WATCH_SHARE {
                        NoteLevel::Watch
                    } else {
                        NoteLevel::Good
                    };
                    (level, format!(" ({:.0}% of your memory)", share))
                }
                _ => {
                    let level = if bytes >= MEMORY_LOOK_BYTES {
                        NoteLevel::Look
                    } else if bytes >= MEMORY_WATCH_BYTES {
                        NoteLevel::Watch
                    } else {
                        NoteLevel::Good
                    };
                    (level, String::new())
                }
            };
            memory_look = level == NoteLevel::Look;
            let coverage = if summary.memory_known < summary.running {
                format!(
                    " Memory figures cover {} of {} running services; systemd only reports them where accounting is on.",
                    summary.memory_known, summary.running
                )
            } else {
                String::new()
            };
            let heavy_hint = if level == NoteLevel::Good {
                String::new()
            } else {
                " If the machine feels short on memory, this is the first place to look."
                    .to_string()
            };
            notes.push(Note {
                level,
                text: format!(
                    "The heaviest service is {} at {}{}.{}{}",
                    heaviest.unit,
                    sys::human_bytes(bytes),
                    share_text,
                    heavy_hint,
                    coverage
                ),
            });
        }
    } else if summary.running > 0 {
        notes.push(Note {
            level: NoteLevel::Good,
            text: "Per-service memory is not available: systemd memory accounting is off on this system, so the list shows no sizes. That is a reporting gap, not a problem with the services.".to_string(),
        });
    }

    let unrecognized: Vec<&ServiceEntry> = running.iter().filter(|e| e.note.is_none()).collect();
    if !unrecognized.is_empty() {
        let shown: Vec<&str> = unrecognized
            .iter()
            .take(5)
            .map(|e| e.unit.as_str())
            .collect();
        let rest = unrecognized.len().saturating_sub(shown.len());
        let names = if rest > 0 {
            format!("{} and {} more", shown.join(", "), rest)
        } else {
            shown.join(", ")
        };
        notes.push(Note {
            level: NoteLevel::Good,
            text: format!(
                "{} running service(s) are not in the clinic's knowledge base ({}). That is normal for software you installed yourself. `systemctl status <name>` shows what each one is and when it started.",
                unrecognized.len(),
                names
            ),
        });
    }

    if summary.enabled_not_running > 0 {
        notes.push(Note {
            level: NoteLevel::Good,
            text: format!(
                "{} service(s) are set to start at boot but are not running now ({}). Many start on demand, woken by a socket, a timer, or another service, so stopped does not mean broken. The timers check in `clinic check` flags the scheduled jobs that will never fire.",
                summary.enabled_not_running,
                name_list(enabled_not_running, summary.enabled_not_running, 5)
            ),
        });
    }

    if summary.failed == 0 && !memory_look {
        notes.push(Note {
            level: NoteLevel::Good,
            text: "Nothing stands out: no failed services, and the running set is the usual system machinery plus your session.".to_string(),
        });
    }

    let verdict = if summary.failed > 0 || memory_look {
        "Worth a look"
    } else {
        "All quiet"
    };
    (verdict.to_string(), notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILES: &str = "\
cups.service                                enabled         enabled
dbus.service                                static          -
docker.service                              enabled         enabled
getty@.service                              static          -
hatch-execd.service                         enabled         enabled
masked-thing.service                        masked          enabled
old-oneshot.service                         enabled         enabled
pipewire.service                            disabled        disabled
sshd.service                                enabled         enabled
systemd-journald.service                    static          -
timed-wake.service                          enabled         enabled
alias-of-dbus.service                       alias           -
broken.service                              enabled         enabled
";
    const UNITS: &str = "\
cups.service loaded inactive dead CUPS Scheduler
dbus.service loaded active running D-Bus System Message Bus
docker.service loaded active running Docker Application Container Engine
hatch-execd.service loaded active running hatch-execd
old-oneshot.service loaded active exited One-shot setup job
sshd.service loaded failed failed OpenSSH server daemon
systemd-journald.service loaded active running Journal Service
timed-wake.service loaded inactive dead Wake on schedule
broken.service error inactive dead broken.service
gone.service not-found inactive dead gone.service
";
    const SHOW: &str = "\
Id=docker.service
Description=Docker Application Container Engine
ActiveState=active
SubState=running
UnitFileState=enabled
MainPID=812
MemoryCurrent=1288490188
CPUUsageNSec=754000000000

Id=systemd-journald.service
Description=Journal Service
ActiveState=active
SubState=running
UnitFileState=static
MainPID=17
MemoryCurrent=[not set]
CPUUsageNSec=417325000

Id=dbus.service
Description=D-Bus System Message Bus
ActiveState=active
SubState=running
UnitFileState=static
MainPID=0
MemoryCurrent=8388608
CPUUsageNSec=[not set]

Id=sshd.service
Description=OpenSSH server daemon
ActiveState=failed
SubState=failed
UnitFileState=enabled
MainPID=0
MemoryCurrent=[not set]
CPUUsageNSec=1000000

Id=cups.service
Description=CUPS Scheduler
ActiveState=inactive
SubState=dead
UnitFileState=enabled
MainPID=0
MemoryCurrent=[not set]
CPUUsageNSec=[not set]
";

    fn system_input() -> ScopeInput<'static> {
        ScopeInput {
            unit_files: Some(FILES),
            units: Some(UNITS),
            show: Some(SHOW),
        }
    }

    #[test]
    fn parses_unit_files_skipping_alias_and_templates() {
        let files = parse_unit_files(FILES);
        assert_eq!(files.len(), 11);
        assert!(files
            .iter()
            .any(|(n, s)| n == "cups.service" && s == "enabled"));
        assert!(!files.iter().any(|(n, _)| n == "alias-of-dbus.service"));
        assert!(!files.iter().any(|(n, _)| n == "getty@.service"));
    }

    #[test]
    fn parses_units_with_descriptions() {
        let rows = parse_units(UNITS);
        assert_eq!(rows.len(), 10);
        let docker = rows.iter().find(|r| r.unit == "docker.service").unwrap();
        assert_eq!(docker.active, "active");
        assert_eq!(
            docker.description.as_deref(),
            Some("Docker Application Container Engine")
        );
        let gone = rows.iter().find(|r| r.unit == "gone.service").unwrap();
        assert!(gone.description.is_none());
    }

    #[test]
    fn parses_show_blocks() {
        let shown = parse_show(SHOW);
        assert_eq!(shown.len(), 5);
        let docker = &shown["docker.service"];
        assert_eq!(docker.main_pid, Some(812));
        assert_eq!(docker.memory_bytes, Some(1288490188));
        assert!((docker.cpu_seconds.unwrap() - 754.0).abs() < 0.001);
        let journald = &shown["systemd-journald.service"];
        assert!(journald.memory_bytes.is_none());
        let dbus = &shown["dbus.service"];
        assert!(dbus.main_pid.is_none());
        assert!(dbus.cpu_seconds.is_none());
    }

    #[test]
    fn classifies_every_state() {
        let report = collect_from(
            system_input(),
            ScopeInput::default(),
            Some(16 * 1024 * 1024 * 1024),
            &ServicesOptions::default(),
        );
        let s = &report.summary;
        assert_eq!(s.installed, 11);
        assert_eq!(s.running, 4);
        assert_eq!(s.running_system, 4);
        assert_eq!(s.finished, 1);
        assert_eq!(s.enabled_at_boot, 7);
        assert_eq!(s.enabled_not_running, 2);
        assert_eq!(s.failed, 2);
        assert_eq!(s.masked, 1);
        assert_eq!(s.memory_known, 2);
        assert_eq!(s.memory_total_bytes, Some(1288490188 + 8388608));
        assert_eq!(report.verdict, "Worth a look");
        // Failed: the failed unit and the load-error unit, by name.
        let failed: Vec<&str> = report.failed.iter().map(|e| e.unit.as_str()).collect();
        assert_eq!(failed, vec!["broken.service", "sshd.service"]);
        // Enabled but stopped: cups and timed-wake; the finished
        // one-shot is not "not running", it ran.
        let stopped: Vec<&str> = report
            .enabled_not_running
            .iter()
            .map(|e| e.unit.as_str())
            .collect();
        assert_eq!(stopped, vec!["cups.service", "timed-wake.service"]);
        // The broken unit file is named in the read.
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("refused to load 1")));
        // The user scope could not be read; the report says so.
        assert_eq!(report.unavailable.len(), 1);
        assert!(report.unavailable[0].contains("user session"));
    }

    #[test]
    fn running_sorts_heaviest_first_nulls_last() {
        let report = collect_from(
            system_input(),
            ScopeInput::default(),
            Some(16 * 1024 * 1024 * 1024),
            &ServicesOptions::default(),
        );
        let order: Vec<&str> = report.running.iter().map(|e| e.unit.as_str()).collect();
        assert_eq!(
            order,
            vec![
                "docker.service",
                "dbus.service",
                "hatch-execd.service",
                "systemd-journald.service"
            ]
        );
        assert_eq!(report.running[0].note.as_deref(), Some("containers"));
        assert!(report.running[0].starts_at_boot);
        assert_eq!(report.running[0].state, ServiceState::Running);
        // hatch-execd is unknown to the knowledge base: note null,
        // and the read says so without alarm.
        assert!(report.running[2].note.is_none());
        assert!(report
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Good && n.text.contains("hatch-execd.service")));
    }

    #[test]
    fn top_caps_running_with_hidden_count() {
        let report = collect_from(
            system_input(),
            ScopeInput::default(),
            Some(16 * 1024 * 1024 * 1024),
            &ServicesOptions { top: 2 },
        );
        assert_eq!(report.running.len(), 2);
        assert_eq!(report.hidden_running, 2);
    }

    #[test]
    fn heavy_service_is_worth_a_look() {
        // 1.2 GB of 4 GB total is over the 25 percent line.
        let report = collect_from(
            system_input(),
            ScopeInput::default(),
            Some(4 * 1024 * 1024 * 1024),
            &ServicesOptions::default(),
        );
        assert!(report
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Look && n.text.contains("docker.service")));
    }

    #[test]
    fn quiet_system_is_all_quiet() {
        let files = "dbus.service static -\nsystemd-journald.service static -\n";
        let units = "dbus.service loaded active running D-Bus System Message Bus\nsystemd-journald.service loaded active running Journal Service\n";
        let report = collect_from(
            ScopeInput {
                unit_files: Some(files),
                units: Some(units),
                show: None,
            },
            ScopeInput::default(),
            None,
            &ServicesOptions::default(),
        );
        assert_eq!(report.verdict, "All quiet");
        assert_eq!(report.summary.running, 2);
        assert!(report.summary.memory_total_bytes.is_none());
        // No memory figures anywhere: the read explains the gap.
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("memory accounting is off")));
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("Nothing stands out")));
    }

    #[test]
    fn no_systemd_anywhere() {
        let report = collect_from(
            ScopeInput::default(),
            ScopeInput::default(),
            None,
            &ServicesOptions::default(),
        );
        assert_eq!(report.verdict, "No service data");
        assert!(report.running.is_empty());
        assert_eq!(report.summary.installed, 0);
        assert_eq!(report.unavailable.len(), 1);
    }

    #[test]
    fn user_scope_merges_with_scope_tags() {
        let files = "pipewire.service enabled enabled\nwireplumber.service enabled enabled\n";
        let units = "pipewire.service loaded active running PipeWire Multimedia Service\nwireplumber.service loaded active running Multimedia Service Session Manager\n";
        let report = collect_from(
            ScopeInput {
                unit_files: Some("dbus.service static -\n"),
                units: Some("dbus.service loaded active running D-Bus System Message Bus\n"),
                show: None,
            },
            ScopeInput {
                unit_files: Some(files),
                units: Some(units),
                show: None,
            },
            None,
            &ServicesOptions::default(),
        );
        assert_eq!(report.summary.running, 3);
        assert_eq!(report.summary.running_user, 2);
        assert!(report.unavailable.is_empty());
        let pipewire = report
            .running
            .iter()
            .find(|e| e.unit == "pipewire.service")
            .unwrap();
        assert_eq!(pipewire.scope, ServiceScope::User);
        assert_eq!(pipewire.note.as_deref(), Some("audio (PipeWire)"));
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("2 from your session")));
    }

    #[test]
    fn mem_total_parses() {
        assert_eq!(
            parse_mem_total("MemTotal:       16384000 kB\nMemFree: 1 kB\n"),
            Some(16384000 * 1024)
        );
        assert!(parse_mem_total("MemFree: 1 kB\n").is_none());
        assert!(parse_mem_total("MemTotal: 0 kB\n").is_none());
    }

    #[test]
    fn descriptions_are_cleaned_and_capped() {
        let long = format!("x{}", "y".repeat(300));
        let units = format!("a.service loaded active running {}\n", long);
        let rows = parse_units(&units);
        assert_eq!(rows[0].description.as_ref().unwrap().chars().count(), 160);
        let esc = parse_units("a.service loaded active running \u{1b}[31mred\u{1b}[0m\n");
        assert!(!esc[0].description.as_ref().unwrap().contains('\u{1b}'));
    }
}
