//! Text rendering for the `vitals`, `logs`, `net`, `space`, `boot`,
//! `services`, `packages`, `users`, `hardware`, `history`, `jobs`,
//! and `config` commands.
//!
//! Each report explains itself first, then shows numbers. The wording
//! rules match the rest of the clinic: plain language, specific numbers,
//! no alarm for its own sake.

use std::path::Path;

use clinic_core::boot::BootReport;
use clinic_core::config::{legacy_config_path, primary_config_path};
use clinic_core::hardware::{DiskKind, HardwareReport};
use clinic_core::history::HistoryReport;
use clinic_core::jobs::{CronSource, JobsReport, TimerJob};
use clinic_core::logdigest::{priority_label, LogDigest};
use clinic_core::net::NetReport;
use clinic_core::packages::{PackageEntry, PackagesReport};
use clinic_core::services::ServiceScope;
use clinic_core::services::{ServiceEntry, ServicesReport};
use clinic_core::space::SpaceReport;
use clinic_core::sys;
use clinic_core::users::{PasswordStatus, UserEntry, UsersReport};
use clinic_core::vitals::{human_uptime, state_label, ProcessInfo, VitalsReport};
use clinic_core::{Config, ScoreCategory};

pub fn render_vitals(report: &VitalsReport) -> String {
    let mut out = String::new();
    out.push_str("Linux Clinic vitals: how your machine is doing right now.\n");
    out.push_str(&format!("{}\n\n", report.generated_at));

    out.push_str(&format!("Overall: {}\n", report.verdict));
    out.push_str("The read:\n");
    for note in &report.notes {
        out.push_str(&format!("  [{}] {}\n", note.level.label(), note.text));
    }
    out.push('\n');

    if let Some(cpu) = &report.cpu {
        let model = cpu.model.as_deref().unwrap_or("Processor");
        out.push_str(&format!("Processor: {} ({} cores)\n", model, cpu.cores));
        out.push_str(&format!(
            "  Busy: {:.0}% (programs {:.0}%, system {:.0}%, waiting on storage {:.0}%), sampled over {}ms\n",
            cpu.busy_percent, cpu.user_percent, cpu.system_percent, cpu.iowait_percent, cpu.sample_ms
        ));
    }
    if let Some(load) = &report.load {
        out.push_str(&format!(
            "  Load: {:.2} / {:.2} / {:.2} (last 1, 5, 15 minutes), {} running of {} tasks\n",
            load.one, load.five, load.fifteen, load.running, load.total_tasks
        ));
    }
    if let Some(uptime) = report.uptime_seconds {
        out.push_str(&format!("  Up: {}\n", human_uptime(uptime)));
    }
    if let Some(p) = &report.pressure {
        let fmt = |v: Option<f64>| match v {
            Some(v) => format!("{:.1}%", v),
            None => "n/a".to_string(),
        };
        out.push_str(&format!(
            "  Waiting time (last 10s): processor {}, memory {}, storage {}\n",
            fmt(p.cpu_some_avg10),
            fmt(p.memory_some_avg10),
            fmt(p.io_some_avg10)
        ));
    }
    if report.cpu.is_some() || report.load.is_some() {
        out.push('\n');
    }

    if let Some(mem) = &report.memory {
        out.push_str(&format!(
            "Memory: {} available of {} ({:.0}%)\n",
            sys::human_bytes(mem.available_bytes),
            sys::human_bytes(mem.total_bytes),
            mem.available_percent()
        ));
        out.push_str(&format!(
            "  In use: {}, of which cache and buffers: {}\n",
            sys::human_bytes(mem.used_bytes),
            sys::human_bytes(mem.cached_bytes)
        ));
        if mem.swap_total_bytes > 0 {
            out.push_str(&format!(
                "  Swap: {} of {} used ({:.0}%)\n",
                sys::human_bytes(mem.swap_used_bytes),
                sys::human_bytes(mem.swap_total_bytes),
                mem.swap_used_percent()
            ));
        } else {
            out.push_str("  Swap: none configured\n");
        }
        out.push('\n');
    }

    if report.temperatures.is_empty() {
        out.push_str("Temperatures: no readable sensors on this system.\n\n");
    } else {
        out.push_str("Temperatures:\n");
        for t in &report.temperatures {
            out.push_str(&format!("  {}: {:.0} C\n", t.label, t.celsius));
        }
        out.push('\n');
    }

    if !report.top_cpu.is_empty() {
        out.push_str("Top processes by processor use (100% is one full core):\n");
        out.push_str(&process_table(&report.top_cpu));
        out.push('\n');
    }
    if !report.top_memory.is_empty() {
        out.push_str("Top processes by memory use:\n");
        out.push_str(&process_table(&report.top_memory));
        out.push('\n');
    }

    if !report.unavailable.is_empty() {
        out.push_str("Not available on this system:\n");
        for u in &report.unavailable {
            out.push_str(&format!("  - {}\n", u));
        }
        out.push('\n');
    }

    out.push_str("Vitals only reads system state; it changes nothing. For problems and safe fixes, run `clinic check`.\n");
    out
}

fn process_table(processes: &[ProcessInfo]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "  {:>7} {:>6} {:>6} {:>9} {:>7}  {}\n",
        "PID", "CPU%", "Share", "Memory", "Threads", "Process"
    ));
    for p in processes {
        out.push_str(&format!(
            "  {:>7} {:>5.1}% {:>5.1}% {:>9} {:>7}  {} ({})\n",
            p.pid,
            p.cpu_percent,
            p.cpu_share_percent,
            sys::human_bytes(p.rss_bytes),
            p.threads,
            truncate(&p.command, 56),
            state_label(&p.state)
        ));
    }
    out
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max.saturating_sub(3)).collect();
        format!("{}...", cut)
    }
}

pub fn render_logs(digest: &LogDigest) -> String {
    let mut out = String::new();
    out.push_str("Linux Clinic logs: recent system errors, grouped so repeats count once.\n");
    out.push_str(&format!(
        "Source: {} ({}) | Window: {} | {}\n\n",
        digest.source.label(),
        digest.source_detail,
        digest.window,
        digest.generated_at
    ));

    if digest.groups.is_empty() {
        out.push_str("No error groups to show.\n\n");
    } else {
        out.push_str(&format!(
            "Found {} error entries in {} distinct issue(s):\n\n",
            digest.total_errors,
            digest.groups.len() + digest.hidden_groups
        ));
        for g in &digest.groups {
            out.push_str(&format!(
                "[{}] {}: {} (x{})\n",
                priority_label(g.worst_priority),
                g.unit,
                g.signature,
                g.count
            ));
            out.push_str(&format!(
                "  first {} | last {}\n",
                g.first_seen, g.last_seen
            ));
            out.push_str(&format!("  sample: {}\n", g.sample));
            out.push_str(&format!("  hint: {}\n", g.hint));
            if let Some(cmd) = &g.suggested_command {
                out.push_str(&format!("  try: {}\n", cmd));
            }
            out.push('\n');
        }
    }

    if !digest.notes.is_empty() {
        out.push_str("Notes:\n");
        for n in &digest.notes {
            out.push_str(&format!("  - {}\n", n));
        }
        out.push('\n');
    }

    if !digest.unavailable.is_empty() {
        out.push_str("Not available on this system:\n");
        for u in &digest.unavailable {
            out.push_str(&format!("  - {}\n", u));
        }
        out.push('\n');
    }

    out.push_str("Suggested commands are printed for you to run; the clinic never runs them. Narrow the view with --unit <name> or widen it with --since.\n");
    out
}

pub fn render_net(report: &NetReport) -> String {
    let mut out = String::new();
    out.push_str("Linux Clinic net: what is listening, what is connected, and whether that looks expected.\n");
    out.push_str(&format!("{}\n\n", report.generated_at));

    out.push_str(&format!("Listening ports ({}):\n", report.listeners.len()));
    if report.listeners.is_empty() {
        out.push_str("  None. Nothing is accepting incoming connections.\n");
    }
    for l in &report.listeners {
        let service = l.service.as_deref().unwrap_or("unrecognized service");
        let process = match &l.process {
            Some(p) => format!(", {} (pid {})", p.name, p.pid),
            None => ", owner not named".to_string(),
        };
        out.push_str(&format!(
            "  {} {}:{} {}, {} [{}]\n",
            l.proto.label(),
            l.address,
            l.port,
            service,
            process.trim_start_matches(", "),
            l.verdict
        ));
        out.push_str(&format!("      {}: {}\n", l.scope.label(), l.explanation));
    }
    out.push('\n');

    out.push_str(&format!(
        "Active connections ({}):\n",
        report.connections.len() + report.hidden_connections
    ));
    if report.connections.is_empty() {
        out.push_str("  None right now.\n");
    }
    for c in &report.connections {
        let process = match &c.process {
            Some(p) => format!("{} (pid {})", p.name, p.pid),
            None => "owner not named".to_string(),
        };
        out.push_str(&format!(
            "  {} {} -> {} ({}) {}, {}\n",
            c.proto.label(),
            c.local,
            c.remote,
            c.remote_kind,
            c.state,
            process
        ));
    }
    if report.hidden_connections > 0 {
        out.push_str(&format!(
            "  ... and {} more. Raise --limit to see them.\n",
            report.hidden_connections
        ));
    }
    out.push('\n');

    if !report.other_states.is_empty() {
        out.push_str("Other connection states:\n");
        for s in &report.other_states {
            out.push_str(&format!("  {} x{}: {}\n", s.state, s.count, s.explanation));
        }
        out.push('\n');
    }

    if !report.interfaces.is_empty() {
        out.push_str("Interfaces (traffic since boot):\n");
        for i in &report.interfaces {
            out.push_str(&format!(
                "  {}: received {}, sent {}\n",
                i.name,
                sys::human_bytes(i.received_bytes),
                sys::human_bytes(i.sent_bytes)
            ));
        }
        out.push('\n');
    }

    if !report.notes.is_empty() {
        out.push_str("Notes:\n");
        for n in &report.notes {
            out.push_str(&format!("  - {}\n", n));
        }
        out.push('\n');
    }

    if !report.unavailable.is_empty() {
        out.push_str("Not available on this system:\n");
        for u in &report.unavailable {
            out.push_str(&format!("  - {}\n", u));
        }
        out.push('\n');
    }

    out.push_str(
        "Net only reads the kernel's socket tables; it sends no traffic and changes nothing.\n",
    );
    out
}

pub fn render_space(report: &SpaceReport) -> String {
    let mut out = String::new();
    out.push_str("Linux Clinic space: where the disk space went, explained.\n");
    out.push_str(&format!(
        "Scanned: {} | {}\n\n",
        report.root, report.generated_at
    ));

    out.push_str(&format!("Overall: {}\n", report.verdict));
    out.push_str("The read:\n");
    for note in &report.notes {
        out.push_str(&format!("  [{}] {}\n", note.level.label(), note.text));
    }
    out.push('\n');

    if let Some(fs) = &report.filesystem {
        out.push_str(&format!(
            "Filesystem: {} on {}: {} used of {} ({:.0}%), {} free\n",
            fs.source,
            fs.mount_point,
            sys::human_bytes(fs.used_bytes),
            sys::human_bytes(fs.total_bytes),
            fs.use_percent,
            sys::human_bytes(fs.available_bytes)
        ));
    }
    out.push_str(&format!(
        "Scanned total: {} in {} file(s), {} folder(s), {} link(s) not followed\n",
        sys::human_bytes(report.scanned_bytes),
        report.files,
        report.directories,
        report.symlinks
    ));
    if report.unreadable > 0 {
        out.push_str(&format!(
            "  {} entr{} could not be read, so the total is a floor.\n",
            report.unreadable,
            if report.unreadable == 1 { "y" } else { "ies" }
        ));
    }
    if report.truncated {
        out.push_str("  The scan stopped at the entry limit; totals are a floor.\n");
    }
    out.push('\n');

    if !report.breakdown.is_empty() {
        out.push_str("Biggest places (top level of the scanned folder):\n");
        for e in &report.breakdown {
            out.push_str(&format!(
                "  {:>9} {:>5.1}%  {} ({}, {} file(s))\n",
                sys::human_bytes(e.bytes),
                e.percent_of_scanned,
                e.name,
                e.kind.label(),
                e.files
            ));
            out.push_str(&format!("      {}\n", e.explanation));
        }
        if report.hidden_breakdown_entries > 0 {
            out.push_str(&format!(
                "  ... and {} more. Raise --top to see them.\n",
                report.hidden_breakdown_entries
            ));
        }
        out.push('\n');
    }

    if !report.categories.is_empty() {
        out.push_str("Grouped by kind (every byte in exactly one group):\n");
        for c in &report.categories {
            out.push_str(&format!(
                "  {:>9} {:>5.1}%  {}\n",
                sys::human_bytes(c.bytes),
                c.percent_of_scanned,
                c.category.label()
            ));
            out.push_str(&format!("      {}\n", c.explanation));
        }
        out.push('\n');
    }

    if !report.largest_files.is_empty() {
        out.push_str("Largest single files:\n");
        for f in &report.largest_files {
            let when = match f.modified_unix {
                Some(ts) => format!(", changed {}", sys::format_date(ts)),
                None => String::new(),
            };
            out.push_str(&format!(
                "  {:>9} {:>5.1}%  {}{}\n",
                sys::human_bytes(f.bytes),
                f.percent_of_scanned,
                truncate(&f.path, 90),
                when
            ));
            out.push_str(&format!("      {}\n", f.note));
        }
        out.push('\n');
    }

    if !report.unavailable.is_empty() {
        out.push_str("Not available on this system:\n");
        for u in &report.unavailable {
            out.push_str(&format!("  - {}\n", u));
        }
        out.push('\n');
    }

    out.push_str("Space only reads folder sizes; it changes nothing and never deletes. For safe fixes with previews and undo, run `clinic check`.\n");
    out.push_str("Sizes are apparent file sizes. A sparse file can occupy less on disk; the filesystem line above is the disk truth.\n");
    out
}

/// Boot times span milliseconds to minutes. The shared
/// human_seconds rounds everything under a minute to one decimal,
/// which turns a 55ms unit into "0.0s"; boot lists keep the
/// milliseconds systemd reported.
fn fmt_duration(seconds: f64) -> String {
    if seconds < 1.0 {
        format!("{}ms", (seconds * 1000.0).round() as u64)
    } else {
        sys::human_seconds(seconds)
    }
}

pub fn render_boot(report: &BootReport) -> String {
    let mut out = String::new();
    out.push_str("Linux Clinic boot: how this boot went, and where the time went.\n");
    out.push_str(&format!("{}\n\n", report.generated_at));

    out.push_str(&format!("Overall: {}\n", report.verdict));
    out.push_str("The read:\n");
    for note in &report.notes {
        out.push_str(&format!("  [{}] {}\n", note.level.label(), note.text));
    }
    out.push('\n');

    if !report.phases.is_empty() {
        match report.total_seconds {
            Some(total) => out.push_str(&format!("Boot phases (total {}):\n", fmt_duration(total))),
            None => out.push_str("Boot phases (no full total reported):\n"),
        }
        for p in &report.phases {
            out.push_str(&format!(
                "  {:<24} {:>9} {:>5.1}%\n",
                p.phase.label(),
                fmt_duration(p.seconds),
                p.percent_of_total
            ));
            out.push_str(&format!("      {}\n", p.explanation));
        }
        out.push('\n');
    }

    if let (Some(target), Some(reached)) = (&report.target, report.target_reached_seconds) {
        out.push_str(&format!(
            "{} was reached {} into the services phase.\n",
            target,
            fmt_duration(reached)
        ));
    }
    if let Some(state) = &report.system_state {
        out.push_str(&format!("System state: {}\n", state));
    }
    if report.target.is_some() || report.system_state.is_some() {
        out.push('\n');
    }

    if !report.slowest.is_empty() {
        out.push_str(&format!(
            "Slowest units ({} measured; times overlap because units start in parallel):\n",
            report.units_measured
        ));
        for u in &report.slowest {
            let share = if u.percent_of_userspace > 0.0 {
                format!(", {:.0}% of the services phase", u.percent_of_userspace)
            } else {
                String::new()
            };
            out.push_str(&format!(
                "  {:>9}  {}{}\n",
                fmt_duration(u.seconds),
                u.unit,
                share
            ));
            if let Some(note) = &u.note {
                out.push_str(&format!("      {}\n", note));
            }
        }
        if report.hidden_units > 0 {
            out.push_str(&format!(
                "  ... and {} more. Raise --top to see them.\n",
                report.hidden_units
            ));
        }
        out.push('\n');
    }

    if !report.critical_chain.is_empty() {
        out.push_str("Critical chain (the units the boot waited on, in order):\n");
        for (i, step) in report.critical_chain.iter().enumerate() {
            let took = match step.start_seconds {
                Some(s) => format!(", took {}", fmt_duration(s)),
                None => String::new(),
            };
            out.push_str(&format!(
                "  {:>2}. {} ready at {}{}\n",
                i + 1,
                step.unit,
                fmt_duration(step.active_at_seconds),
                took
            ));
        }
        out.push('\n');
    }

    if !report.failed_units.is_empty() {
        out.push_str(&format!(
            "Failed units ({}): {}\n\n",
            report.failed_units.len(),
            report.failed_units.join(", ")
        ));
    }

    if !report.unavailable.is_empty() {
        out.push_str("Not available on this system:\n");
        for u in &report.unavailable {
            out.push_str(&format!("  - {}\n", u));
        }
        out.push('\n');
    }

    out.push_str("Boot only reads systemd's timing records; it changes nothing. For the units that are safe to disable, with previews and undo, run `clinic check`.\n");
    out
}

fn service_line(entry: &ServiceEntry) -> String {
    let mut facts: Vec<String> = vec![entry.scope.label().to_string()];
    if let Some(bytes) = entry.memory_bytes {
        facts.push(sys::human_bytes(bytes));
    }
    if let Some(pid) = entry.main_pid {
        facts.push(format!("pid {}", pid));
    }
    if let Some(cpu) = entry.cpu_seconds {
        if cpu >= 1.0 {
            facts.push(format!("cpu {} since start", sys::human_seconds(cpu)));
        }
    }
    if entry.starts_at_boot {
        facts.push(
            match entry.scope {
                clinic_core::services::ServiceScope::System => "starts at boot",
                clinic_core::services::ServiceScope::User => "starts at login",
            }
            .to_string(),
        );
    }
    format!("  {} ({})\n", entry.unit, facts.join(", "))
}

fn service_explanation(entry: &ServiceEntry) -> Option<String> {
    // The clinic's plain words first; systemd's own description
    // when the clinic does not know the unit.
    entry.note.clone().or_else(|| entry.description.clone())
}

pub fn render_services(report: &ServicesReport) -> String {
    let mut out = String::new();
    out.push_str("Linux Clinic services: what is running, and what each service does.\n");
    out.push_str(&format!("{}\n\n", report.generated_at));

    out.push_str(&format!("Overall: {}\n", report.verdict));
    out.push_str("The read:\n");
    for note in &report.notes {
        out.push_str(&format!("  [{}] {}\n", note.level.label(), note.text));
    }
    out.push('\n');

    let s = &report.summary;
    out.push_str(&format!(
        "Installed service files: {}. Running: {} ({} system, {} user session). Finished one-shot jobs: {}. Set to start at boot: {}. Masked: {}.\n\n",
        s.installed, s.running, s.running_system, s.running_user, s.finished, s.enabled_at_boot,
        s.masked
    ));

    if !report.running.is_empty() {
        let order = if s.memory_known > 0 {
            "heaviest first where memory is known"
        } else {
            "by name; no memory figures reported"
        };
        out.push_str(&format!("Running now ({}):\n", order));
        for entry in &report.running {
            out.push_str(&service_line(entry));
            if let Some(text) = service_explanation(entry) {
                out.push_str(&format!("      {}\n", text));
            }
        }
        if report.hidden_running > 0 {
            out.push_str(&format!(
                "  ... and {} more. Raise --top to see them.\n",
                report.hidden_running
            ));
        }
        out.push('\n');
    }

    if !report.enabled_not_running.is_empty() {
        out.push_str(&format!(
            "Set to start at boot, not running now ({}; many start on demand):\n",
            s.enabled_not_running
        ));
        for entry in &report.enabled_not_running {
            out.push_str(&service_line(entry));
            if let Some(text) = service_explanation(entry) {
                out.push_str(&format!("      {}\n", text));
            }
        }
        if report.hidden_enabled_not_running > 0 {
            out.push_str(&format!(
                "  ... and {} more.\n",
                report.hidden_enabled_not_running
            ));
        }
        out.push('\n');
    }

    if !report.failed.is_empty() {
        out.push_str(&format!("Failed services ({}):\n", s.failed));
        for entry in &report.failed {
            out.push_str(&service_line(entry));
            if let Some(text) = service_explanation(entry) {
                out.push_str(&format!("      {}\n", text));
            }
        }
        if report.hidden_failed > 0 {
            out.push_str(&format!("  ... and {} more.\n", report.hidden_failed));
        }
        out.push('\n');
    }

    if !report.unavailable.is_empty() {
        out.push_str("Not available on this system:\n");
        for u in &report.unavailable {
            out.push_str(&format!("  - {}\n", u));
        }
        out.push('\n');
    }

    out.push_str("Services only reads systemd's service records; it changes nothing. For failed services with restart fixes, and timers that never fire, run `clinic check`.\n");
    out
}

fn package_line(entry: &PackageEntry) -> String {
    let mut facts: Vec<String> = Vec::new();
    if let Some(bytes) = entry.size_bytes {
        facts.push(sys::human_bytes(bytes));
    } else {
        facts.push("size not reported".to_string());
    }
    if let Some(version) = &entry.version {
        facts.push(version.clone());
    }
    match entry.manual {
        Some(true) => facts.push("chosen by you".to_string()),
        Some(false) => facts.push("dependency".to_string()),
        None => {}
    }
    format!("  {} ({})\n", entry.name, facts.join(", "))
}

pub fn render_packages(report: &PackagesReport) -> String {
    let mut out = String::new();
    out.push_str("Linux Clinic packages: what is installed, and what it takes up.\n");
    out.push_str(&format!("{}\n\n", report.generated_at));

    out.push_str(&format!("Overall: {}\n", report.verdict));
    out.push_str("The read:\n");
    for note in &report.notes {
        out.push_str(&format!("  [{}] {}\n", note.level.label(), note.text));
    }
    out.push('\n');

    let s = &report.summary;
    let mut summary_parts: Vec<String> = vec![format!("Installed: {}", s.installed)];
    if let Some(bytes) = s.total_size_bytes {
        summary_parts.push(format!("total size {}", sys::human_bytes(bytes)));
    }
    if let (Some(manual), Some(deps)) = (s.manual_count, s.dependency_count) {
        summary_parts.push(format!("chosen by you {}, dependencies {}", manual, deps));
    }
    if let Some(cache) = s.cache_bytes {
        summary_parts.push(format!("download cache {}", sys::human_bytes(cache)));
    }
    out.push_str(&format!(
        "{} ({} on {}).\n\n",
        summary_parts.join(". "),
        manager_label(report.package_manager),
        report.distro_name
    ));

    if !report.biggest.is_empty() {
        out.push_str("Biggest packages:\n");
        for entry in &report.biggest {
            out.push_str(&package_line(entry));
            if let Some(text) = &entry.note {
                out.push_str(&format!("      {}\n", text));
            }
        }
        if report.hidden_biggest > 0 {
            out.push_str(&format!(
                "  ... and {} more. Raise --top to see them.\n",
                report.hidden_biggest
            ));
        }
        out.push('\n');
    }

    if !report.orphans.is_empty() {
        let count = s.orphan_count.unwrap_or(report.orphans.len());
        out.push_str(&format!(
            "Orphan packages ({}; installed as dependencies, needed by nothing now):\n",
            count
        ));
        for entry in &report.orphans {
            out.push_str(&package_line(entry));
            if let Some(text) = &entry.note {
                out.push_str(&format!("      {}\n", text));
            }
        }
        if report.hidden_orphans > 0 {
            out.push_str(&format!("  ... and {} more.\n", report.hidden_orphans));
        }
        out.push('\n');
    }

    if !report.updates.is_empty() {
        let count = s.pending_updates.unwrap_or(report.updates.len());
        let security = match s.security_updates {
            Some(n) if n > 0 => format!(" ({} security)", n),
            _ => String::new(),
        };
        out.push_str(&format!("Updates waiting ({}{}):\n", count, security));
        for name in &report.updates {
            out.push_str(&format!("  {}\n", name));
        }
        if report.hidden_updates > 0 {
            out.push_str(&format!("  ... and {} more.\n", report.hidden_updates));
        }
        out.push('\n');
    }

    if !report.unavailable.is_empty() {
        out.push_str("Not available on this system:\n");
        for u in &report.unavailable {
            out.push_str(&format!("  - {}\n", u));
        }
        out.push('\n');
    }

    out.push_str("Packages only reads the package manager's local records; it changes nothing and refreshes nothing. For the cache cleanup and the orphan removal commands, with previews and undo where they apply, run `clinic check`.\n");
    out
}

pub fn render_users(report: &UsersReport) -> String {
    let mut out = String::new();
    out.push_str("Linux Clinic users: who can log in, and who holds the keys.\n");
    out.push_str(&format!("{}\n\n", report.generated_at));

    out.push_str(&format!("Overall: {}\n", report.verdict));
    out.push_str("The read:\n");
    for note in &report.notes {
        out.push_str(&format!("  [{}] {}\n", note.level.label(), note.text));
    }
    out.push('\n');

    let root_text = if report.root_accounts == 1 {
        "root".to_string()
    } else {
        format!("{} root-power accounts", report.root_accounts)
    };
    out.push_str(&format!(
        "Accounts: {} in the account list ({} people with user ids {} to {}, {} system accounts, {}).\n\n",
        report.accounts_total,
        report.human_accounts,
        report.uid_min,
        report.uid_max,
        report.system_accounts,
        root_text
    ));

    if !report.users.is_empty() {
        out.push_str("Personal accounts (and root):\n");
        for entry in &report.users {
            out.push_str(&user_line(entry));
            out.push_str(&format!(
                "      {}\n",
                user_details(entry, report.generated_at_unix)
            ));
        }
        if report.hidden_users > 0 {
            out.push_str(&format!(
                "  ... and {} more personal accounts.\n",
                report.hidden_users
            ));
        }
        out.push('\n');
    }

    if !report.system_login_shells.is_empty() {
        out.push_str("System accounts with a login shell:\n");
        for entry in &report.system_login_shells {
            out.push_str(&format!(
                "  {} (user id {}, shell {}, password {})\n",
                entry.name,
                entry.uid,
                entry.shell,
                password_words(entry.password_status)
            ));
        }
        if report.hidden_system_login_shells > 0 {
            out.push_str(&format!(
                "  ... and {} more.\n",
                report.hidden_system_login_shells
            ));
        }
        out.push('\n');
    }

    if !report.root_equivalent_group_members.is_empty() {
        out.push_str("Container-runtime groups (root by another road):\n");
        for member in &report.root_equivalent_group_members {
            out.push_str(&format!("  {} ({})\n", member.user, member.group));
        }
        out.push('\n');
    }

    if let Some(failed) = &report.failed_logins {
        if failed.sampled == 0 {
            out.push_str("Failed logins: none recorded.\n\n");
        } else {
            let top = match &failed.top_user {
                Some(user) if failed.top_user_count > 1 => {
                    format!(", most aimed at {} ({})", user, failed.top_user_count)
                }
                _ => String::new(),
            };
            out.push_str(&format!(
                "Failed logins: {} in the most recent {} records{}.\n\n",
                failed.sampled, failed.sample_limit, top
            ));
        }
    }

    if !report.unavailable.is_empty() {
        out.push_str("Not available on this system:\n");
        for u in &report.unavailable {
            out.push_str(&format!("  - {}\n", u));
        }
        out.push('\n');
    }

    out.push_str("Users only reads local account files and login records; it changes nothing. Password hashes are never read into the report, only whether a password is set, locked, or empty. For SSH key permissions and other fixable findings, run `clinic check`.\n");
    out
}

pub fn render_hardware(report: &HardwareReport) -> String {
    let mut out = String::new();
    out.push_str("Linux Clinic hardware: what this machine is made of.\n");
    out.push_str(&format!("{}\n\n", report.generated_at));

    out.push_str(&format!("Overall: {}\n", report.verdict));
    out.push_str("The read:\n");
    for note in &report.notes {
        out.push_str(&format!("  [{}] {}\n", note.level.label(), note.text));
    }
    out.push('\n');

    if report.system.is_some() || report.kernel.is_some() {
        out.push_str("Machine:\n");
        if let Some(system) = &report.system {
            let name = match (&system.vendor, &system.product) {
                (Some(vendor), Some(product)) => {
                    let squash = |s: &str| {
                        s.chars()
                            .filter(|c| c.is_alphanumeric())
                            .collect::<String>()
                            .to_lowercase()
                    };
                    if squash(product) == squash(vendor) {
                        vendor.clone()
                    } else if product.to_lowercase().starts_with(&vendor.to_lowercase()) {
                        product.clone()
                    } else {
                        format!("{} {}", vendor, product)
                    }
                }
                (Some(vendor), None) => vendor.clone(),
                (None, Some(product)) => product.clone(),
                (None, None) => "Unknown system".to_string(),
            };
            let chassis = match &system.chassis {
                Some(chassis) => format!(" ({})", chassis.to_lowercase()),
                None => String::new(),
            };
            out.push_str(&format!("  {}{}\n", name, chassis));
            if let Some(board) = &system.board {
                out.push_str(&format!("  Board: {}\n", board));
            }
            if let Some(vm) = &system.virtual_machine {
                out.push_str(&format!("  Virtual machine: {}\n", vm));
            }
            match (&system.firmware_version, &system.firmware_date) {
                (Some(version), Some(date)) => {
                    out.push_str(&format!("  Firmware: {} ({})\n", version, date))
                }
                (Some(version), None) => out.push_str(&format!("  Firmware: {}\n", version)),
                (None, Some(date)) => out.push_str(&format!("  Firmware: dated {}\n", date)),
                (None, None) => {}
            }
        }
        if let Some(kernel) = &report.kernel {
            let arch = match &kernel.architecture {
                Some(arch) => format!(" ({})", arch),
                None => String::new(),
            };
            out.push_str(&format!("  Kernel: {}{}\n", kernel.version, arch));
        }
        out.push('\n');
    }

    if let Some(cpu) = &report.cpu {
        let model = cpu.model.as_deref().unwrap_or("Processor");
        out.push_str(&format!("Processor: {}\n", model));
        let mut parts: Vec<String> = Vec::new();
        if let Some(cores) = cpu.physical_cores {
            parts.push(format!(
                "{} core{}",
                cores,
                if cores == 1 { "" } else { "s" }
            ));
        }
        parts.push(format!(
            "{} thread{}",
            cpu.threads,
            if cpu.threads == 1 { "" } else { "s" }
        ));
        if let Some(mhz) = cpu.max_mhz {
            parts.push(format!("up to {}", clock_words(mhz)));
        }
        out.push_str(&format!("  {}\n\n", parts.join(", ")));
    }

    if let Some(memory) = &report.memory {
        out.push_str(&format!(
            "Memory: {}\n",
            sys::human_bytes(memory.total_bytes)
        ));
        if memory.swap_total_bytes > 0 {
            out.push_str(&format!(
                "  Swap: {}\n",
                sys::human_bytes(memory.swap_total_bytes)
            ));
        } else {
            out.push_str("  Swap: none\n");
        }
        out.push('\n');
    }

    if !report.disks.is_empty() {
        out.push_str("Storage:\n");
        for disk in &report.disks {
            let model = match &disk.model {
                Some(model) => format!(" - {}", model),
                None => String::new(),
            };
            let mut tags: Vec<String> = vec![kind_words(disk.kind).to_string()];
            if disk.holds_system {
                tags.push("holds the system".to_string());
            }
            if disk.removable {
                tags.push("removable".to_string());
            }
            out.push_str(&format!(
                "  {}{}, {}, {}\n",
                disk.name,
                model,
                sys::human_bytes(disk.size_bytes),
                tags.join(", ")
            ));
        }
        if report.hidden_disks > 0 {
            out.push_str(&format!(
                "  ... and {} more storage devices.\n",
                report.hidden_disks
            ));
        }
        out.push('\n');
    }

    if !report.graphics.is_empty() {
        out.push_str("Graphics:\n");
        for gpu in &report.graphics {
            let name = match &gpu.name {
                Some(name) => name.clone(),
                None => format!("{} graphics", gpu.vendor),
            };
            let driver = match &gpu.driver {
                Some(driver) => format!("driver: {}", driver),
                None => "no driver in use".to_string(),
            };
            out.push_str(&format!("  {} ({})\n", name, driver));
            if let Some(note) = &gpu.note {
                out.push_str(&format!("      {}\n", note));
            }
        }
        if report.hidden_graphics > 0 {
            out.push_str(&format!(
                "  ... and {} more graphics devices.\n",
                report.hidden_graphics
            ));
        }
        out.push('\n');
    }

    if !report.unavailable.is_empty() {
        out.push_str("Not available on this system:\n");
        for u in &report.unavailable {
            out.push_str(&format!("  - {}\n", u));
        }
        out.push('\n');
    }

    out.push_str("Hardware only reads the kernel's own records (/proc and /sys) and changes nothing. Serial numbers are never read. For drive health warnings, run `clinic check`; for live load, run `clinic vitals`.\n");
    out
}

pub fn render_history(report: &HistoryReport) -> String {
    let mut out = String::new();
    out.push_str("Linux Clinic history: how this machine's health has moved.\n");
    out.push_str(&format!("{}\n\n", report.generated_at));

    out.push_str(&format!("Overall: {}\n", report.verdict));
    out.push_str("The read:\n");
    for note in &report.notes {
        out.push_str(&format!("  [{}] {}\n", note.level.label(), note.text));
    }
    out.push('\n');

    if let Some(summary) = &report.summary {
        out.push_str(&format!(
            "Score trend: {}  {} -> {} ({:+}) over {} checkups, average {:.1}, best {}, worst {}\n",
            report.sparkline,
            summary.first_score,
            summary.latest_score,
            summary.score_change,
            report.checkups_count,
            summary.average_score,
            summary.best_score,
            summary.worst_score
        ));
        out.push_str("  The blocks use a fixed 0 to 100 scale, oldest first.\n\n");
    }

    if !report.checkups.is_empty() {
        out.push_str("Recorded checkups (oldest first):\n");
        for point in &report.checkups {
            let delta = match point.score_delta {
                Some(d) => format!(" ({:+})", d),
                None => String::new(),
            };
            out.push_str(&format!(
                "  {}  {}/100 {}{}, {} finding{}\n",
                sys::format_date(point.taken_at_unix),
                point.score_total,
                point.mood.label(),
                delta,
                point.findings_count,
                if point.findings_count == 1 { "" } else { "s" }
            ));
        }
        out.push('\n');
    }

    if report.category_trend_available {
        out.push_str("Score areas, first checkup in this window to latest (points deducted):\n");
        for trend in &report.categories {
            out.push_str(&format!(
                "  {}: {} -> {} ({})\n",
                trend.category.label(),
                fmt_points(trend.first_deducted),
                fmt_points(trend.latest_deducted),
                if trend.deducted_change < 0.0 {
                    format!("{} fewer", fmt_points(-trend.deducted_change))
                } else if trend.deducted_change > 0.0 {
                    format!("{} more", fmt_points(trend.deducted_change))
                } else {
                    "unchanged".to_string()
                }
            ));
        }
        out.push('\n');
    }

    if !report.home_movers.is_empty()
        || !report.home_entered.is_empty()
        || !report.home_left.is_empty()
    {
        out.push_str("Home folders, first checkup in this window to latest:\n");
        for mover in &report.home_movers {
            let verb = if mover.change_bytes > 0 {
                format!("grew by {}", sys::human_bytes(mover.change_bytes as u64))
            } else {
                format!(
                    "shrank by {}",
                    sys::human_bytes(mover.change_bytes.unsigned_abs())
                )
            };
            out.push_str(&format!(
                "  ~{} {} ({} -> {})\n",
                mover.name,
                verb,
                sys::human_bytes(mover.first_bytes),
                sys::human_bytes(mover.latest_bytes)
            ));
        }
        if report.hidden_movers > 0 {
            out.push_str(&format!(
                "  ... and {} more folder{} moved at least 100 MB.\n",
                report.hidden_movers,
                if report.hidden_movers == 1 { "" } else { "s" }
            ));
        }
        for edge in &report.home_entered {
            out.push_str(&format!(
                "  ~{} entered the tracked set ({})\n",
                edge.name,
                sys::human_bytes(edge.bytes)
            ));
        }
        for edge in &report.home_left {
            out.push_str(&format!(
                "  ~{} left the tracked set (was {})\n",
                edge.name,
                sys::human_bytes(edge.bytes)
            ));
        }
        out.push_str(
            "  Sizes cover the tracked top folders at each checkup; a folder tracked at one end only is listed as entering or leaving, never as growing from zero.\n",
        );
        out.push('\n');
    }

    if !report.services_added.is_empty() || !report.services_removed.is_empty() {
        out.push_str("Enabled services, first checkup in this window to latest:\n");
        for svc in &report.services_added {
            out.push_str(&format!("  + {}\n", svc));
        }
        for svc in &report.services_removed {
            out.push_str(&format!("  - {}\n", svc));
        }
        out.push('\n');
    }

    if !report.ports_added.is_empty() || !report.ports_removed.is_empty() {
        out.push_str("Listening ports, first checkup in this window to latest:\n");
        for port in &report.ports_added {
            out.push_str(&format!("  + {}\n", port));
        }
        for port in &report.ports_removed {
            out.push_str(&format!("  - {}\n", port));
        }
        out.push('\n');
    }

    if !report.unavailable.is_empty() {
        out.push_str("Not available:\n");
        for u in &report.unavailable {
            out.push_str(&format!("  - {}\n", u));
        }
        out.push('\n');
    }

    out.push_str(&format!(
        "History reads the checkup snapshots the clinic keeps on this machine (the last {} checkups) and changes nothing. Text checkups, the interactive interface, and fix runs record a snapshot; `--json`, `--flex`, and card runs do not. Share the trend with `clinic history --flex`, or run `clinic check` for today's full report.\n",
        report.snapshots_kept
    ));
    out
}

pub fn render_jobs(report: &JobsReport) -> String {
    let mut out = String::new();
    out.push_str("Linux Clinic jobs: what runs on a schedule, explained.\n");
    out.push_str(&format!("{}\n\n", report.generated_at));

    out.push_str(&format!("Overall: {}\n", report.verdict));
    out.push_str("The read:\n");
    for note in &report.notes {
        out.push_str(&format!("  [{}] {}\n", note.level.label(), note.text));
    }
    out.push('\n');

    let summary = &report.summary;
    out.push_str(&format!(
        "Scheduled work: {} systemd timer{} ({} system, {} user session, {} waiting), {} cron entr{}, {} anacron entr{}",
        summary.timers,
        if summary.timers == 1 { "" } else { "s" },
        summary.timers_system,
        summary.timers_user,
        summary.timers_waiting,
        summary.cron_entries,
        if summary.cron_entries == 1 { "y" } else { "ies" },
        summary.anacron_entries,
        if summary.anacron_entries == 1 { "y" } else { "ies" },
    ));
    if let Some(queue) = &report.at_queue {
        out.push_str(&format!(
            ", {} one-off at job{}",
            queue.queued,
            if queue.queued == 1 { "" } else { "s" }
        ));
    }
    out.push_str(".\n\n");

    if !report.timers.is_empty() {
        out.push_str("Systemd timers (soonest next run first):\n");
        for timer in &report.timers {
            out.push_str(&timer_line(timer, report.generated_at_unix));
        }
        if report.hidden_timers > 0 {
            out.push_str(&format!(
                "  ... and {} more timer{} beyond the examination cap.\n",
                report.hidden_timers,
                if report.hidden_timers == 1 { "" } else { "s" }
            ));
        }
        out.push('\n');
    }

    let cron_sections: [(CronSource, &str); 4] = [
        (
            CronSource::SystemCrontab,
            "Cron, system table (/etc/crontab):",
        ),
        (CronSource::CronD, "Cron, /etc/cron.d:"),
        (CronSource::UserCrontab, "Cron, your crontab:"),
        (CronSource::RunParts, "Cron, run-parts folders:"),
    ];
    for (source, title) in cron_sections {
        let entries: Vec<_> = report.cron.iter().filter(|c| c.source == source).collect();
        if entries.is_empty() {
            continue;
        }
        out.push_str(&format!("{}\n", title));
        for entry in entries {
            let origin = match source {
                CronSource::CronD => {
                    format!("{} line {}: ", entry.source_path, entry.line.unwrap_or(0))
                }
                CronSource::RunParts => format!("{}: ", entry.source_path),
                _ => String::new(),
            };
            let user = match (&entry.user, source) {
                (Some(user), CronSource::SystemCrontab) | (Some(user), CronSource::CronD) => {
                    format!(" (as {})", user)
                }
                _ => String::new(),
            };
            out.push_str(&format!(
                "  {}{}: {}{}\n",
                origin, entry.schedule_words, entry.command, user
            ));
        }
        out.push('\n');
    }
    if report.hidden_cron > 0 {
        out.push_str(&format!(
            "  ... and {} more cron entr{} beyond the listing cap.\n\n",
            report.hidden_cron,
            if report.hidden_cron == 1 { "y" } else { "ies" }
        ));
    }
    if report.hidden_problems > 0 {
        out.push_str(&format!(
            "  ... and {} more schedule line{} cron will skip, beyond the listing cap.\n\n",
            report.hidden_problems,
            if report.hidden_problems == 1 { "" } else { "s" }
        ));
    }

    if !report.anacron.is_empty() {
        out.push_str("Anacron (jobs that catch up after downtime):\n");
        for entry in &report.anacron {
            out.push_str(&format!(
                "  {}: {} ({} minute{} after anacron checks), job {}\n",
                entry.period_words,
                entry.command,
                entry.delay_minutes,
                if entry.delay_minutes == 1 { "" } else { "s" },
                entry.job_id
            ));
        }
        if report.hidden_anacron > 0 {
            out.push_str(&format!(
                "  ... and {} more anacron entr{} beyond the listing cap.\n",
                report.hidden_anacron,
                if report.hidden_anacron == 1 {
                    "y"
                } else {
                    "ies"
                }
            ));
        }
        out.push('\n');
    }

    if let Some(queue) = &report.at_queue {
        if queue.queued > 0 {
            out.push_str("One-off at jobs:\n");
            match queue.earliest_unix {
                Some(unix) => out.push_str(&format!(
                    "  {} job{} queued; the earliest runs at {} UTC ({}).\n",
                    queue.queued,
                    if queue.queued == 1 { "" } else { "s" },
                    sys::format_datetime(unix).replace('T', " "),
                    until_words(report.generated_at_unix, unix)
                )),
                None => out.push_str(&format!(
                    "  {} job{} queued; their run times could not be converted.\n",
                    queue.queued,
                    if queue.queued == 1 { "" } else { "s" }
                )),
            }
            out.push('\n');
        }
    }

    if !report.attention.is_empty() {
        out.push_str("Worth a look:\n");
        for item in &report.attention {
            out.push_str(&format!("  - {}\n", item.text));
        }
        if report.hidden_attention > 0 {
            out.push_str(&format!(
                "  ... and {} more item{} beyond the listing cap.\n",
                report.hidden_attention,
                if report.hidden_attention == 1 {
                    ""
                } else {
                    "s"
                }
            ));
        }
        out.push('\n');
    }

    if !report.unavailable.is_empty() {
        out.push_str("Not available:\n");
        for u in &report.unavailable {
            out.push_str(&format!("  - {}\n", u));
        }
        out.push('\n');
    }

    out.push_str("Jobs only reads schedules and changes nothing. Cron next-run times are not computed: cron runs on local time, so each cron schedule is translated into words instead, while systemd timers carry exact next runs. Other users' crontabs need administrator access and are not read; only your own crontab is read, through `crontab -l`. Files in the cron folders that cron ignores (names it does not accept, run-parts files that are not executable) schedule nothing and are counted above. The fixable timer findings and their fixes stay with `clinic check`.\n");
    out
}

fn timer_line(timer: &TimerJob, now: u64) -> String {
    let mut out = String::new();
    let scope = match timer.scope {
        ServiceScope::System => "system",
        ServiceScope::User => "user session",
    };
    let description = match &timer.description {
        Some(d) => format!(" - {}", d),
        None => String::new(),
    };
    out.push_str(&format!("  {} ({}){}\n", timer.unit, scope, description));
    let triggers = match &timer.triggers {
        Some(target) => format!("runs {}", target),
        None => "runs its service".to_string(),
    };
    let schedule = match &timer.schedule_words {
        Some(words) => words.clone(),
        None => "schedule not reported by systemd".to_string(),
    };
    out.push_str(&format!("      {}; {}\n", triggers, schedule));
    let next = match timer.next_run_unix {
        Some(unix) => format!(
            "next {} UTC ({})",
            sys::format_datetime(unix).replace('T', " "),
            until_words(now, unix)
        ),
        None => "no next run scheduled".to_string(),
    };
    let last = match timer.last_run_unix {
        Some(unix) => format!("last {}", sys::format_date(unix)),
        None => "never fired".to_string(),
    };
    let state = timer_state_words(timer);
    out.push_str(&format!("      {}; {}; {}\n", next, last, state));
    out
}

fn timer_state_words(timer: &TimerJob) -> String {
    let active = timer.active_state.as_deref().unwrap_or("unknown");
    let sub = timer.sub_state.as_deref().unwrap_or("");
    let file_state = timer.unit_file_state.as_deref().unwrap_or("unknown");
    let enabled_words = match file_state {
        "enabled" | "enabled-runtime" => "enabled (starts at boot)",
        "disabled" => "disabled",
        "static" => "static (started by other units)",
        "masked" => "masked (blocked on purpose)",
        "indirect" => "indirect (enabled through another unit)",
        other => other,
    };
    if sub.is_empty() || sub == active {
        format!("state: {}, {}", active, enabled_words)
    } else {
        format!("state: {} ({}), {}", active, sub, enabled_words)
    }
}

fn until_words(now: u64, then: u64) -> String {
    if then <= now {
        return "due now".to_string();
    }
    let delta = then - now;
    if delta < 3600 {
        let minutes = delta.div_ceil(60);
        format!(
            "in {} minute{}",
            minutes,
            if minutes == 1 { "" } else { "s" }
        )
    } else if delta < 86_400 {
        let hours = delta / 3600;
        format!("in {} hour{}", hours, if hours == 1 { "" } else { "s" })
    } else {
        let days = delta / 86_400;
        format!("in {} day{}", days, if days == 1 { "" } else { "s" })
    }
}

fn fmt_points(points: f32) -> String {
    if (points.fract()).abs() < 0.05 {
        format!("{:.0}", points)
    } else {
        format!("{:.1}", points)
    }
}

fn kind_words(kind: DiskKind) -> &'static str {
    match kind {
        DiskKind::Nvme => "NVMe drive",
        DiskKind::Ssd => "SSD",
        DiskKind::Hdd => "spinning hard drive",
        DiskKind::Flash => "flash storage (SD or eMMC)",
        DiskKind::Virtual => "virtual disk",
        DiskKind::Unknown => "disk",
    }
}

fn clock_words(mhz: u64) -> String {
    if mhz >= 1000 {
        let ghz = mhz as f64 / 1000.0;
        if (ghz.fract()).abs() < 0.05 {
            format!("{:.0} GHz", ghz)
        } else {
            format!("{:.1} GHz", ghz)
        }
    } else {
        format!("{} MHz", mhz)
    }
}

fn user_line(entry: &UserEntry) -> String {
    let mut parts: Vec<String> = Vec::new();
    if entry.uid == 0 {
        parts.push("full control (root account)".to_string());
    } else if entry.is_administrator {
        parts.push(format!("administrator ({})", entry.admin_via.join(", ")));
    } else if entry.limited_sudo {
        parts.push("limited sudo (specific commands)".to_string());
    }
    if entry.can_log_in {
        if parts.is_empty() {
            parts.push("can log in".to_string());
        }
    } else {
        parts.push(format!("cannot log in (shell {})", entry.shell));
    }
    let full = match &entry.full_name {
        Some(name) if name != &entry.name => format!(" ({})", name),
        _ => String::new(),
    };
    format!("  {}{} - {}\n", entry.name, full, parts.join(", "))
}

fn user_details(entry: &UserEntry, now: u64) -> String {
    let mut parts: Vec<String> = Vec::new();
    match entry.password_status {
        PasswordStatus::Set => {
            let changed = match entry.password_last_change_unix {
                Some(unix) => format!(" (changed {})", sys::format_date(unix)),
                None => String::new(),
            };
            parts.push(format!("password set{}", changed));
        }
        PasswordStatus::Locked => parts.push("password locked".to_string()),
        PasswordStatus::Empty => parts.push("NO PASSWORD (empty)".to_string()),
        PasswordStatus::Unknown => parts.push("password status unknown".to_string()),
    }
    if entry.password_expired {
        parts.push("password expired".to_string());
    }
    if let Some(expires) = entry.account_expires_unix {
        if expires <= now {
            parts.push(format!("account expired {}", sys::format_date(expires)));
        } else {
            parts.push(format!("account expires {}", sys::format_date(expires)));
        }
    }
    if entry.passwordless_root == Some(true) {
        parts.push("sudo without a password".to_string());
    } else if entry.passwordless_sudo == Some(true) {
        parts.push("some sudo commands without a password".to_string());
    }
    match entry.last_login_unix {
        Some(unix) => {
            let from = match &entry.last_login_from {
                Some(from) => format!(" from {}", from),
                None => String::new(),
            };
            parts.push(format!("last login {}{}", relative_time(now, unix), from));
        }
        None => parts.push("no recorded login".to_string()),
    }
    if entry.logged_in_now {
        if entry.sessions_now > 1 {
            parts.push(format!("logged in now ({} sessions)", entry.sessions_now));
        } else {
            parts.push("logged in now".to_string());
        }
    }
    let home_note = if !entry.home_exists {
        " (missing)"
    } else if entry.home_owned_by_user == Some(false) {
        " (belongs to another user)"
    } else {
        ""
    };
    parts.push(format!("home {}{}", entry.home, home_note));
    parts.join("; ")
}

fn password_words(status: PasswordStatus) -> &'static str {
    match status {
        PasswordStatus::Set => "set",
        PasswordStatus::Locked => "locked",
        PasswordStatus::Empty => "empty (no password)",
        PasswordStatus::Unknown => "unknown",
    }
}

fn relative_time(now: u64, then: u64) -> String {
    if then > now {
        return "in the future (the clock differs)".to_string();
    }
    let diff = now - then;
    if diff < 3600 {
        "less than an hour ago".to_string()
    } else if diff < 86_400 {
        let hours = diff / 3600;
        if hours == 1 {
            "an hour ago".to_string()
        } else {
            format!("{} hours ago", hours)
        }
    } else if diff < 2 * 86_400 {
        "yesterday".to_string()
    } else if diff < 90 * 86_400 {
        format!("{} days ago", diff / 86_400)
    } else {
        format!("on {}", sys::format_date(then))
    }
}

fn manager_label(pm: clinic_core::PackageManager) -> &'static str {
    match pm {
        clinic_core::PackageManager::Pacman => "pacman",
        clinic_core::PackageManager::Apt => "apt",
        clinic_core::PackageManager::Dnf => "dnf",
        clinic_core::PackageManager::Zypper => "zypper",
        clinic_core::PackageManager::Apk => "apk",
        clinic_core::PackageManager::Unknown => "unknown package manager",
    }
}

pub fn render_config(config: &Config, override_path: Option<&Path>) -> String {
    let mut out = String::new();
    out.push_str("Linux Clinic configuration\n\n");

    if let Some(path) = override_path {
        out.push_str(&format!(
            "Config file (from --config): {} ({})\n",
            path.display(),
            if path.exists() { "present" } else { "missing" }
        ));
    } else {
        let primary = primary_config_path();
        let legacy = legacy_config_path();
        out.push_str(&format!(
            "Primary file: {} ({})\n",
            primary.display(),
            if primary.exists() {
                "present"
            } else {
                "not created yet"
            }
        ));
        out.push_str(&format!(
            "Legacy file: {} ({})\n",
            legacy.display(),
            if legacy.exists() {
                "present, still read and layered under the primary file"
            } else {
                "absent"
            }
        ));
    }

    if !config.load_warnings.is_empty() {
        out.push_str("Warnings:\n");
        for w in &config.load_warnings {
            out.push_str(&format!("  - {}\n", w));
        }
    }
    if config.loaded_from.is_empty() {
        out.push_str("Loaded: built-in defaults (no config file found)\n");
    } else {
        let list: Vec<String> = config
            .loaded_from
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        out.push_str(&format!("Loaded: {}\n", list.join(", ")));
    }
    out.push('\n');

    out.push_str("Effective settings:\n");
    if config.ignored_checks.is_empty() {
        out.push_str("  Ignored checks: none\n");
    } else {
        out.push_str(&format!(
            "  Ignored checks: {}\n",
            config.ignored_checks.join(", ")
        ));
    }
    if config.protected_paths.is_empty() {
        out.push_str("  Protected paths: none\n");
    } else {
        let list: Vec<String> = config
            .protected_paths
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        out.push_str(&format!("  Protected paths: {}\n", list.join(", ")));
    }
    out.push_str(&format!(
        "  Trash directory: {} ({})\n",
        config.trash_dir().display(),
        if config.trash_dir.is_some() {
            "configured"
        } else {
            "default"
        }
    ));

    out.push_str(&format!(
        "  Score weights ({}):\n",
        if config.weights_custom() {
            "custom, scaled to add up to 100"
        } else {
            "defaults"
        }
    ));
    for cat in ScoreCategory::all() {
        out.push_str(&format!(
            "    {:<20} {:.1}\n",
            cat.label(),
            config.effective_weight(cat)
        ));
    }

    let t = &config.thresholds;
    out.push_str("  Thresholds:\n");
    out.push_str(&format!("    journal cap: {} MiB\n", t.journal_cap_mb));
    out.push_str(&format!(
        "    journal report floor: {}\n",
        sys::human_bytes(t.journal_min_report_bytes)
    ));
    out.push_str(&format!(
        "    dev artifact age: {} days\n",
        t.artifact_age_days
    ));
    out.push_str(&format!(
        "    giant file: {} untouched for {} days\n",
        sys::human_bytes(t.giant_file_bytes),
        t.giant_age_days
    ));
    out.push_str(&format!("    trash age: {} days\n", t.trash_age_days));
    out.push_str(&format!(
        "    cache hog floor: {}\n",
        sys::human_bytes(t.cache_hog_min_bytes)
    ));
    out.push('\n');

    out.push_str("Create a starter file with every option explained: clinic config --init\n");
    out.push_str("Check ids for ignored_checks are listed in CHECKS.md.\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::jobs::{
        collect_from as jobs_collect_from, AtInput, CronDirInput, JobsInput, JobsProbes,
        RunPartsInput, RunPeriod, SourceText, TimerListInput, TimerScopeInput, UserCrontabInput,
    };
    use clinic_core::logdigest::{build_digest, LogEntry, LogSource};
    use clinic_core::net::{collect_from as net_collect_from, NetOptions};
    use clinic_core::vitals::{collect_from as vitals_collect_from, VitalsOptions};

    #[test]
    fn vitals_render_shows_verdict_and_processes() {
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        std::fs::create_dir_all(proc_root.join("42")).unwrap();
        std::fs::write(
            proc_root.join("stat"),
            "cpu  1000 20 500 8000 100 0 50 0 0 0\ncpu0 500 10 250 4000 50 0 25 0 0 0\ncpu1 500 10 250 4000 50 0 25 0 0 0\n",
        )
        .unwrap();
        std::fs::write(
            proc_root.join("meminfo"),
            "MemTotal: 16384000 kB\nMemAvailable: 8192000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
        )
        .unwrap();
        std::fs::write(proc_root.join("loadavg"), "0.50 0.40 0.30 1/100 999\n").unwrap();
        std::fs::write(proc_root.join("uptime"), "7200.0 10000.0\n").unwrap();
        std::fs::write(
            proc_root.join("42").join("stat"),
            "42 (fixture) S 1 42 42 0 -1 0 10 0 0 0 100 50 0 0 20 0 3 0 100 1000000 1000",
        )
        .unwrap();
        std::fs::write(proc_root.join("42").join("status"), "VmRSS: 51200 kB\n").unwrap();
        std::fs::write(proc_root.join("42").join("cmdline"), "fixture\0--serve\0").unwrap();

        let report = vitals_collect_from(
            &proc_root,
            &dir.path().join("sys"),
            &VitalsOptions {
                top: 5,
                sample_ms: 0,
            },
        );
        let text = render_vitals(&report);
        assert!(text.contains("Overall: Comfortable"));
        assert!(text.contains("Top processes by processor use"));
        assert!(text.contains("fixture --serve"));
        assert!(text.contains("Memory:"));
        assert!(text.contains("no readable sensors"));
    }

    #[test]
    fn logs_render_shows_groups_hints_and_commands() {
        let entries = vec![
            LogEntry {
                timestamp_unix: Some(1000),
                timestamp_text: "t1".into(),
                unit: "app.service".into(),
                priority: 3,
                message: "write failed: No space left on device".into(),
            },
            LogEntry {
                timestamp_unix: Some(2000),
                timestamp_text: "t2".into(),
                unit: "app.service".into(),
                priority: 3,
                message: "write failed: No space left on device".into(),
            },
        ];
        let digest = build_digest(entries, LogSource::Journal, "test".into(), "w".into(), 12);
        let text = render_logs(&digest);
        assert!(text.contains("(x2)"));
        assert!(text.contains("hint:"));
        assert!(text.contains("try: clinic check"));
        assert!(text.contains("never runs them"));
    }

    #[test]
    fn net_render_shows_verdicts() {
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        std::fs::create_dir_all(proc_root.join("net")).unwrap();
        std::fs::write(
            proc_root.join("net").join("tcp"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 44444 1 0000000000000000 100 0 0 10 0\n",
        )
        .unwrap();
        let report = net_collect_from(&proc_root, &NetOptions::default());
        let text = render_net(&report);
        assert!(text.contains("6379"));
        assert!(text.contains("worth a look"));
        assert!(text.contains("No network traffic was sent"));
    }

    #[test]
    fn space_render_shows_breakdown_and_groups() {
        use clinic_core::space::{collect_from as space_collect_from, SpaceOptions};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join(".cache/app")).unwrap();
        std::fs::write(root.join(".cache/app/blob.bin"), vec![1u8; 3000]).unwrap();
        std::fs::create_dir_all(root.join("Downloads")).unwrap();
        std::fs::write(root.join("Downloads/movie.mp4"), vec![1u8; 2000]).unwrap();

        let report = space_collect_from(root, &SpaceOptions::default(), None);
        let text = render_space(&report);
        assert!(text.contains("where the disk space went"));
        assert!(text.contains("Biggest places"));
        assert!(text.contains(".cache"));
        assert!(text.contains("Grouped by kind"));
        assert!(text.contains("Caches"));
        assert!(text.contains("Largest single files"));
        assert!(text.contains("movie.mp4"));
        assert!(text.contains("never deletes"));
        assert!(text.contains("Filesystem totals could not be read"));
    }

    #[test]
    fn boot_render_shows_phases_units_and_chain() {
        use clinic_core::boot::{collect_from as boot_collect_from, BootOptions};
        let report = boot_collect_from(
            Some("Startup finished in 3.112s (firmware) + 2.001s (loader) + 4.5s (kernel) + 14.9s (userspace) = 24.513s\ngraphical.target reached after 14.213s in userspace.\n"),
            Some("  6.123s cups.service\n  12.0s NetworkManager-wait-online.service\n"),
            Some("graphical.target @14.213s\n\u{2514}\u{2500}NetworkManager-wait-online.service @12.000s +11.900s\n"),
            Some("running"),
            Some(""),
            &BootOptions::default(),
        );
        let text = render_boot(&report);
        assert!(text.contains("how this boot went"));
        assert!(text.contains("Boot phases (total 24.5s)"));
        assert!(text.contains("Firmware"));
        assert!(text.contains("graphical.target was reached"));
        assert!(text.contains("Slowest units (2 measured"));
        assert!(text.contains("NetworkManager-wait-online.service"));
        assert!(text.contains("the printing system"));
        assert!(text.contains("Critical chain"));
        assert!(text.contains("changes nothing"));
    }

    #[test]
    fn services_render_shows_running_and_failed() {
        use clinic_core::services::{
            collect_from as services_collect_from, ScopeInput, ServicesOptions,
        };
        let report = services_collect_from(
            ScopeInput {
                unit_files: Some("docker.service enabled enabled\ncups.service enabled enabled\nsshd.service enabled enabled\n"),
                units: Some("docker.service loaded active running Docker Application Container Engine\ncups.service loaded inactive dead CUPS Scheduler\nsshd.service loaded failed failed OpenSSH server daemon\n"),
                show: Some("Id=docker.service\nDescription=Docker Application Container Engine\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=812\nMemoryCurrent=1288490188\nCPUUsageNSec=754000000000\n"),
            },
            ScopeInput::default(),
            Some(16 * 1024 * 1024 * 1024),
            &ServicesOptions::default(),
        );
        let text = render_services(&report);
        assert!(text.contains("what is running"));
        assert!(text.contains("Overall: Worth a look"));
        assert!(text.contains("Running now (heaviest first"));
        assert!(text.contains("docker.service (system, 1.2 GB, pid 812"));
        assert!(text.contains("containers"));
        assert!(text.contains("Set to start at boot, not running now (1;"));
        assert!(text.contains("the printing system"));
        assert!(text.contains("Failed services (1):"));
        assert!(text.contains("sshd.service"));
        assert!(text.contains("changes nothing"));
    }

    #[test]
    fn packages_render_shows_biggest_orphans_and_updates() {
        use clinic_core::packages::{
            collect_from as packages_collect_from, PackagesInput, PackagesOptions,
        };
        use clinic_core::DistroInfo;
        let distro =
            DistroInfo::parse("NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n");
        let report = packages_collect_from(
            &distro,
            PackagesInput {
                inventory: Some("ii \ttexlive-full\t900000\t2023.1\tall\nii \tlibssl3t64\t6000\t3.0.13-1\tamd64\n"),
                manual: Some("texlive-full\n"),
                orphans: Some("Remv libssl3t64 [3.0]\n"),
                updates: Some("Listing...\nopenssl/noble-security 3.0 amd64 [upgradable from: 2.9]\n"),
                ..Default::default()
            },
            &PackagesOptions::default(),
        );
        let text = render_packages(&report);
        assert!(text.contains("what is installed"));
        assert!(text.contains("Overall: Worth a look"));
        assert!(text.contains("Installed: 2"));
        assert!(text.contains("Biggest packages:"));
        assert!(text.contains("texlive-full (879 MB, 2023.1, chosen by you)"));
        assert!(text.contains("Orphan packages (1;"));
        assert!(text.contains("libssl3t64"));
        assert!(text.contains("shared library"));
        assert!(text.contains("Updates waiting (1 (1 security))"));
        assert!(text.contains("changes nothing"));
    }

    #[test]
    fn users_render_shows_accounts_and_keys() {
        use clinic_core::users::{collect_from as users_collect_from, UserProbes, UsersInput};
        fn shell_exists(shell: &str) -> bool {
            matches!(shell, "/bin/bash" | "/usr/sbin/nologin")
        }
        fn home_state(home: &str, _uid: u32) -> (bool, Option<bool>) {
            if home == "/home/bob" {
                (false, None)
            } else {
                (true, Some(true))
            }
        }
        let probes = UserProbes {
            shell_exists: &shell_exists,
            home_state: &home_state,
        };
        let report = users_collect_from(
            UsersInput {
                passwd: Some(
                    "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice Liddell,,,:/home/alice:/bin/bash\nbob:x:1001:1001:Bob:/home/bob:/bin/bash\n",
                ),
                group: Some("root:x:0:\nsudo:x:27:alice\nalice:x:1000:\nbob:x:1001:\n"),
                shadow: Some(
                    "root:*::0:99999:7:::\nalice:$6$h:20700:0:99999:7:::\nbob::20600:0:99999:7:::\n",
                ),
                sudoers: Some("%sudo ALL=(ALL:ALL) ALL\n"),
                sudoers_present: true,
                lastlog: Some(
                    "Username Port From Latest\nalice pts/0 laptop Sun Dec  6 01:23:45 +0000 2026\nbob **Never logged in**\n",
                ),
                who: Some("alice pts/0 2026-12-07 01:30 (laptop)\n"),
                lastb: Some("\nbtmp begins Sun Dec  6 22:12:12 2026\n"),
                now_unix: 1_796_601_600,
                ..Default::default()
            },
            &probes,
        );
        let text = render_users(&report);
        assert!(
            text.contains("who can log in, and who holds the keys"),
            "{}",
            text
        );
        assert!(text.contains("Overall: Worth a look"), "{}", text);
        assert!(text.contains("Accounts: 3 in the account list"), "{}", text);
        assert!(
            text.contains("alice (Alice Liddell) - administrator (sudoers group rule)"),
            "{}",
            text
        );
        assert!(
            text.contains("password set (changed 2026-09-04)"),
            "{}",
            text
        );
        assert!(text.contains("last login"), "{}", text);
        assert!(text.contains("logged in now"), "{}", text);
        assert!(text.contains("NO PASSWORD (empty)"), "{}", text);
        assert!(text.contains("home /home/bob (missing)"), "{}", text);
        assert!(text.contains("Failed logins: none recorded."), "{}", text);
        assert!(text.contains("never read into the report"), "{}", text);
    }

    #[test]
    fn hardware_render_shows_machine_and_parts() {
        use clinic_core::hardware::{
            collect_from as hardware_collect_from, DiskInput, DmiInput, HardwareInput, PciInput,
        };
        let report = hardware_collect_from(HardwareInput {
            cpuinfo: Some(
                "processor\t: 0\nmodel name\t: Intel(R) Core(TM) i7-12700K CPU @ 3.60GHz\nphysical id\t: 0\ncore id\t: 0\ncpu cores\t: 1\nflags\t\t: fpu avx2\n".to_string(),
            ),
            meminfo: Some("MemTotal: 33554432 kB\nSwapTotal: 8388608 kB\n".to_string()),
            mounts: Some("/dev/nvme0n1p2 / ext4 rw 0 0\n".to_string()),
            osrelease: Some("6.8.0-45-generic".to_string()),
            architecture: Some("x86_64".to_string()),
            max_freq_khz: Some(5_000_000),
            dmi: DmiInput {
                sys_vendor: Some("LENOVO".to_string()),
                product_name: Some("ThinkPad X1 Carbon Gen 11".to_string()),
                bios_version: Some("N32ET76W".to_string()),
                bios_date: Some("03/15/2024".to_string()),
                chassis_type: Some("10".to_string()),
                ..Default::default()
            },
            disks: vec![DiskInput {
                name: "nvme0n1".to_string(),
                size_sectors: Some(3_906_250_000),
                rotational: Some(false),
                removable: false,
                model: Some("Samsung SSD 990 PRO".to_string()),
                vendor: None,
            }],
            pci_display: vec![PciInput {
                slot: "0000:01:00.0".to_string(),
                vendor_id: "0x10de".to_string(),
                device_id: "0x2206".to_string(),
                driver: Some("nvidia".to_string()),
            }],
            lspci: Some(
                "01:00.0 \"VGA compatible controller\" \"NVIDIA Corporation\" \"GA104 [GeForce RTX 3070]\"\n".to_string(),
            ),
            now_unix: 1_796_601_600,
            ..Default::default()
        });
        let text = render_hardware(&report);
        assert!(text.contains("what this machine is made of"), "{}", text);
        assert!(text.contains("Overall: All quiet"), "{}", text);
        assert!(
            text.contains("LENOVO ThinkPad X1 Carbon Gen 11 (notebook)"),
            "{}",
            text
        );
        assert!(text.contains("Firmware: N32ET76W (2024-03-15)"), "{}", text);
        assert!(
            text.contains("Kernel: 6.8.0-45-generic (x86_64)"),
            "{}",
            text
        );
        assert!(text.contains("Processor: Intel Core i7-12700K"), "{}", text);
        assert!(text.contains("1 core, 1 thread, up to 5 GHz"), "{}", text);
        assert!(text.contains("Memory: 32.0 GB"), "{}", text);
        assert!(text.contains("Swap: 8.0 GB"), "{}", text);
        assert!(text.contains("nvme0n1 - Samsung SSD 990 PRO"), "{}", text);
        assert!(text.contains("NVMe drive, holds the system"), "{}", text);
        assert!(
            text.contains("NVIDIA GeForce RTX 3070 (driver: nvidia)"),
            "{}",
            text
        );
        assert!(text.contains("Serial numbers are never read"), "{}", text);
    }

    #[test]
    fn history_render_shows_trend_and_edges() {
        use clinic_core::history::{collect_from as history_collect_from, HistoryOptions};
        use clinic_core::snapshot::Snapshot;

        let snap = |at: u64, score: u8, findings: usize| Snapshot {
            taken_at_unix: at,
            score_total: score,
            findings_count: findings,
            home_subdir_bytes: vec![],
            enabled_services: vec![],
            listening_ports: vec![],
            categories: vec![],
        };
        let report = history_collect_from(
            vec![snap(1_795_305_600, 62, 9), snap(1_796_515_200, 91, 2)],
            1_796_601_600,
            &HistoryOptions::default(),
            vec![],
        );
        let text = render_history(&report);
        assert!(
            text.contains("how this machine's health has moved"),
            "{}",
            text
        );
        assert!(text.contains("Overall: Improving"), "{}", text);
        assert!(text.contains("Score trend:"), "{}", text);
        assert!(text.contains("62 -> 91 (+29)"), "{}", text);
        assert!(text.contains("fixed 0 to 100 scale"), "{}", text);
        assert!(text.contains("Recorded checkups"), "{}", text);
        assert!(text.contains("91/100 Thriving (+29)"), "{}", text);
        assert!(text.contains("Category trends need"), "{}", text);
        assert!(text.contains("last 20 checkups"), "{}", text);
        assert!(text.contains("clinic history --flex"), "{}", text);

        let empty = history_collect_from(vec![], 1_796_601_600, &HistoryOptions::default(), vec![]);
        let text = render_history(&empty);
        assert!(text.contains("Overall: No checkup history yet"), "{}", text);
        assert!(text.contains("Run `clinic check`"), "{}", text);
    }

    #[test]
    fn jobs_render_shows_timers_cron_and_attention() {
        let list = "Tue 2026-12-08 03:30:00 UTC 2h Mon 2026-12-07 03:30:00 UTC 1d ago backup.timer backup.service\n- - - - idle.timer idle.service\n";
        let healthy = "LoadState=loaded\nActiveState=active\nSubState=waiting\nUnitFileState=enabled\nDescription=Daily backup\nTriggers=backup.service\nTimersCalendar={ OnCalendar=*-*-* 03:30:00 ; next_elapse=Tue 2026-12-08 03:30:00 UTC }\nTimersMonotonic=\nNextElapseUSecRealtime=Tue 2026-12-08 03:30:00 UTC\nNextElapseUSecMonotonic=\nLastTriggerUSec=Mon 2026-12-07 03:30:00 UTC\n";
        let idle = healthy
            .replace("ActiveState=active", "ActiveState=inactive")
            .replace("SubState=waiting", "SubState=dead")
            .replace("backup.service", "idle.service")
            .replace(
                "NextElapseUSecRealtime=Tue 2026-12-08 03:30:00 UTC",
                "NextElapseUSecRealtime=",
            );
        let shows = [
            ("backup.timer", Some(healthy)),
            ("idle.timer", Some(idle.as_str())),
        ];
        let loads = [
            ("backup.service", Some("loaded")),
            ("idle.service", Some("loaded")),
        ];
        let daily_files = [clinic_core::jobs::RunPartsFile {
            name: "logrotate",
            regular: true,
            executable: true,
        }];
        let run_parts = [(RunPeriod::Daily, RunPartsInput::Files(&daily_files))];
        let input = JobsInput {
            now_unix: 1_796_601_600,
            boot_unix: Some(1_796_515_200),
            utc_offset_seconds: Some(0),
            system_timers: TimerScopeInput {
                list: TimerListInput::Text(list),
                shows: &shows,
                trigger_loads: &loads,
            },
            user_timers: TimerScopeInput {
                list: TimerListInput::Text(""),
                shows: &[],
                trigger_loads: &[],
            },
            system_crontab: SourceText::Text(
                "30 3 * * * root /usr/bin/backup --full\n99 3 * * * root /usr/bin/backup\n",
            ),
            cron_d: CronDirInput::Missing,
            user_crontab: UserCrontabInput::NoCrontab,
            current_user: Some("mehdi"),
            run_parts: &run_parts,
            anacrontab: SourceText::Text(
                "1 5 cron.daily /usr/sbin/logrotate /etc/logrotate.conf\n",
            ),
            at: AtInput::Output("1\tTue Dec  8 09:00:00 2026 a mehdi\n"),
        };
        let probes = JobsProbes {
            program_exists: &|path: &str| {
                path == "/usr/bin/backup" || path == "/usr/sbin/logrotate"
            },
        };
        let report = jobs_collect_from(input, &probes);
        let text = render_jobs(&report);
        assert!(text.contains("what runs on a schedule"), "{}", text);
        assert!(text.contains("Overall: Worth a look"), "{}", text);
        assert!(
            text.contains("Systemd timers (soonest next run first):"),
            "{}",
            text
        );
        assert!(
            text.contains("backup.timer (system) - Daily backup"),
            "{}",
            text
        );
        assert!(
            text.contains("runs backup.service; every day at 03:30"),
            "{}",
            text
        );
        assert!(text.contains("next 2026-12-08 03:30:00 UTC"), "{}", text);
        assert!(
            text.contains("Cron, system table (/etc/crontab):"),
            "{}",
            text
        );
        assert!(
            text.contains("every day at 03:30: /usr/bin/backup --full (as root)"),
            "{}",
            text
        );
        assert!(text.contains("Cron, run-parts folders:"), "{}", text);
        assert!(
            text.contains("Anacron (jobs that catch up after downtime):"),
            "{}",
            text
        );
        assert!(text.contains("One-off at jobs:"), "{}", text);
        assert!(text.contains("Worth a look:"), "{}", text);
        assert!(
            text.contains("idle.timer is enabled but not running"),
            "{}",
            text
        );
        assert!(
            text.contains("Cron will skip /etc/crontab line 2"),
            "{}",
            text
        );
        assert!(
            text.contains("Cron next-run times are not computed"),
            "{}",
            text
        );
        assert!(text.contains("Other users' crontabs"), "{}", text);
    }

    #[test]
    fn config_render_shows_weights_and_trash() {
        let config = Config::from_toml(
            "ignored_checks = [\"ports\"]\ntrash_dir = \"~/my-trash\"\n[score_weights]\ndisk-pressure = 50\n",
        )
        .unwrap();
        let text = render_config(&config, None);
        assert!(text.contains("Ignored checks: ports"));
        assert!(text.contains("my-trash"));
        assert!(text.contains("Disk pressure"));
        assert!(text.contains("custom"));
        assert!(text.contains("clinic config --init"));
    }
}
