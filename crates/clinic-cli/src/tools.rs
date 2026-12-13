//! Text rendering for the `vitals`, `logs`, `net`, `space`, `boot`,
//! `services`, `packages`, `users`, `hardware`, `history`, `jobs`,
//! `env`, `startup`, `bundle`, and `config` commands. The bundle renders as
//! Markdown, made to paste into a forum post or an issue.
//!
//! Each report explains itself first, then shows numbers. The wording
//! rules match the rest of the clinic: plain language, specific numbers,
//! no alarm for its own sake.

use std::path::Path;

use clinic_core::boot::BootReport;
use clinic_core::bundle::BundleReport;
use clinic_core::config::{legacy_config_path, primary_config_path};
use clinic_core::env::{EnvReport, PathEntry, PathEntryKind, PathState};
use clinic_core::firewall::{FirewallState, FirewallSummary};
use clinic_core::hardware::{DiskKind, HardwareReport};
use clinic_core::history::HistoryReport;
use clinic_core::hwhealth::{HealthVerdict, TempState};
use clinic_core::jobs::{AttentionKind, CronSource, JobsReport, TimerJob};
use clinic_core::logdigest::{priority_label, LogDigest};
use clinic_core::login_config::{LoginConfigState, LoginConfigSummary};
use clinic_core::name_lookups::{LocalhostState, LookupState, NameLookupSummary};
use clinic_core::net::NetReport;
use clinic_core::package_state::{PackageStateKind, PackageStateSummary};
use clinic_core::package_trust::{PackageTrustSummary, TrustState};
use clinic_core::packages::{PackageEntry, PackagesReport};
use clinic_core::pam_config::{PamConfigState, PamConfigSummary};
use clinic_core::services::ServiceScope;
use clinic_core::services::{ServiceEntry, ServicesReport};
use clinic_core::space::SpaceReport;
use clinic_core::ssh_server::SshServerSummary;
use clinic_core::startup::{StartupEntry, StartupReport, StartupStatus};
use clinic_core::sudo_config::{SudoConfigState, SudoConfigSummary};
use clinic_core::sys;
use clinic_core::sysusers::{SysusersState, SysusersSummary};
use clinic_core::unit_programs::{UnitProgramsState, UnitProgramsSummary};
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

    let rotation = &digest.logrotate;
    if rotation.detail != clinic_core::logrotate::NOT_COLLECTED
        && !(rotation.state == clinic_core::logrotate::LogrotateState::Healthy
            && rotation.files_total == 0)
    {
        out.push_str(&format!(
            "Log rotation: {} ({} log path(s) in {} block(s) across {} configuration file(s){}{}).\n",
            rotation.state.label(),
            rotation.paths_total,
            rotation.blocks_total,
            rotation.files_total,
            if rotation.paths_may_be_absent > 0 {
                format!(
                    ", {} allowed to be absent by missingok",
                    rotation.paths_may_be_absent
                )
            } else {
                String::new()
            },
            if rotation.unjudgeable > 0 {
                format!(", {} could not be judged", rotation.unjudgeable)
            } else {
                String::new()
            }
        ));
        for f in &rotation.faults {
            out.push_str(&format!("  - {}\n", f.detail));
        }
        if rotation.hidden_faults > 0 {
            out.push_str(&format!(
                "  ... and {} more fault(s). Run `clinic check` for the full findings.\n",
                rotation.hidden_faults
            ));
        }
        out.push('\n');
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

fn render_firewall(firewall: &FirewallSummary) -> String {
    let mut out = String::new();
    out.push_str("Firewall:\n");
    let headline = match (&firewall.tool, firewall.state) {
        (Some(tool), FirewallState::Active) => format!("{} is active", tool),
        (Some(tool), FirewallState::Inactive) => {
            format!("{} is installed but off", tool)
        }
        (_, FirewallState::NotInstalled) => "no host firewall tool found".to_string(),
        (_, FirewallState::Unknown) => "state could not be verified".to_string(),
        (None, _) => firewall.state.label().to_string(),
    };
    let policy = match &firewall.default_input_policy {
        Some(p) => format!(", default incoming policy {}", p),
        None => String::new(),
    };
    out.push_str(&format!("  {}{}.\n", headline, policy));
    if !firewall.open_ports.is_empty() {
        out.push_str(&format!(
            "  Open ports: {}.\n",
            firewall.open_ports.join(", ")
        ));
    }
    if !firewall.open_services.is_empty() {
        out.push_str(&format!(
            "  Open services: {}.\n",
            firewall.open_services.join(", ")
        ));
    }
    out.push_str(&format!("  {}\n\n", firewall.detail));
    out
}

fn render_name_lookups(name_lookups: &NameLookupSummary) -> String {
    let mut out = String::new();
    out.push_str("Name lookups (DNS):\n");
    let headline = match name_lookups.state {
        LookupState::Configured => "configured".to_string(),
        LookupState::Degraded => "partly broken".to_string(),
        LookupState::Broken => "broken".to_string(),
        LookupState::Unknown => "could not be verified".to_string(),
    };
    out.push_str(&format!("  {}.\n", headline));
    if !name_lookups.nameservers.is_empty() {
        out.push_str(&format!(
            "  Nameservers: {}.\n",
            name_lookups.nameservers.join(", ")
        ));
    }
    if !name_lookups.invalid_nameservers.is_empty() {
        out.push_str(&format!(
            "  Ignored nameserver lines (not addresses): {}.\n",
            name_lookups.invalid_nameservers.join(", ")
        ));
    }
    if !name_lookups.search_domains.is_empty() {
        out.push_str(&format!(
            "  Search domains: {}.\n",
            name_lookups.search_domains.join(", ")
        ));
    }
    if name_lookups.stub_resolver {
        let resolved = match name_lookups.resolved_active {
            Some(true) => "systemd-resolved is running",
            Some(false) => "systemd-resolved is not running",
            None => "systemd-resolved state could not be read",
        };
        out.push_str(&format!(
            "  Stub resolver 127.0.0.53 is in use; {}.\n",
            resolved
        ));
        if name_lookups.upstream_known {
            if name_lookups.upstream_dns.is_empty() {
                out.push_str("  Upstream DNS servers: none configured.\n");
            } else {
                out.push_str(&format!(
                    "  Upstream DNS servers: {}.\n",
                    name_lookups.upstream_dns.join(", ")
                ));
            }
        }
    }
    let localhost = match name_lookups.localhost {
        LocalhostState::Loopback => "localhost maps to this machine",
        LocalhostState::Missing => "localhost is missing from /etc/hosts",
        LocalhostState::WrongAddress => "localhost points away from this machine",
        LocalhostState::HostsMissing => "there is no /etc/hosts file",
        LocalhostState::Unknown => "the hosts file could not be read",
    };
    out.push_str(&format!("  Local names: {}.\n", localhost));
    out.push_str(&format!("  {}\n\n", name_lookups.detail));
    out
}

fn render_ssh_server(ssh_server: &SshServerSummary) -> String {
    let mut out = String::new();
    out.push_str("SSH server:\n");
    out.push_str(&format!("  {}.\n", ssh_server.state.label()));
    if ssh_server.config_present {
        let ports: Vec<String> = ssh_server.ports.iter().map(|p| p.to_string()).collect();
        out.push_str(&format!(
            "  Port{}: {}{}.\n",
            if ports.len() == 1 { "" } else { "s" },
            ports.join(", "),
            if ssh_server.listening {
                " (listening)"
            } else {
                " (not listening)"
            }
        ));
        out.push_str(&format!(
            "  Root sign-in: {}. Password sign-in: {}. Key sign-in: {}. Empty passwords: {}.\n",
            ssh_server.permit_root_login.label(),
            if ssh_server.password_path_sufficient {
                "a password alone can sign in"
            } else if ssh_server.password_authentication
                || ssh_server.kbd_interactive_authentication
            {
                "a password works only with a key as well"
            } else {
                "off"
            },
            if ssh_server.pubkey_authentication {
                "on"
            } else {
                "off"
            },
            if ssh_server.permit_empty_passwords {
                "permitted"
            } else {
                "refused"
            }
        ));
        if ssh_server.restrictions_present {
            out.push_str("  User or group restrictions narrow who may sign in.\n");
        }
        if ssh_server.match_blocks_present {
            out.push_str(
                "  Conditional Match sections can tighten these settings per user or address.\n",
            );
        }
        if !ssh_server.loose_host_keys.is_empty() {
            let keys: Vec<String> = ssh_server
                .loose_host_keys
                .iter()
                .map(|k| format!("{} (mode {:o})", k.path, k.mode))
                .collect();
            out.push_str(&format!(
                "  Host keys readable by other accounts: {}.\n",
                keys.join(", ")
            ));
        }
    }
    out.push_str(&format!("  {}\n\n", ssh_server.detail));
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

    out.push_str(&render_firewall(&report.firewall));

    out.push_str(&render_name_lookups(&report.name_lookups));

    out.push_str(&render_ssh_server(&report.ssh_server));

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
        "Net only reads the kernel's socket tables, the firewall's own records, and the name lookup settings; it sends no traffic, runs no test queries, and changes nothing.\n",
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

    let mounts = &report.mount_table;
    if mounts.detail != clinic_core::mount_table::NOT_COLLECTED {
        out.push_str(&format!(
            "Startup mounts (/etc/fstab): {} ({} entries, {} judged{}).\n",
            mounts.state.label(),
            mounts.entries_total,
            mounts.entries_checked,
            if mounts.entries_may_be_absent > 0 {
                format!(
                    ", {} allowed to be absent at boot",
                    mounts.entries_may_be_absent
                )
            } else {
                String::new()
            }
        ));
        for p in &mounts.problems {
            out.push_str(&format!("  - {}\n", p.detail));
        }
        if mounts.problems_hidden > 0 {
            out.push_str(&format!(
                "  ... and {} more problem(s). Run `clinic check` for the full findings.\n",
                mounts.problems_hidden
            ));
        }
        out.push('\n');
    }

    let entries = &report.boot_entries;
    if entries.detail != clinic_core::boot_entries::NOT_COLLECTED {
        out.push_str(&format!(
            "Firmware boot entries: {} ({} in boot order, {} checked{}).\n",
            entries.state.label(),
            entries.entries_in_order,
            entries.entries_checked,
            if entries.entries_unverifiable > 0 {
                format!(", {} could not be judged", entries.entries_unverifiable)
            } else {
                String::new()
            }
        ));
        for e in &entries.entries {
            out.push_str(&format!("  - {}\n", e.detail));
        }
        if entries.entries_hidden > 0 {
            out.push_str(&format!(
                "  ... and {} more entr{}. Run `clinic check` for the full findings.\n",
                entries.entries_hidden,
                if entries.entries_hidden == 1 {
                    "y"
                } else {
                    "ies"
                }
            ));
        }
        out.push('\n');
    }

    let images = &report.initramfs;
    if images.detail != clinic_core::initramfs::NOT_COLLECTED {
        out.push_str(&format!(
            "Early-boot images: {} ({} kernel(s) in /boot, {} with an image beside them).\n",
            images.state.label(),
            images.kernels_total,
            images.kernels_paired
        ));
        for f in &images.faults {
            out.push_str(&format!("  - {}\n", f.detail));
        }
        if images.hidden_faults > 0 {
            out.push_str(&format!(
                "  ... and {} more fault(s). Run `clinic check` for the full findings.\n",
                images.hidden_faults
            ));
        }
        out.push('\n');
    }

    let settings = &report.sysctl_config;
    if settings.detail != clinic_core::sysctl_config::NOT_COLLECTED {
        out.push_str(&format!(
            "Kernel settings (sysctl): {} ({} setting(s) checked in {} file(s){}).\n",
            settings.state.label(),
            settings.settings_checked,
            settings.files_checked,
            if settings.unjudgeable > 0 {
                format!(", {} could not be judged", settings.unjudgeable)
            } else {
                String::new()
            }
        ));
        for f in &settings.faults {
            let at = match f.line {
                Some(line) => format!("{} line {}", f.file, line),
                None => f.file.clone(),
            };
            out.push_str(&format!("  - {}: {}\n", at, f.detail));
        }
        if settings.hidden_faults > 0 {
            out.push_str(&format!(
                "  ... and {} more fault(s). Run `clinic check` for the full findings.\n",
                settings.hidden_faults
            ));
        }
        out.push('\n');
    }

    let modules = &report.modules_load;
    if modules.detail != clinic_core::modules_load::NOT_COLLECTED {
        out.push_str(&format!(
            "Boot module requests: {} ({} module request(s) checked in {} file(s){}).\n",
            modules.state.label(),
            modules.modules_checked,
            modules.files_checked,
            if modules.unjudgeable > 0 {
                format!(", {} could not be judged", modules.unjudgeable)
            } else {
                String::new()
            }
        ));
        for f in &modules.faults {
            let at = match f.line {
                Some(line) => format!("{} line {}", f.file, line),
                None => f.file.clone(),
            };
            out.push_str(&format!("  - {}: {}\n", at, f.detail));
        }
        if modules.hidden_faults > 0 {
            out.push_str(&format!(
                "  ... and {} more fault(s). Run `clinic check` for the full findings.\n",
                modules.hidden_faults
            ));
        }
        out.push('\n');
    }

    let unlock = &report.crypttab;
    if unlock.detail != clinic_core::crypttab::NOT_COLLECTED
        && !(unlock.state == clinic_core::crypttab::CrypttabState::Healthy
            && unlock.entries_total == 0)
    {
        out.push_str(&format!(
            "Encrypted drives (/etc/crypttab): {} ({} entries, {} judged{}{}).\n",
            unlock.state.label(),
            unlock.entries_total,
            unlock.entries_checked,
            if unlock.entries_may_be_absent > 0 {
                format!(
                    ", {} allowed to be absent at boot",
                    unlock.entries_may_be_absent
                )
            } else {
                String::new()
            },
            if unlock.unjudgeable > 0 {
                format!(", {} could not be judged", unlock.unjudgeable)
            } else {
                String::new()
            }
        ));
        for f in &unlock.faults {
            out.push_str(&format!("  - {}\n", f.detail));
        }
        if unlock.hidden_faults > 0 {
            out.push_str(&format!(
                "  ... and {} more fault(s). Run `clinic check` for the full findings.\n",
                unlock.hidden_faults
            ));
        }
        out.push('\n');
    }

    let tmpfiles = &report.tmpfiles;
    if tmpfiles.detail != clinic_core::tmpfiles::NOT_COLLECTED {
        out.push_str(&format!(
            "Temporary files (tmpfiles): {} ({} entry(ies) checked in {} file(s){}).\n",
            tmpfiles.state.label(),
            tmpfiles.entries_checked,
            tmpfiles.files_checked,
            if tmpfiles.unjudgeable > 0 {
                format!(", {} could not be judged", tmpfiles.unjudgeable)
            } else {
                String::new()
            }
        ));
        for f in &tmpfiles.faults {
            let at = match f.line {
                Some(line) => format!("{} line {}", f.file, line),
                None => f.file.clone(),
            };
            out.push_str(&format!("  - {}: {}\n", at, f.detail));
        }
        if tmpfiles.hidden_faults > 0 {
            out.push_str(&format!(
                "  ... and {} more fault(s). Run `clinic check` for the full findings.\n",
                tmpfiles.hidden_faults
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

    out.push_str(&render_unit_programs(&report.unit_programs));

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

    out.push_str("Services only reads systemd's service records and the enabled unit files; it changes nothing. For failed services with restart fixes, enabled services whose program is gone, and timers that never fire, run `clinic check`.\n");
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

    out.push_str(&render_package_state(&report.state));
    out.push_str(&render_package_trust(&report.trust));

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

    out.push_str("Packages only reads the package manager's local records, its own state audit, and the package source configuration; it changes nothing and refreshes nothing. For the cache cleanup and the orphan removal commands, with previews and undo where they apply, run `clinic check`.\n");
    out
}

fn render_unit_programs(programs: &UnitProgramsSummary) -> String {
    if programs.detail == clinic_core::unit_programs::NOT_COLLECTED {
        return String::new();
    }
    let mut out = String::new();
    out.push_str("Enabled service programs (will what starts at boot still run?):\n");
    let headline = match programs.state {
        UnitProgramsState::Healthy => "healthy".to_string(),
        UnitProgramsState::Broken => {
            let count = programs.fault_count();
            if count == 1 {
                "1 proven fault; that service cannot start until it is repaired".to_string()
            } else {
                format!(
                    "{count} proven faults; those services cannot start until they are repaired"
                )
            }
        }
        UnitProgramsState::Unknown => "could not be verified".to_string(),
    };
    out.push_str(&format!("  {}.\n", headline));
    for fault in &programs.faults {
        out.push_str(&format!(
            "  - {} ({}): {}\n",
            fault.unit,
            fault.scope.label(),
            fault.detail
        ));
    }
    if programs.hidden_faults > 0 {
        out.push_str(&format!(
            "  - and {} more in the same state\n",
            programs.hidden_faults
        ));
    }
    if programs.state == UnitProgramsState::Broken {
        out.push_str(
            "  `clinic check` names the exact repair; whether the program comes back or the service is disabled is the owner's call, so the clinic does not edit these files itself.\n",
        );
    }
    out.push_str(&format!("  {}\n\n", programs.detail));
    out
}

fn render_sudo_config(sudo: &SudoConfigSummary) -> String {
    if sudo.detail == clinic_core::sudo_config::NOT_COLLECTED {
        return String::new();
    }
    let mut out = String::new();
    out.push_str("Sudo rules (will sudo work when you reach for it?):\n");
    let headline = match sudo.state {
        SudoConfigState::Healthy => "healthy".to_string(),
        SudoConfigState::Broken => {
            let count = sudo.error_count();
            if count == 1 {
                "1 proven fault; sudo refuses commands until it is repaired".to_string()
            } else {
                format!("{count} proven faults; sudo refuses commands until they are repaired")
            }
        }
        SudoConfigState::Unknown => "could not be verified".to_string(),
    };
    out.push_str(&format!("  {}.\n", headline));
    for error in &sudo.errors {
        let at = match error.line {
            Some(line) => format!("{} line {}", error.file, line),
            None => error.file.clone(),
        };
        out.push_str(&format!("  - {}: {}\n", at, error.detail));
    }
    if sudo.hidden_errors > 0 {
        out.push_str(&format!(
            "  - and {} more; `visudo -c` lists them all\n",
            sudo.hidden_errors
        ));
    }
    if sudo.state == SudoConfigState::Broken {
        out.push_str(
            "  `clinic check` names the exact repair; the rules are repaired with visudo, which checks before it saves, so the clinic does not edit them itself.\n",
        );
    }
    out.push_str(&format!("  {}\n\n", sudo.detail));
    out
}

fn render_pam_config(pam: &PamConfigSummary) -> String {
    if pam.detail == clinic_core::pam_config::NOT_COLLECTED {
        return String::new();
    }
    let mut out = String::new();
    out.push_str("Sign-in rules (PAM) (will sign-in work?):\n");
    let headline = match pam.state {
        PamConfigState::Healthy => "healthy".to_string(),
        PamConfigState::Broken => {
            let count = pam.fault_count();
            if count == 1 {
                "1 proven fault; sign-in steps that hit it fail until it is repaired".to_string()
            } else {
                format!("{count} proven faults; sign-in steps that hit them fail until they are repaired")
            }
        }
        PamConfigState::Unknown => "could not be verified".to_string(),
    };
    out.push_str(&format!("  {}.\n", headline));
    for fault in &pam.faults {
        let at = match fault.line {
            Some(line) => format!("{} line {}", fault.file, line),
            None => fault.file.clone(),
        };
        out.push_str(&format!("  - {}: {}\n", at, fault.detail));
    }
    if pam.hidden_faults > 0 {
        out.push_str(&format!(
            "  - and {} more in the same state\n",
            pam.hidden_faults
        ));
    }
    if pam.state == PamConfigState::Broken {
        out.push_str(
            "  `clinic check` names the exact repair; PAM edits can lock out sign-in, so the clinic does not edit these files itself.\n",
        );
    }
    out.push_str(&format!("  {}\n\n", pam.detail));
    out
}

fn render_sysusers(sysusers: &SysusersSummary) -> String {
    if sysusers.detail == clinic_core::sysusers::NOT_COLLECTED {
        return String::new();
    }
    let mut out = String::new();
    out.push_str("System accounts (sysusers) (will the accounts services need be created?):\n");
    let headline = match sysusers.state {
        SysusersState::Healthy => "healthy".to_string(),
        SysusersState::Broken => {
            let count = sysusers.fault_count();
            if count == 1 {
                "1 proven fault; a system account or group is not created as written until it is repaired".to_string()
            } else {
                format!("{count} proven faults; system accounts or groups are not created as written until they are repaired")
            }
        }
        SysusersState::Unknown => "could not be verified".to_string(),
    };
    out.push_str(&format!("  {}.\n", headline));
    for fault in &sysusers.faults {
        let at = match fault.line {
            Some(line) => format!("{} line {}", fault.file, line),
            None => fault.file.clone(),
        };
        out.push_str(&format!("  - {}: {}\n", at, fault.detail));
    }
    if sysusers.hidden_faults > 0 {
        out.push_str(&format!(
            "  - and {} more in the same state\n",
            sysusers.hidden_faults
        ));
    }
    if sysusers.state == SysusersState::Broken {
        out.push_str(
            "  `clinic check` names the exact repair; these files are mostly owned by packages, so the clinic does not edit them itself.\n",
        );
    }
    out.push_str(&format!("  {}\n\n", sysusers.detail));
    out
}

fn render_login_config(login_config: &LoginConfigSummary) -> String {
    if login_config.detail == clinic_core::login_config::NOT_COLLECTED {
        return String::new();
    }
    let mut out = String::new();
    out.push_str("Account settings (can accounts be found, and what defaults do new ones get?):\n");
    let headline = match login_config.state {
        LoginConfigState::Healthy => "healthy".to_string(),
        LoginConfigState::Broken => {
            let count = login_config.fault_count();
            if count == 1 {
                "1 proven fault; an account lookup source or a new-account default does not work as written until it is repaired".to_string()
            } else {
                format!("{count} proven faults; account lookup sources or new-account defaults do not work as written until they are repaired")
            }
        }
        LoginConfigState::Unknown => "could not be verified".to_string(),
    };
    out.push_str(&format!("  {}.\n", headline));
    for fault in &login_config.faults {
        let at = match fault.line {
            Some(line) => format!("{} line {}", fault.file, line),
            None => fault.file.clone(),
        };
        out.push_str(&format!("  - {}: {}\n", at, fault.detail));
    }
    if login_config.hidden_faults > 0 {
        out.push_str(&format!(
            "  - and {} more in the same state\n",
            login_config.hidden_faults
        ));
    }
    if login_config.state == LoginConfigState::Broken {
        out.push_str(
            "  `clinic check` names the exact repair; a wrong edit to the account sources can lock every account out, so the clinic does not edit these files itself.\n",
        );
    }
    out.push_str(&format!("  {}\n\n", login_config.detail));
    out
}

fn render_package_state(state: &PackageStateSummary) -> String {
    let mut out = String::new();
    out.push_str("Package state (can the package manager still work?):\n");
    let headline = match state.state {
        PackageStateKind::Healthy => "healthy".to_string(),
        PackageStateKind::Broken => {
            let count = state.issue_count();
            if count == 1 {
                "1 bad state in the package database".to_string()
            } else {
                format!("{count} bad states in the package database")
            }
        }
        PackageStateKind::Unknown => "could not be verified".to_string(),
    };
    out.push_str(&format!("  {}.\n", headline));
    for issue in &state.issues {
        out.push_str(&format!("  - {}: {}\n", issue.subject, issue.detail));
    }
    if state.hidden_issues > 0 {
        out.push_str(&format!(
            "  - and {} more in the same state\n",
            state.hidden_issues
        ));
    }
    if state.state == PackageStateKind::Broken {
        out.push_str(
            "  `clinic check` names the exact repair for each one; the repairs ask questions only you can answer, so the clinic does not run them itself.\n",
        );
    }
    out.push_str(&format!("  {}\n\n", state.detail));
    out
}

fn render_package_trust(trust: &PackageTrustSummary) -> String {
    let mut out = String::new();
    out.push_str("Package trust (do updates prove where they came from?):\n");
    let headline = match trust.state {
        TrustState::Verified => "verified".to_string(),
        TrustState::UnsignedAccepted => {
            let count = trust.offense_count();
            if count == 1 {
                "1 source accepts unsigned packages".to_string()
            } else {
                format!("{count} sources accept unsigned packages")
            }
        }
        TrustState::Unknown => "could not be verified".to_string(),
    };
    out.push_str(&format!("  {}.\n", headline));
    for offense in &trust.offenses {
        out.push_str(&format!(
            "  - {} ({} in {})\n",
            offense.source, offense.setting, offense.file
        ));
    }
    if trust.hidden_offenses > 0 {
        out.push_str(&format!(
            "  - and {} more source(s) with the same problem\n",
            trust.hidden_offenses
        ));
    }
    if trust.state == TrustState::UnsignedAccepted {
        out.push_str(
            "  `clinic check` names the exact repair for each source; the key step and the edit belong together, so the clinic does not edit these files itself.\n",
        );
    }
    out.push_str(&format!("  {}\n\n", trust.detail));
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

    out.push_str(&render_sudo_config(&report.sudo_config));
    out.push_str(&render_pam_config(&report.pam_config));
    out.push_str(&render_sysusers(&report.sysusers));
    out.push_str(&render_login_config(&report.login_config));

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

    if report.system.is_some()
        || report.kernel.is_some()
        || report.secure_boot.state != clinic_core::secure_boot::SecureBootState::Unknown
        || report.disk_encryption.state != clinic_core::disk_encryption::EncryptionVerdict::Unknown
    {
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
        use clinic_core::secure_boot::SecureBootState;
        match report.secure_boot.state {
            SecureBootState::Enforcing => {
                out.push_str("  Secure Boot: on (the firmware verifies the boot chain)\n")
            }
            SecureBootState::Off => out.push_str("  Secure Boot: off\n"),
            SecureBootState::SetupMode => {
                out.push_str("  Secure Boot: setup mode (not enforcing)\n")
            }
            SecureBootState::NotUefi => {
                out.push_str("  Secure Boot: does not apply (no UEFI firmware)\n")
            }
            SecureBootState::Unknown => {}
        }
        use clinic_core::disk_encryption::{EncryptionVerdict, SwapEncryption};
        match report.disk_encryption.state {
            EncryptionVerdict::Encrypted => out.push_str(
                "  Disk encryption: on (a removed drive holds noise without the passphrase)\n",
            ),
            EncryptionVerdict::NotEncrypted => {
                out.push_str("  Disk encryption: off (the system disk can be read off the drive)\n")
            }
            EncryptionVerdict::PartiallyEncrypted => {
                out.push_str("  Disk encryption: partial (part of the storage is unencrypted)\n")
            }
            EncryptionVerdict::Unknown => {}
        }
        if report.disk_encryption.swap == SwapEncryption::NotEncrypted {
            out.push_str("  Swap encryption: off (copies of memory can be read off the disk)\n");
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

    let rules = &report.udev_rules;
    if rules.detail != clinic_core::udev_rules::NOT_COLLECTED {
        out.push_str(&format!(
            "Device rules (udev): {} ({} helper program(s) checked in {} admin rule file(s){}).\n",
            rules.state.label(),
            rules.helpers_checked,
            rules.files_checked,
            if rules.unjudgeable > 0 {
                format!(", {} could not be judged", rules.unjudgeable)
            } else {
                String::new()
            }
        ));
        for f in &rules.faults {
            let at = match f.line {
                Some(line) => format!("{} line {}", f.file, line),
                None => f.file.clone(),
            };
            out.push_str(&format!("  - {}: {}\n", at, f.detail));
        }
        if rules.hidden_faults > 0 {
            out.push_str(&format!(
                "  ... and {} more fault(s). Run `clinic check` for the full findings.\n",
                rules.hidden_faults
            ));
        }
        out.push('\n');
    }

    render_health_sections(report, &mut out);

    if !report.unavailable.is_empty() {
        out.push_str("Not available on this system:\n");
        for u in &report.unavailable {
            out.push_str(&format!("  - {}\n", u));
        }
        out.push('\n');
    }

    out.push_str("Hardware only reads the kernel's own records (/proc and /sys, plus smartctl for drive health) and changes nothing. Serial numbers are never read. The health sections above show how the parts are holding up; `clinic check` scores the serious cases (a failing drive, a worn battery, a hot processor, memory errors). For live load, run `clinic vitals`.\n");
    out
}

fn verdict_words(verdict: HealthVerdict) -> &'static str {
    match verdict {
        HealthVerdict::Healthy => "Healthy",
        HealthVerdict::Watch => "Watch",
        HealthVerdict::ReplaceSoon => "Replace soon",
    }
}

fn temp_state_words(state: TempState) -> &'static str {
    match state {
        TempState::Normal => "normal",
        TempState::Warm => "warm",
        TempState::Hot => "hot",
    }
}

/// The health sections of the hardware report: how the
/// parts are holding up, next to what they are. A section
/// appears only when its readings exist, so desktops show
/// no battery section and virtual machines show no
/// temperatures section; the gaps are named in the
/// unavailable list instead of guessed.
fn render_health_sections(report: &HardwareReport, out: &mut String) {
    let health = &report.health;

    if !health.drives.is_empty() {
        out.push_str("Drive health:\n");
        for drive in &health.drives {
            let model = match &drive.model {
                Some(model) => format!(" ({})", model),
                None => String::new(),
            };
            out.push_str(&format!(
                "  /dev/{}{}: {}\n",
                drive.name,
                model,
                verdict_words(drive.verdict)
            ));
            for reason in &drive.reasons {
                out.push_str(&format!("      {}\n", reason));
            }
            let mut numbers: Vec<String> = Vec::new();
            if let Some(used) = drive.percentage_used {
                numbers.push(format!("{}% of rated write life used", used));
            }
            if let Some(remaining) = drive.wear_remaining_percent {
                numbers.push(format!("{}% of rated write life remaining", remaining));
            }
            if let Some(tbw) = &drive.tbw_written {
                numbers.push(format!("{} written", tbw));
            }
            if let Some(hours) = drive.power_on_hours {
                numbers.push(format!(
                    "{} powered-on hours",
                    clinic_core::hwhealth::format_grouped(hours)
                ));
            }
            if let Some(temp) = drive.temperature_c {
                numbers.push(format!("{}°C", temp));
            }
            if let Some(reallocated) = drive.reallocated.filter(|n| *n > 0) {
                numbers.push(format!("{} reallocated sectors", reallocated));
            }
            if let Some(pending) = drive.pending.filter(|n| *n > 0) {
                numbers.push(format!("{} pending sectors", pending));
            }
            if let Some(spare) = drive.available_spare {
                numbers.push(format!("{}% spare blocks", spare));
            }
            if let Some(cycles) = drive.power_cycles {
                numbers.push(format!(
                    "{} power cycles",
                    clinic_core::hwhealth::format_grouped(cycles)
                ));
            }
            if !numbers.is_empty() {
                out.push_str(&format!("      {}\n", numbers.join(" · ")));
            }
        }
        out.push('\n');
    }

    if !health.batteries.is_empty() {
        out.push_str("Battery health:\n");
        for battery in &health.batteries {
            let model = match &battery.model {
                Some(model) => format!(" ({})", model),
                None => String::new(),
            };
            let capacity = match (
                battery.health_percent,
                &battery.full_display,
                &battery.design_display,
            ) {
                (Some(percent), Some(full), Some(design)) => {
                    format!(
                        ", {:.1}% of design capacity ({} of {})",
                        percent, full, design
                    )
                }
                _ => String::new(),
            };
            out.push_str(&format!(
                "  {}{}: {}{}\n",
                battery.name,
                model,
                verdict_words(battery.verdict),
                capacity
            ));
            for reason in &battery.reasons {
                out.push_str(&format!("      {}\n", reason));
            }
            let mut numbers: Vec<String> = Vec::new();
            if let Some(cycles) = battery.cycles {
                numbers.push(format!(
                    "{} charge cycles",
                    clinic_core::hwhealth::format_grouped(cycles)
                ));
            }
            if let Some(charge) = battery.charge_percent {
                let status = match &battery.status {
                    Some(status) => format!(" ({})", status.to_lowercase()),
                    None => String::new(),
                };
                numbers.push(format!("currently {}%{}", charge, status));
            }
            if !numbers.is_empty() {
                out.push_str(&format!("      {}\n", numbers.join(" · ")));
            }
        }
        out.push('\n');
    }

    if !health.thermals.sensors.is_empty() || !health.thermals.fans.is_empty() {
        out.push_str("Temperatures and fans:\n");
        for sensor in &health.thermals.sensors {
            let crit = match sensor.crit_celsius {
                Some(crit) => format!(", maker limit {:.0}°C", crit),
                None => String::new(),
            };
            out.push_str(&format!(
                "  {}: {:.0}°C ({}{})\n",
                sensor.label,
                sensor.celsius,
                temp_state_words(sensor.state),
                crit
            ));
        }
        for fan in &health.thermals.fans {
            out.push_str(&format!(
                "  {}: {} rpm\n",
                fan.label,
                clinic_core::hwhealth::format_grouped(fan.rpm)
            ));
        }
        out.push('\n');
    }

    if let Some(memory) = &health.memory {
        out.push_str("Memory health:\n");
        out.push_str(&format!("  Verdict: {}\n", verdict_words(memory.verdict)));
        for reason in &memory.reasons {
            out.push_str(&format!("      {}\n", reason));
        }
        if let (Some(corrected), Some(uncorrected)) = (memory.ecc_corrected, memory.ecc_uncorrected)
        {
            out.push_str(&format!(
                "      Error counters: {} corrected, {} uncorrected\n",
                clinic_core::hwhealth::format_grouped(corrected),
                clinic_core::hwhealth::format_grouped(uncorrected)
            ));
        }
        out.push('\n');
    }

    if !health.gpus.is_empty() {
        out.push_str("Graphics health:\n");
        for gpu in &health.gpus {
            let driver = match &gpu.driver {
                Some(driver) => format!(" ({})", driver),
                None => String::new(),
            };
            out.push_str(&format!(
                "  {}{}: {}\n",
                gpu.name,
                driver,
                verdict_words(gpu.verdict)
            ));
            for reason in &gpu.reasons {
                out.push_str(&format!("      {}\n", reason));
            }
        }
        out.push('\n');
    }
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

/// One copied string, made safe for a Markdown line:
/// whitespace collapses to single spaces and backticks
/// become apostrophes, so a file name cannot break out of
/// the sentence carrying it.
fn md_text(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('`', "'")
}

/// A Markdown table cell: `md_text` plus pipe escaping.
fn md_cell(text: &str) -> String {
    md_text(text).replace('|', "\\|")
}

fn bundle_count(n: usize, singular: &str, plural: &str) -> String {
    if n == 1 {
        format!("1 {}", singular)
    } else {
        format!("{} {}", n, plural)
    }
}

fn attention_words(kind: AttentionKind) -> &'static str {
    match kind {
        AttentionKind::TimerEnabledNotRunning => "timer enabled but not running",
        AttentionKind::TimerBrokenUnitFile => "timer unit file refused",
        AttentionKind::TimerMissingTarget => "timer target missing",
        AttentionKind::TimerMaskedTarget => "timer target masked",
        AttentionKind::CronLineSkipped => "schedule line skipped",
        AttentionKind::MissingProgram => "program missing",
    }
}

pub fn render_env(report: &EnvReport) -> String {
    let mut out = String::new();
    out.push_str("Linux Clinic env: your shell and search path, explained.\n");
    out.push_str(&format!("{}\n\n", report.generated_at));

    out.push_str(&format!("Overall: {}\n", report.verdict));
    out.push_str("The read:\n");
    for note in &report.notes {
        out.push_str(&format!("  [{}] {}\n", note.level.label(), note.text));
    }
    out.push('\n');

    let shell = &report.shell;
    out.push_str("Shell:\n");
    match &shell.shell_env {
        Some(value) => {
            let exists = match shell.shell_exists {
                Some(true) => "",
                Some(false) => " (does not exist)",
                None => "",
            };
            out.push_str(&format!("  SHELL: {}{}\n", value, exists));
        }
        None => out.push_str("  SHELL: not set\n"),
    }
    match &shell.login_shell {
        Some(value) => out.push_str(&format!("  Login shell (account record): {}\n", value)),
        None => out.push_str("  Login shell (account record): could not be read\n"),
    }
    if shell.matches == Some(false) {
        out.push_str("  The two differ: programs that spawn $SHELL use the SHELL value.\n");
    }
    out.push('\n');

    out.push_str("PATH, in search order (first match wins):\n");
    match report.summary.path_state {
        PathState::Unset => out.push_str("  PATH is not set.\n"),
        PathState::Empty => out.push_str("  PATH is set but empty.\n"),
        PathState::Present => {
            for entry in &report.path_entries {
                out.push_str(&path_entry_line(entry, &report.path_entries));
            }
            if report.hidden_path_entries > 0 {
                out.push_str(&format!(
                    "  ... and {} more entr{} beyond the listing cap.\n",
                    report.hidden_path_entries,
                    if report.hidden_path_entries == 1 {
                        "y"
                    } else {
                        "ies"
                    }
                ));
            }
        }
    }
    out.push('\n');

    if report.summary.shadowed_commands > 0 {
        out.push_str("Commands found in more than one folder (the first copy runs):\n");
        for s in &report.shadowed {
            out.push_str(&format!(
                "  {}: {} (#{}) wins over {}\n",
                s.name,
                s.winner,
                s.winner_position,
                s.shadowed_in
                    .iter()
                    .zip(s.shadowed_positions.iter())
                    .map(|(dir, pos)| format!("{} (#{})", dir, pos))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if report.hidden_shadowed > 0 {
            out.push_str(&format!(
                "  ... and {} more shadowed command{} (raise --top to list more).\n",
                report.hidden_shadowed,
                if report.hidden_shadowed == 1 { "" } else { "s" }
            ));
        }
        out.push('\n');
    }

    out.push_str("Startup files (sizes only; contents are never read):\n");
    for file in &report.startup_files {
        if file.exists {
            let size = file
                .size_bytes
                .map(sys::human_bytes)
                .unwrap_or_else(|| "size unreadable".to_string());
            let link = if file.symlink { ", link" } else { "" };
            out.push_str(&format!("  {}: {}{}\n", file.path, size, link));
        } else {
            out.push_str(&format!("  {}: not present\n", file.path));
        }
    }
    out.push('\n');

    out.push_str("Standard variables (only these are ever shown):\n");
    for var in &report.variables {
        let value = match &var.value {
            Some(v) if v.is_empty() => "(set but empty)".to_string(),
            Some(v) => truncate_display(v, 100),
            None => "(not set)".to_string(),
        };
        out.push_str(&format!("  {} = {} ({})\n", var.name, value, var.meaning));
    }
    out.push('\n');

    out.push_str("XDG folders:\n");
    for dir in &report.xdg_dirs {
        let path = dir.path.as_deref().unwrap_or("(not set)");
        let mut line = format!(
            "  {} ({}): {}, {}",
            dir.name, dir.variable, path, dir.source
        );
        if dir.path.is_some() {
            if dir.exists {
                line.push_str(", present");
                if let Some(mode) = &dir.mode {
                    line.push_str(&format!(" ({})", mode));
                }
            } else {
                line.push_str(", not present");
            }
        }
        line.push('\n');
        out.push_str(&line);
    }
    out.push('\n');

    match (
        &report.summary.umask,
        &report.summary.default_file_mode,
        &report.summary.default_dir_mode,
    ) {
        (Some(umask), Some(files), Some(dirs)) => {
            out.push_str(&format!(
                "New files and folders: umask {} (files start {}, folders {})\n\n",
                umask, files, dirs
            ));
        }
        _ => out.push_str("New files and folders: umask could not be read\n\n"),
    }

    if !report.unavailable.is_empty() {
        out.push_str("Could not be read:\n");
        for item in &report.unavailable {
            out.push_str(&format!("  {}\n", item));
        }
        out.push('\n');
    }

    out.push_str("PATH risks also appear in `clinic check` (the env-path check), with a fix where one is safe. This report judges the environment the clinic was started from; sudo and cron use their own.\n");
    out
}

fn path_entry_line(entry: &PathEntry, all: &[PathEntry]) -> String {
    let mut tags: Vec<String> = Vec::new();
    match entry.kind {
        PathEntryKind::Empty => tags.push("empty entry: searches the current folder".to_string()),
        PathEntryKind::Relative => {
            tags.push("relative: searches from the current folder".to_string())
        }
        PathEntryKind::Absolute => {
            if entry.exists == Some(false) {
                tags.push("missing".to_string());
            } else if entry.is_directory == Some(false) {
                tags.push("not a folder".to_string());
            } else if let Some(count) = entry.executable_count {
                tags.push(format!(
                    "{} command{}",
                    count,
                    if count == 1 { "" } else { "s" }
                ));
                if entry.truncated {
                    tags.push("listing capped, count is a floor".to_string());
                }
            } else {
                tags.push("could not be listed".to_string());
            }
            if entry.world_writable == Some(true) {
                tags.push(format!(
                    "writable by everyone ({})",
                    entry.mode.as_deref().unwrap_or("?")
                ));
            } else if entry.group_writable == Some(true) {
                tags.push("writable by its group".to_string());
            }
            if entry.symlink {
                tags.push("link".to_string());
            }
        }
    }
    if let Some(first) = entry.duplicate_of {
        tags.push(format!("repeat of #{}", first));
    } else if let Some(canonical) = &entry.canonical {
        if let Some(other) = all
            .iter()
            .find(|e| e.position < entry.position && e.canonical.as_ref() == Some(canonical))
        {
            tags.push(format!("same folder as #{}", other.position));
        }
    }
    let shown = if entry.kind == PathEntryKind::Empty {
        "(empty)".to_string()
    } else {
        entry.entry.clone()
    };
    if tags.is_empty() {
        format!("  {}. {}\n", entry.position, shown)
    } else {
        format!("  {}. {} ({})\n", entry.position, shown, tags.join("; "))
    }
}

fn truncate_display(value: &str, max_chars: usize) -> String {
    if value.chars().count() > max_chars {
        let capped: String = value.chars().take(max_chars).collect();
        format!("{}...", capped)
    } else {
        value.to_string()
    }
}

pub fn render_startup(report: &StartupReport) -> String {
    let mut out = String::new();
    out.push_str("Linux Clinic startup: what starts when you log in, explained.\n");
    out.push_str(&format!("{}\n\n", report.generated_at));

    out.push_str(&format!("Overall: {}\n", report.verdict));
    out.push_str("The read:\n");
    for note in &report.notes {
        out.push_str(&format!("  [{}] {}\n", note.level.label(), note.text));
    }
    out.push('\n');

    let summary = &report.summary;
    out.push_str(&format!(
        "Autostart: {} file{} in {} folder{} ({} start{} at login, {} broken, {} switched off, {} for another desktop, {} replaced, {} invalid).\n",
        summary.files,
        if summary.files == 1 { "" } else { "s" },
        summary.directories,
        if summary.directories == 1 { "" } else { "s" },
        summary.starts,
        if summary.starts == 1 { "s" } else { "" },
        summary.broken,
        summary.disabled,
        summary.other_desktop,
        summary.shadowed,
        summary.invalid,
    ));
    if !report.current_desktops.is_empty() {
        out.push_str(&format!(
            "Current desktop: {}.\n",
            report.current_desktops.join(", ")
        ));
    }
    out.push('\n');

    out.push_str("Folders searched, in the order that wins:\n");
    for dir in &report.directories {
        out.push_str(&format!(
            "  {} ({}, {}): {}\n",
            dir.path,
            dir.scope,
            if dir.readable {
                "read"
            } else if dir.present {
                "could not be listed"
            } else {
                "not present"
            },
            if dir.files == 1 {
                "1 entry file".to_string()
            } else {
                format!("{} entry files", dir.files)
            },
        ));
    }
    out.push('\n');

    let sections: [(StartupStatus, &str); 6] = [
        (StartupStatus::Starts, "Starts at login:"),
        (StartupStatus::Broken, "Worth a look (the program is gone):"),
        (
            StartupStatus::Invalid,
            "Worth a look (cannot start anything):",
        ),
        (StartupStatus::Disabled, "Switched off:"),
        (StartupStatus::OtherDesktop, "For another desktop:"),
        (StartupStatus::Shadowed, "Replaced by a copy that wins:"),
    ];
    for (status, title) in sections {
        let entries: Vec<&StartupEntry> = report
            .entries
            .iter()
            .filter(|e| e.status == status)
            .collect();
        if entries.is_empty() {
            continue;
        }
        out.push_str(&format!("{}\n", title));
        for entry in entries {
            out.push_str(&startup_entry_line(entry));
        }
        out.push('\n');
    }
    if report.hidden_entries > 0 {
        out.push_str(&format!(
            "  ... and {} more entr{} beyond the listing cap.\n\n",
            report.hidden_entries,
            if report.hidden_entries == 1 {
                "y"
            } else {
                "ies"
            }
        ));
    }

    if !report.unavailable.is_empty() {
        out.push_str("Could not be read:\n");
        for item in &report.unavailable {
            out.push_str(&format!("  {}\n", item));
        }
        out.push('\n');
    }

    out.push_str("Entry files are read, never run, and nothing here changes your setup. Systemd user services also start at login (`clinic services` lists them); work on a schedule is `clinic jobs`.\n");
    out
}

fn startup_entry_line(entry: &StartupEntry) -> String {
    let mut line = format!("  {} ({}): {}", entry.name, entry.file, entry.reason);
    if let Some(exec) = &entry.exec {
        if entry.status == StartupStatus::Starts || entry.status == StartupStatus::Broken {
            line.push_str(&format!(" Command: {}", truncate_display(exec, 100)));
        }
    }
    line.push('\n');
    line
}

pub fn render_bundle(report: &BundleReport) -> String {
    let mut out = String::new();
    out.push_str("# Linux Clinic support bundle\n\n");

    let distro = if report.distro.version_id.is_empty() {
        md_text(&report.distro.name)
    } else {
        format!(
            "{} {}",
            md_text(&report.distro.name),
            md_text(&report.distro.version_id)
        )
    };
    out.push_str(&format!(
        "Generated {} · clinic {} · {}\n\n",
        report.generated_at, report.clinic_version, distro
    ));
    out.push_str(&format!(
        "**Health score: {}/100 ({})** · {} · {} reclaimable\n\n",
        report.health.score,
        report.health.mood.label(),
        bundle_count(report.health.findings_total, "finding", "findings"),
        sys::human_bytes(report.health.reclaimable_bytes)
    ));
    for note in &report.notes {
        out.push_str(&format!(
            "- [{}] {}\n",
            note.level.label(),
            md_text(&note.text)
        ));
    }
    out.push('\n');

    // Health.
    out.push_str("## Health\n\n");
    out.push_str("| Area | Points lost | Of |\n|---|---:|---:|\n");
    for cat in &report.health.categories {
        out.push_str(&format!(
            "| {} | {} | {} |\n",
            md_cell(cat.category.label()),
            fmt_points(cat.deducted),
            fmt_points(cat.weight)
        ));
    }
    out.push('\n');
    let counts = &report.health.findings_by_severity;
    let severity_parts: Vec<String> = [
        (counts.critical, "critical"),
        (counts.high, "high"),
        (counts.medium, "medium"),
        (counts.low, "low"),
        (counts.info, "info"),
    ]
    .iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, label)| format!("{} {}", n, label))
    .collect();
    if severity_parts.is_empty() {
        out.push_str("No findings. The checkup found nothing to treat.\n\n");
    } else {
        out.push_str(&format!(
            "Findings by severity: {}.\n\n",
            severity_parts.join(", ")
        ));
        out.push_str("Top findings:\n\n");
        for f in &report.health.top_findings {
            let mut line = format!("- [{}] {}", f.severity.label(), md_text(&f.title));
            if let Some(bytes) = f.bytes {
                line.push_str(&format!(" ({})", sys::human_bytes(bytes)));
            } else if let Some(seconds) = f.seconds {
                line.push_str(&format!(" ({} of boot time)", sys::human_seconds(seconds)));
            }
            line.push_str(&format!(" (`{}`)", f.id));
            if let (Some(points), Some(reason)) = (f.points, &f.reason) {
                line.push_str(&format!(
                    ": -{} pts: {}",
                    fmt_points(points),
                    md_text(reason)
                ));
            }
            if f.fixable {
                line.push_str(&format!(" A fix is available (`clinic fix {}`).", f.id));
            } else {
                line.push_str(" No automatic fix.");
            }
            line.push('\n');
            out.push_str(&line);
        }
        if report.health.hidden_findings > 0 {
            out.push_str(&format!(
                "- ... and {} more. Run `clinic check` for the full list.\n",
                bundle_count(report.health.hidden_findings, "finding", "findings")
            ));
        }
        out.push('\n');
    }
    if report.health.skipped_total > 0 {
        out.push_str(&format!(
            "Checks that could not run ({}):\n\n",
            report.health.skipped_total
        ));
        for s in &report.health.skipped {
            out.push_str(&format!("- `{}`: {}\n", s.check_id, md_text(&s.reason)));
        }
        if report.health.hidden_skipped > 0 {
            out.push_str(&format!(
                "- ... and {} more.\n",
                bundle_count(
                    report.health.hidden_skipped,
                    "skipped check",
                    "skipped checks"
                )
            ));
        }
        out.push('\n');
    }
    if !report.health.changes.is_empty() {
        out.push_str("Since the previous checkup:\n\n");
        for change in &report.health.changes {
            out.push_str(&format!("- {}\n", md_text(change)));
        }
        out.push('\n');
    }

    // Machine.
    out.push_str("## Machine\n\n");
    let m = &report.machine;
    let machine_empty = m.system.is_none()
        && m.cpu_model.is_none()
        && m.kernel_version.is_none()
        && m.disks.is_empty()
        && m.graphics.is_empty()
        && m.secure_boot.is_none()
        && m.disk_encryption.is_none()
        && m.udev_rules_problems == 0;
    if machine_empty {
        out.push_str("- No hardware data could be read on this system.\n");
    }
    if let Some(system) = &m.system {
        let name = match (&system.vendor, &system.product) {
            (Some(vendor), Some(product)) => {
                if product.to_lowercase().starts_with(&vendor.to_lowercase()) {
                    md_text(product)
                } else {
                    format!("{} {}", md_text(vendor), md_text(product))
                }
            }
            (Some(vendor), None) => md_text(vendor),
            (None, Some(product)) => md_text(product),
            (None, None) => "Unknown system".to_string(),
        };
        let chassis = match &system.chassis {
            Some(chassis) => format!(" ({})", md_text(&chassis.to_lowercase())),
            None => String::new(),
        };
        out.push_str(&format!("- System: {}{}\n", name, chassis));
        if let Some(board) = &system.board {
            out.push_str(&format!("- Board: {}\n", md_text(board)));
        }
        if let Some(vm) = &system.virtual_machine {
            out.push_str(&format!("- Virtual machine: {}\n", md_text(vm)));
        }
        match (&system.firmware_version, &system.firmware_date) {
            (Some(version), Some(date)) => out.push_str(&format!(
                "- Firmware: {} ({})\n",
                md_text(version),
                md_text(date)
            )),
            (Some(version), None) => out.push_str(&format!("- Firmware: {}\n", md_text(version))),
            (None, Some(date)) => out.push_str(&format!("- Firmware: dated {}\n", md_text(date))),
            (None, None) => {}
        }
    }
    if m.cpu_model.is_some() || m.threads.is_some() {
        let model = m
            .cpu_model
            .as_deref()
            .map(md_text)
            .unwrap_or_else(|| "Processor".to_string());
        let mut parts: Vec<String> = Vec::new();
        if let Some(cores) = m.physical_cores {
            parts.push(bundle_count(cores, "core", "cores"));
        }
        if let Some(threads) = m.threads {
            parts.push(bundle_count(threads, "thread", "threads"));
        }
        if let Some(mhz) = m.max_mhz {
            parts.push(format!("up to {}", clock_words(mhz)));
        }
        if parts.is_empty() {
            out.push_str(&format!("- Processor: {}\n", model));
        } else {
            out.push_str(&format!("- Processor: {}, {}\n", model, parts.join(", ")));
        }
    }
    if let Some(total) = m.memory_total_bytes {
        let swap = match m.swap_total_bytes {
            Some(swap) if swap > 0 => format!(" · swap {}", sys::human_bytes(swap)),
            _ => " · no swap".to_string(),
        };
        out.push_str(&format!("- Memory: {}{}\n", sys::human_bytes(total), swap));
    }
    if let Some(kernel) = &m.kernel_version {
        let arch = match &m.architecture {
            Some(arch) => format!(" ({})", md_text(arch)),
            None => String::new(),
        };
        out.push_str(&format!("- Kernel: {}{}\n", md_text(kernel), arch));
    }
    if let Some(secure_boot) = &m.secure_boot {
        out.push_str(&format!("- Secure Boot: {}\n", md_text(secure_boot)));
    }
    if let Some(disk_encryption) = &m.disk_encryption {
        out.push_str(&format!(
            "- Disk encryption: {}\n",
            md_text(disk_encryption)
        ));
    }
    if m.udev_rules_problems == 0 {
        out.push_str("- Device rules (udev): no problems found\n");
    } else {
        out.push_str(&format!(
            "- Device rules (udev): {} problem(s); admin-written device rules quietly never take effect\n",
            m.udev_rules_problems
        ));
    }
    for disk in &m.disks {
        let model = match &disk.model {
            Some(model) => format!("{}, ", md_text(model)),
            None => String::new(),
        };
        let system_tag = if disk.holds_system {
            ", holds the system"
        } else {
            ""
        };
        out.push_str(&format!(
            "- Storage {}: {}{}, {}{}\n",
            md_text(&disk.name),
            model,
            sys::human_bytes(disk.size_bytes),
            kind_words(disk.kind),
            system_tag
        ));
    }
    if m.hidden_disks > 0 {
        out.push_str(&format!(
            "- ... and {} more storage devices.\n",
            m.hidden_disks
        ));
    }
    for gpu in &m.graphics {
        let name = match &gpu.name {
            Some(name) => md_text(name),
            None => format!("{} graphics", md_text(&gpu.vendor)),
        };
        let driver = match &gpu.driver {
            Some(driver) => format!("driver: {}", md_text(driver)),
            None => "no driver in use".to_string(),
        };
        out.push_str(&format!("- Graphics: {} ({})\n", name, driver));
    }
    if m.hidden_graphics > 0 {
        out.push_str(&format!(
            "- ... and {} more graphics devices.\n",
            m.hidden_graphics
        ));
    }
    for drive in &m.drive_health {
        let mut numbers: Vec<String> = Vec::new();
        if let Some(used) = drive.percentage_used {
            numbers.push(format!("{}% of rated write life used", used));
        }
        if let Some(remaining) = drive.wear_remaining_percent {
            numbers.push(format!("{}% of rated write life remaining", remaining));
        }
        if let Some(hours) = drive.power_on_hours {
            numbers.push(format!(
                "{} powered-on hours",
                clinic_core::hwhealth::format_grouped(hours)
            ));
        }
        if let Some(temp) = drive.temperature_c {
            numbers.push(format!("{}°C", temp));
        }
        let numbers = if numbers.is_empty() {
            String::new()
        } else {
            format!(" ({})", numbers.join(", "))
        };
        out.push_str(&format!(
            "- Drive health {}: {}{}\n",
            md_text(&drive.name),
            md_text(&drive.verdict),
            numbers
        ));
    }
    for battery in &m.battery_health {
        let percent = match battery.health_percent {
            Some(percent) => format!(", {:.1}% of design capacity", percent),
            None => String::new(),
        };
        let cycles = match battery.cycles {
            Some(cycles) => format!(
                ", {} charge cycles",
                clinic_core::hwhealth::format_grouped(cycles)
            ),
            None => String::new(),
        };
        out.push_str(&format!(
            "- Battery health {}: {}{}{}\n",
            md_text(&battery.name),
            md_text(&battery.verdict),
            percent,
            cycles
        ));
    }
    if let Some(hottest) = &m.hottest_sensor {
        out.push_str(&format!(
            "- Hottest sensor: {} at {:.0}°C\n",
            md_text(&hottest.label),
            hottest.celsius
        ));
    }
    if let (Some(corrected), Some(uncorrected)) = (m.ecc_corrected, m.ecc_uncorrected) {
        out.push_str(&format!(
            "- Memory errors recorded: {} corrected, {} uncorrected\n",
            clinic_core::hwhealth::format_grouped(corrected),
            clinic_core::hwhealth::format_grouped(uncorrected)
        ));
    }
    out.push('\n');

    // Right now.
    out.push_str("## Right now\n\n");
    let now = &report.now;
    out.push_str(&format!("- Overall: {}\n", md_text(&now.verdict)));
    if let Some(busy) = now.cpu_busy_percent {
        let cores = match now.cpu_cores {
            Some(cores) => format!(" across {}", bundle_count(cores, "core", "cores")),
            None => String::new(),
        };
        out.push_str(&format!("- Processor busy: {:.0}%{}\n", busy, cores));
    }
    if let Some(load) = &now.load {
        out.push_str(&format!(
            "- Load: {:.2} / {:.2} / {:.2} (1, 5, 15 minutes), {} running of {} tasks\n",
            load.one, load.five, load.fifteen, load.running, load.total_tasks
        ));
    }
    if let Some(mem) = &now.memory {
        let swap = if mem.swap_total_bytes > 0 {
            format!(
                "; swap {} of {} used",
                sys::human_bytes(mem.swap_used_bytes),
                sys::human_bytes(mem.swap_total_bytes)
            )
        } else {
            "; no swap configured".to_string()
        };
        out.push_str(&format!(
            "- Memory: {} available of {}{}\n",
            sys::human_bytes(mem.available_bytes),
            sys::human_bytes(mem.total_bytes),
            swap
        ));
    }
    if let Some(uptime) = now.uptime_seconds {
        out.push_str(&format!("- Up for {}\n", human_uptime(uptime)));
    }
    if let Some(temp) = &now.hottest_temperature {
        out.push_str(&format!(
            "- Hottest sensor: {} at {:.0} C\n",
            md_text(&temp.label),
            temp.celsius
        ));
    }
    if !now.top_cpu.is_empty() {
        let parts: Vec<String> = now
            .top_cpu
            .iter()
            .map(|p| format!("{} ({:.0}% of one core)", md_text(&p.name), p.cpu_percent))
            .collect();
        out.push_str(&format!("- Top by processor: {}\n", parts.join(", ")));
    }
    if !now.top_memory.is_empty() {
        let parts: Vec<String> = now
            .top_memory
            .iter()
            .map(|p| format!("{} ({})", md_text(&p.name), sys::human_bytes(p.rss_bytes)))
            .collect();
        out.push_str(&format!("- Top by memory: {}\n", parts.join(", ")));
    }
    out.push('\n');

    // Boot.
    out.push_str("## Boot\n\n");
    let boot = &report.boot;
    out.push_str(&format!("- Overall: {}\n", md_text(&boot.verdict)));
    match boot.total_seconds {
        Some(total) => out.push_str(&format!(
            "- Total boot time: {}\n",
            sys::human_seconds(total)
        )),
        None if boot.partial => out.push_str(
            "- Total boot time: partial. The phases below are what systemd reported; containers and virtual machines often report only the services phase.\n",
        ),
        None => out.push_str("- Total boot time: not reported.\n"),
    }
    for phase in &boot.phases {
        out.push_str(&format!(
            "- {}: {} ({:.0}% of the reported {})\n",
            phase.phase.label(),
            sys::human_seconds(phase.seconds),
            phase.percent_of_total,
            if boot.partial { "phases" } else { "total" }
        ));
    }
    if !boot.slowest.is_empty() {
        let parts: Vec<String> = boot
            .slowest
            .iter()
            .map(|u| format!("{} ({})", md_text(&u.unit), sys::human_seconds(u.seconds)))
            .collect();
        out.push_str(&format!("- Slowest units: {}\n", parts.join(", ")));
    }
    if boot.boot_entry_problems == 0 {
        out.push_str("- Firmware boot entries: no problems found\n");
    } else if boot.boot_entries_broken {
        out.push_str(&format!(
            "- Firmware boot entries: {} problem(s), and no entry points at a boot loader that exists; the next power-on can land in the firmware setup\n",
            boot.boot_entry_problems
        ));
    } else {
        out.push_str(&format!(
            "- Firmware boot entries: {} problem(s); a boot entry points at a missing boot loader or the boot order names an entry that does not exist\n",
            boot.boot_entry_problems
        ));
    }
    if boot.initramfs_problems == 0 {
        out.push_str("- Early-boot images: no problems found\n");
    } else if boot.initramfs_broken {
        out.push_str(&format!(
            "- Early-boot images: {} problem(s), including the kernel the next reboot most likely starts; that boot can stop before the root disk is found\n",
            boot.initramfs_problems
        ));
    } else {
        out.push_str(&format!(
            "- Early-boot images: {} problem(s) on older kernels; the fallback boot is broken\n",
            boot.initramfs_problems
        ));
    }
    if boot.sysctl_problems == 0 {
        out.push_str("- Kernel settings (sysctl): no problems found\n");
    } else {
        out.push_str(&format!(
            "- Kernel settings (sysctl): {} problem(s); settings written for boot never take effect\n",
            boot.sysctl_problems
        ));
    }
    if boot.modules_load_problems == 0 {
        out.push_str("- Boot module requests: no problems found\n");
    } else {
        out.push_str(&format!(
            "- Boot module requests: {} problem(s); kernel modules requested at boot never load\n",
            boot.modules_load_problems
        ));
    }
    if boot.crypttab_problems == 0 {
        out.push_str("- Encrypted-drive unlock list: no problems found\n");
    } else if boot.crypttab_broken {
        out.push_str(&format!(
            "- Encrypted-drive unlock list: {} problem(s), including a drive or key the boot needs; the next boot can stall at a passphrase prompt or drop to an emergency shell\n",
            boot.crypttab_problems
        ));
    } else {
        out.push_str(&format!(
            "- Encrypted-drive unlock list: {} problem(s); a line or a key file it names needs attention\n",
            boot.crypttab_problems
        ));
    }
    if boot.tmpfiles_problems == 0 {
        out.push_str("- Temporary files (tmpfiles): no problems found\n");
    } else {
        out.push_str(&format!(
            "- Temporary files (tmpfiles): {} problem(s); rules systemd should apply at boot or on its cleanup timer never run\n",
            boot.tmpfiles_problems
        ));
    }
    if boot.mount_problems == 0 {
        out.push_str("- Startup mount list: no problems found\n");
    } else if boot.mount_broken {
        out.push_str(&format!(
            "- Startup mount list: {} problem(s), including a missing drive the boot mounts; the next boot can stall or drop to emergency mode\n",
            boot.mount_problems
        ));
    } else {
        out.push_str(&format!(
            "- Startup mount list: {} problem(s); a mount or swap the list promises will not happen\n",
            boot.mount_problems
        ));
    }
    if boot.failed_total == 0 {
        out.push_str("- Failed units: none\n");
    } else {
        let names: Vec<String> = boot.failed_units.iter().map(|u| md_text(u)).collect();
        let more = if boot.failed_total > names.len() {
            format!(" and {} more", boot.failed_total - names.len())
        } else {
            String::new()
        };
        out.push_str(&format!("- Failed units: {}{}\n", names.join(", "), more));
    }
    if let Some(state) = &boot.system_state {
        out.push_str(&format!("- System state: {}\n", md_text(state)));
    }
    out.push('\n');

    // Services.
    out.push_str("## Services\n\n");
    let s = &report.services;
    out.push_str(&format!(
        "- {} running ({} system, {} user session) of {} installed; {} finished one-shot jobs; {} enabled but not running (many start on demand)\n",
        s.running, s.running_system, s.running_user, s.installed, s.finished, s.enabled_not_running
    ));
    if s.failed_total == 0 {
        out.push_str("- Failed: none\n");
    } else {
        let names: Vec<String> = s.failed.iter().map(|u| md_text(u)).collect();
        let more = if s.failed_total > names.len() {
            format!(" and {} more", s.failed_total - names.len())
        } else {
            String::new()
        };
        out.push_str(&format!("- Failed: {}{}\n", names.join(", "), more));
    }
    if s.masked > 0 {
        out.push_str(&format!("- Masked (blocked from starting): {}\n", s.masked));
    }
    match s.unit_programs_state {
        UnitProgramsState::Healthy => {
            out.push_str("- Enabled service programs: every judged program exists and can run\n")
        }
        UnitProgramsState::Broken => out.push_str(&format!(
            "- Enabled service programs: {} proven fault(s); those services cannot start until the program is restored, the unit file is fixed, or the service is disabled. Watch: the failure lands at the next boot, login, or restart\n",
            s.unit_programs_faults
        )),
        UnitProgramsState::Unknown => {}
    }
    out.push('\n');

    // Packages.
    out.push_str("## Packages\n\n");
    let p = &report.packages;
    let total = match p.total_size_bytes {
        Some(bytes) => format!("{} total", sys::human_bytes(bytes)),
        None => "sizes not reported".to_string(),
    };
    out.push_str(&format!(
        "- {} installed ({}), {}\n",
        p.installed,
        manager_label(p.package_manager),
        total
    ));
    if let (Some(manual), Some(deps)) = (p.manual_count, p.dependency_count) {
        out.push_str(&format!(
            "- {} chosen directly, {} dependencies\n",
            manual, deps
        ));
    }
    match p.orphan_count {
        Some(0) => out.push_str("- Orphans: none\n"),
        Some(n) => {
            let size = match p.orphan_size_bytes {
                Some(bytes) => format!(" ({})", sys::human_bytes(bytes)),
                None => String::new(),
            };
            out.push_str(&format!("- Orphans: {}{}\n", n, size));
        }
        None => {}
    }
    match p.pending_updates {
        Some(n) => {
            let security = match p.security_updates {
                Some(m) if m > 0 => format!(" ({} security)", m),
                _ => String::new(),
            };
            out.push_str(&format!(
                "- Updates waiting in the local lists: {}{}\n",
                n, security
            ));
        }
        None => out.push_str("- Updates waiting: could not be read from the local lists\n"),
    }
    match p.package_state {
        PackageStateKind::Healthy => {
            out.push_str("- Package state: the package manager reports no bad state\n")
        }
        PackageStateKind::Broken => out.push_str(&format!(
            "- Package state: {} bad state(s) in the package database; updates and installs can fail until repaired. Watch: fix this before the next upgrade\n",
            p.package_state_issues
        )),
        PackageStateKind::Unknown => {}
    }
    match p.trust_state {
        TrustState::Verified => {
            out.push_str("- Package trust: every source read verifies signatures\n")
        }
        TrustState::UnsignedAccepted => out.push_str(&format!(
            "- Package trust: {} source(s) accept unsigned packages; updates from {} install without proof of where they came from\n",
            p.unsigned_sources,
            if p.unsigned_sources == 1 { "it" } else { "them" }
        )),
        TrustState::Unknown => {}
    }
    if let Some(cache) = p.cache_bytes {
        out.push_str(&format!("- Package cache: {}\n", sys::human_bytes(cache)));
    }
    let mut also: Vec<String> = Vec::new();
    if let Some(n) = p.snap_packages {
        also.push(format!("snap {}", n));
    }
    if let Some(n) = p.flatpak_apps {
        also.push(format!("flatpak apps {}", n));
    }
    if let Some(n) = p.flatpak_runtimes {
        also.push(format!("flatpak runtimes {}", n));
    }
    if !also.is_empty() {
        out.push_str(&format!("- Also installed: {}\n", also.join(", ")));
    }
    if !p.biggest.is_empty() {
        let parts: Vec<String> = p
            .biggest
            .iter()
            .map(|e| {
                let version = match &e.version {
                    Some(v) => format!(" {}", md_text(v)),
                    None => String::new(),
                };
                let size = match e.size_bytes {
                    Some(bytes) => sys::human_bytes(bytes),
                    None => "size unknown".to_string(),
                };
                format!("{}{} ({})", md_text(&e.name), version, size)
            })
            .collect();
        out.push_str(&format!("- Biggest: {}\n", parts.join(", ")));
    }
    out.push('\n');

    // Accounts.
    out.push_str("## Accounts\n\n");
    let a = &report.accounts;
    out.push_str(&format!(
        "- {}, {}, {}\n",
        bundle_count(a.human_accounts, "personal account", "personal accounts"),
        bundle_count(a.system_accounts, "system account", "system accounts"),
        bundle_count(a.root_accounts, "root account", "root accounts")
    ));
    let hidden_note = if a.hidden_users > 0 {
        format!(
            " (counts cover listed accounts; {} more personal accounts exist)",
            a.hidden_users
        )
    } else {
        String::new()
    };
    out.push_str(&format!(
        "- Administrators: {} · Can log in: {}{}\n",
        a.administrators, a.can_log_in, hidden_note
    ));
    out.push_str(&format!(
        "- Empty passwords: {} · Extra root-power accounts: {} · Account-file faults: {} · Passwordless root sudo: {} · Container-runtime group members: {} · System accounts with login shells: {}\n",
        a.empty_passwords,
        a.extra_root_accounts,
        a.account_faults,
        a.passwordless_root,
        a.root_equivalent_members,
        a.system_login_shells
    ));
    match a.failed_logins_sampled {
        Some(n) => out.push_str(&format!("- Failed logins in recent records: {}\n", n)),
        None => out.push_str("- Failed logins: records could not be read\n"),
    }
    if !a.shadow_readable {
        out.push_str("- Password status could not be read for every account (the shadow file needs administrator access).\n");
    }
    if !a.sudoers_readable {
        out.push_str("- Administrator rights fall back to the standard groups (the sudo rules could not be read).\n");
    }
    match a.sudo_config_state {
        SudoConfigState::Healthy => {
            out.push_str("- Sudo rules: visudo parsed them with no error\n")
        }
        SudoConfigState::Broken => out.push_str(&format!(
            "- Sudo rules: {} proven fault(s); sudo refuses commands until the rules are repaired. Watch: repair with visudo before relying on sudo\n",
            a.sudo_config_errors
        )),
        SudoConfigState::Unknown => {}
    }
    match a.pam_config_state {
        PamConfigState::Healthy => {
            out.push_str("- Sign-in rules (PAM): every module the sign-in stacks need is installed\n")
        }
        PamConfigState::Broken => out.push_str(&format!(
            "- Sign-in rules (PAM): {} proven fault(s); sign-in steps that hit them fail until the rules are repaired. Watch: keep a root shell open while repairing PAM\n",
            a.pam_config_faults
        )),
        PamConfigState::Unknown => {}
    }
    if a.sysusers_problems == 0 {
        out.push_str("- System accounts (sysusers): no problems found\n");
    } else {
        out.push_str(&format!(
            "- System accounts (sysusers): {} problem(s); system accounts or groups systemd should create at boot are not created as written\n",
            a.sysusers_problems
        ));
    }
    if a.login_config_problems == 0 {
        out.push_str("- Account settings: no problems found\n");
    } else {
        out.push_str(&format!(
            "- Account settings: {} problem(s); an account lookup source or a new-account default does not work as written\n",
            a.login_config_problems
        ));
    }
    out.push('\n');

    // Scheduled jobs.
    out.push_str("## Scheduled jobs\n\n");
    let j = &report.scheduled;
    out.push_str(&format!(
        "- {} timers ({} waiting) · {} cron entries · {} anacron entries · {} skipped schedule lines · {} dead jobs\n",
        j.timers, j.timers_waiting, j.cron_entries, j.anacron_entries, j.problems, j.dead_jobs
    ));
    if let Some(next) = &j.next_job {
        let words = match &next.schedule_words {
            Some(words) => format!(" ({})", md_text(words)),
            None => String::new(),
        };
        out.push_str(&format!(
            "- Next job: {} at {}{}\n",
            md_text(&next.unit),
            next.next_run_at,
            words
        ));
    }
    if let Some(queued) = j.at_queued {
        out.push_str(&format!("- One-off at jobs waiting: {}\n", queued));
    }
    if j.attention_total == 0 {
        out.push_str("- Nothing scheduled looks broken.\n");
    } else {
        for item in &j.attention {
            out.push_str(&format!(
                "- [{}] {}\n",
                attention_words(item.kind),
                md_text(&item.subject)
            ));
        }
        if j.hidden_attention > 0 {
            out.push_str(&format!(
                "- ... and {} more.\n",
                bundle_count(j.hidden_attention, "attention item", "attention items")
            ));
        }
    }
    out.push('\n');

    // Recent errors.
    out.push_str("## Recent errors\n\n");
    let e = &report.errors;
    out.push_str(&format!(
        "- Source: {} · {} · {} among {} scanned\n",
        e.source.label(),
        md_text(&e.window),
        bundle_count(e.total_errors, "error", "errors"),
        e.scanned
    ));
    if let Some(busiest) = &e.busiest {
        out.push_str(&format!(
            "- Busiest unit: {} ({})\n",
            md_text(&busiest.unit),
            bundle_count(busiest.count, "error", "errors")
        ));
    }
    if e.logrotate_problems == 0 {
        out.push_str("- Log rotation: no problems found\n");
    } else {
        out.push_str(&format!(
            "- Log rotation: {} problem(s); logs named by the rotation rules are not rotating as written\n",
            e.logrotate_problems
        ));
    }
    if e.groups.is_empty() {
        out.push_str("- No error groups in the window.\n");
    }
    for g in &e.groups {
        let last = match g.last_seen_unix {
            Some(unix) => format!(", last seen {}", sys::format_datetime_z(unix)),
            None => String::new(),
        };
        out.push_str(&format!(
            "- {} x{} ({}{})\n  - Hint: {}\n",
            md_text(&g.unit),
            g.count,
            priority_label(g.worst_priority),
            last,
            md_text(&g.hint)
        ));
    }
    if e.hidden_groups > 0 {
        out.push_str(&format!(
            "- ... and {} more error groups. Run `clinic logs` for the full digest.\n",
            e.hidden_groups
        ));
    }
    out.push('\n');

    // Health trend.
    out.push_str("## Health trend\n\n");
    match &report.trend {
        Some(t) => {
            out.push_str(&format!(
                "- {}: {} {} -> {} ({:+}) across {} checkups over {:.1} days; average {:.1}, best {}, worst {}\n",
                md_text(&t.verdict),
                t.sparkline,
                t.first_score,
                t.latest_score,
                t.score_change,
                t.checkups,
                t.span_days,
                t.average_score,
                t.best_score,
                t.worst_score
            ));
            out.push_str("- The blocks use a fixed 0 to 100 scale, oldest first.\n");
        }
        None => {
            out.push_str("- Fewer than two recorded checkups, so no trend yet. Run `clinic check` to record one; the bundle itself records none.\n");
        }
    }
    out.push('\n');

    // Privacy.
    out.push_str("## Privacy\n\n");
    out.push_str("This bundle leaves out:\n\n");
    for item in &report.privacy.excluded {
        out.push_str(&format!("- {}\n", md_text(item)));
    }
    out.push_str("\nRedactions applied:\n\n");
    for item in &report.privacy.redactions {
        out.push_str(&format!("- {}\n", md_text(item)));
    }
    out.push_str("\nReview before posting: finding titles can name files and services, and package and unit names are shown as they are.\n\n");

    // Unavailable.
    if !report.unavailable.is_empty() {
        out.push_str("## Not available\n\n");
        for u in &report.unavailable {
            out.push_str(&format!("- {}\n", md_text(u)));
        }
        if report.unavailable_total > report.unavailable.len() {
            out.push_str(&format!(
                "- ... and {} more gaps.\n",
                report.unavailable_total - report.unavailable.len()
            ));
        }
        out.push('\n');
    }

    out.push_str(&format!(
        "Generated locally by Linux Clinic {}. No telemetry, no network calls, nothing changed. For full detail run `clinic check`, `clinic hardware`, `clinic boot`, `clinic services`, `clinic packages`, `clinic users`, `clinic jobs`, `clinic env`, `clinic logs`, and `clinic history`.\n",
        report.clinic_version
    ));
    out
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
        let mut digest = build_digest(entries, LogSource::Journal, "test".into(), "w".into(), 12);
        // The log rotation summary rides beside the errors.
        digest.logrotate = clinic_core::logrotate::LogrotateSummary {
            state: clinic_core::logrotate::LogrotateState::Broken,
            faults: vec![clinic_core::logrotate::LogrotateFault {
                kind: clinic_core::logrotate::LogrotateFaultKind::MissingLogPath,
                file: "/etc/logrotate.d/app".to_string(),
                line: Some(1),
                subject: Some("/var/log/gone.log".to_string()),
                detail: "Line 1 of /etc/logrotate.d/app rotates /var/log/gone.log, which does not exist.".to_string(),
            }],
            files_total: 2,
            blocks_total: 1,
            paths_total: 1,
            paths_checked: 1,
            detail: "broken".to_string(),
            ..clinic_core::logrotate::LogrotateSummary::default()
        };
        let text = render_logs(&digest);
        assert!(text.contains("(x2)"));
        assert!(text.contains("hint:"));
        assert!(text.contains("try: clinic check"));
        assert!(text.contains("never runs them"));
        assert!(text.contains("Log rotation: broken (1 log path(s) in 1 block(s)"));
        assert!(text.contains("/var/log/gone.log, which does not exist"));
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
        // Fixture reports carry the not-collected firewall default.
        assert!(text.contains("Firewall:"));
        assert!(text.contains("could not be verified"));
    }

    #[test]
    fn net_render_shows_active_firewall() {
        use clinic_core::firewall::FirewallState;
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        std::fs::create_dir_all(proc_root.join("net")).unwrap();
        std::fs::write(
            proc_root.join("net").join("tcp"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 44444 1 0000000000000000 100 0 0 10 0\n",
        )
        .unwrap();
        let mut report = net_collect_from(&proc_root, &NetOptions::default());
        report.firewall = clinic_core::firewall::FirewallSummary {
            state: FirewallState::Active,
            tool: Some("firewalld".to_string()),
            default_input_policy: Some("reject".to_string()),
            open_ports: Vec::new(),
            open_services: vec!["ssh".to_string()],
            rules_known: true,
            detail: "firewalld is running.".to_string(),
        };
        let text = render_net(&report);
        assert!(text.contains("firewalld is active, default incoming policy reject"));
        assert!(text.contains("Open services: ssh"));
    }

    #[test]
    fn net_render_shows_risky_ssh_server() {
        use clinic_core::ssh_server::{LooseHostKey, RootLogin, SshServerState};
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        std::fs::create_dir_all(proc_root.join("net")).unwrap();
        std::fs::write(
            proc_root.join("net").join("tcp"),
            "  sl  local_address rem_address   st\n",
        )
        .unwrap();
        let mut report = net_collect_from(&proc_root, &NetOptions::default());
        report.ssh_server = clinic_core::ssh_server::SshServerSummary {
            state: SshServerState::Risky,
            config_present: true,
            listening: true,
            ports: vec![22],
            permit_root_login: RootLogin::Yes,
            loose_host_keys: vec![LooseHostKey {
                path: "/etc/ssh/ssh_host_rsa_key".to_string(),
                mode: 0o644,
            }],
            host_keys_checked: 1,
            detail:
                "The SSH server is listening with risky settings: root can sign in with a password."
                    .to_string(),
            ..clinic_core::ssh_server::SshServerSummary::default()
        };
        let text = render_net(&report);
        assert!(text.contains("SSH server:"));
        assert!(text.contains("listening with risky settings"));
        assert!(text.contains("Root sign-in: yes"));
        assert!(text.contains("ssh_host_rsa_key (mode 644)"));
    }

    #[test]
    fn net_render_shows_broken_name_lookups() {
        use clinic_core::name_lookups::{LocalhostState, LookupState, ResolvConfState};
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        std::fs::create_dir_all(proc_root.join("net")).unwrap();
        std::fs::write(
            proc_root.join("net").join("tcp"),
            "  sl  local_address rem_address   st\n",
        )
        .unwrap();
        let mut report = net_collect_from(&proc_root, &NetOptions::default());
        report.name_lookups = clinic_core::name_lookups::NameLookupSummary {
            state: LookupState::Broken,
            resolv_conf: ResolvConfState::Present,
            resolv_conf_target: None,
            nameservers: vec!["127.0.0.53".to_string()],
            invalid_nameservers: Vec::new(),
            search_domains: vec!["home.lan".to_string()],
            stub_resolver: true,
            stub_listening: false,
            resolved_active: Some(false),
            resolved_startable: Some(true),
            upstream_dns: Vec::new(),
            upstream_known: false,
            local_resolver_listening: false,
            nss_files: Some(true),
            nss_network_source: Some(true),
            nss_resolve: false,
            localhost: LocalhostState::Loopback,
            container: false,
            detail: "Programs are told to ask the stub resolver at 127.0.0.53, but systemd-resolved is not running, so nothing answers there.".to_string(),
        };
        let text = render_net(&report);
        assert!(text.contains("Name lookups (DNS):"));
        assert!(text.contains("  broken."));
        assert!(text.contains("Nameservers: 127.0.0.53"));
        assert!(
            text.contains("Stub resolver 127.0.0.53 is in use; systemd-resolved is not running")
        );
        assert!(text.contains("Search domains: home.lan"));
        assert!(text.contains("runs no test queries"));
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
    fn space_render_shows_unaccounted_space_note() {
        use clinic_core::space::{
            collect_from as space_collect_from, FilesystemInfo, SpaceOptions,
        };
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("f.bin"), vec![1u8; 100]).unwrap();
        let info = FilesystemInfo {
            source: "/dev/test".into(),
            mount_point: std::fs::canonicalize(root).unwrap().display().to_string(),
            total_bytes: 100_000_000_000,
            used_bytes: 50_000_000_000,
            available_bytes: 50_000_000_000,
            use_percent: 50.0,
        };
        let report = space_collect_from(root, &SpaceOptions::default(), Some(info));
        let text = render_space(&report);
        assert!(text.contains("deleted-open"), "{}", text);
        assert!(text.contains("clinic check"), "{}", text);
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
            clinic_core::mount_table::classify(&clinic_core::mount_table::MountTableEvidence {
                container: false,
                fstab: clinic_core::mount_table::FstabEvidence::Present(
                    "UUID=2222-bbbb /mnt/data ext4 defaults 0 2\n".to_string(),
                ),
                by_uuid: Default::default(),
                by_partuuid: Default::default(),
                by_label: Default::default(),
                by_partlabel: Default::default(),
                existing_paths: ["/mnt/data".to_string()].into_iter().collect(),
                mounted_points: Default::default(),
            }),
            clinic_core::boot_entries::classify(
                &clinic_core::boot_entries::BootEntriesEvidence {
                    container: false,
                    uefi: true,
                    efivars_present: true,
                    boot_order: Some(vec![0, 1]),
                    entries: vec![
                        clinic_core::boot_entries::RawBootEntry {
                            number: 0,
                            active: true,
                            description: "ubuntu".to_string(),
                            loader_path: Some("\\EFI\\ubuntu\\shimx64.efi".to_string()),
                            loader_present: Some(true),
                            partition_guid: Some(
                                "4d3c1f2a-6f5e-8b7a-9c0d-1e2f3a4b5c6d".to_string(),
                            ),
                        },
                        clinic_core::boot_entries::RawBootEntry {
                            number: 1,
                            active: true,
                            description: "old distro".to_string(),
                            loader_path: Some("\\EFI\\old\\grubx64.efi".to_string()),
                            loader_present: Some(false),
                            partition_guid: Some(
                                "4d3c1f2a-6f5e-8b7a-9c0d-1e2f3a4b5c6d".to_string(),
                            ),
                        },
                    ],
                    esp_mounted: true,
                },
            ),
            clinic_core::initramfs::evaluate(&clinic_core::initramfs::InitramfsInput {
                boot_readable: true,
                entries: &[
                    ("vmlinuz-6.8.0-45-generic".to_string(), Some(12_000_000)),
                    ("vmlinuz-6.8.0-41-generic".to_string(), Some(12_000_000)),
                    (
                        "initrd.img-6.8.0-41-generic".to_string(),
                        Some(90_000_000),
                    ),
                ],
                builder_configured: true,
                unified_images: false,
                running_release: Some("6.8.0-41-generic"),
                container: false,
            }),
            clinic_core::sysctl_config::SysctlConfigSummary {
                state: clinic_core::sysctl_config::SysctlConfigState::Broken,
                faults: vec![clinic_core::sysctl_config::SysctlFault {
                    kind: clinic_core::sysctl_config::SysctlFaultKind::UnknownKey,
                    file: "/etc/sysctl.d/10-tuning.conf".to_string(),
                    line: Some(3),
                    subject: Some("kernel.hostnme".to_string()),
                    detail: "names the kernel setting kernel.hostnme, but this kernel has no such setting, so the loader skips the line at boot and the value never takes effect.".to_string(),
                }],
                hidden_faults: 0,
                settings_checked: 5,
                files_checked: 2,
                unjudgeable: 1,
                detail: "the sysctl configuration has 1 fault, so a kernel setting written for boot never takes effect.".to_string(),
            },
            clinic_core::modules_load::ModulesLoadSummary {
                state: clinic_core::modules_load::ModulesLoadState::Broken,
                faults: vec![clinic_core::modules_load::ModulesLoadFault {
                    kind: clinic_core::modules_load::ModulesLoadFaultKind::UnknownModule,
                    file: "/etc/modules-load.d/10-net.conf".to_string(),
                    line: Some(2),
                    subject: Some("wiregaurd".to_string()),
                    detail: "requests the kernel module wiregaurd, but the running kernel 6.8.0-41-generic has no such module, so the request fails at every boot.".to_string(),
                }],
                hidden_faults: 0,
                modules_checked: 4,
                files_checked: 2,
                unjudgeable: 1,
                kernel_release: Some("6.8.0-41-generic".to_string()),
                detail: "the boot module requests have 1 fault, so a module requested at boot never loads.".to_string(),
            },
            clinic_core::crypttab::CrypttabSummary {
                state: clinic_core::crypttab::CrypttabState::Broken,
                faults: vec![clinic_core::crypttab::CrypttabFault {
                    kind: clinic_core::crypttab::CrypttabFaultKind::MissingDevice,
                    line: 1,
                    target: Some("data".to_string()),
                    subject: Some("UUID=9999-zzzz".to_string()),
                    mode: None,
                    exposure: None,
                    detail: "Line 1 unlocks UUID=9999-zzzz as data, but that device is not present, and the line carries no nofail.".to_string(),
                }],
                hidden_faults: 0,
                entries_total: 2,
                entries_checked: 2,
                entries_may_be_absent: 0,
                unjudgeable: 1,
                detail: "broken".to_string(),
            },
            clinic_core::tmpfiles::TmpfilesSummary {
                state: clinic_core::tmpfiles::TmpfilesState::Broken,
                faults: vec![clinic_core::tmpfiles::TmpfilesFault {
                    kind: clinic_core::tmpfiles::TmpfilesFaultKind::MissingUser,
                    file: "/etc/tmpfiles.d/10-app.conf".to_string(),
                    line: Some(2),
                    subject: Some("goneuser".to_string()),
                    detail: "gives /run/app to the user goneuser, but no such user exists on this machine.".to_string(),
                }],
                hidden_faults: 0,
                entries_checked: 5,
                files_checked: 2,
                unjudgeable: 1,
                detail: "the tmpfiles configuration has 1 fault.".to_string(),
            },
            &BootOptions::default(),
        );
        let text = render_boot(&report);
        assert!(
            text.contains("Startup mounts (/etc/fstab): broken"),
            "{}",
            text
        );
        assert!(text.contains("not present"), "{}", text);
        assert!(
            text.contains("Firmware boot entries: partly broken"),
            "{}",
            text
        );
        assert!(text.contains("not on its EFI system partition"), "{}", text);
        assert!(text.contains("Early-boot images: broken"), "{}", text);
        assert!(
            text.contains("initrd.img-6.8.0-45-generic is missing"),
            "{}",
            text
        );
        assert!(
            text.contains("Kernel settings (sysctl): broken (5 setting(s) checked in 2 file(s), 1 could not be judged)"),
            "{}",
            text
        );
        assert!(
            text.contains(
                "/etc/sysctl.d/10-tuning.conf line 3: names the kernel setting kernel.hostnme"
            ),
            "{}",
            text
        );
        assert!(
            text.contains("Boot module requests: broken (4 module request(s) checked in 2 file(s), 1 could not be judged)"),
            "{}",
            text
        );
        assert!(
            text.contains(
                "/etc/modules-load.d/10-net.conf line 2: requests the kernel module wiregaurd"
            ),
            "{}",
            text
        );
        assert!(
            text.contains("Temporary files (tmpfiles): broken (5 entry(ies) checked in 2 file(s), 1 could not be judged)"),
            "{}",
            text
        );
        assert!(
            text.contains(
                "/etc/tmpfiles.d/10-app.conf line 2: gives /run/app to the user goneuser"
            ),
            "{}",
            text
        );
        assert!(
            text.contains(
                "Encrypted drives (/etc/crypttab): broken (2 entries, 2 judged, 1 could not be judged)"
            ),
            "{}",
            text
        );
        assert!(text.contains("unlocks UUID=9999-zzzz as data"), "{}", text);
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
        let mut report = services_collect_from(
            ScopeInput {
                unit_files: Some("docker.service enabled enabled\ncups.service enabled enabled\nsshd.service enabled enabled\n"),
                units: Some("docker.service loaded active running Docker Application Container Engine\ncups.service loaded inactive dead CUPS Scheduler\nsshd.service loaded failed failed OpenSSH server daemon\n"),
                show: Some("Id=docker.service\nDescription=Docker Application Container Engine\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=812\nMemoryCurrent=1288490188\nCPUUsageNSec=754000000000\n"),
            },
            ScopeInput::default(),
            Some(16 * 1024 * 1024 * 1024),
            &ServicesOptions::default(),
        );
        report.unit_programs = clinic_core::unit_programs::UnitProgramsSummary {
            state: UnitProgramsState::Broken,
            faults: vec![clinic_core::unit_programs::UnitProgramFault {
                unit: "backup.service".to_string(),
                scope: clinic_core::unit_programs::UnitProgramScope::System,
                kind: clinic_core::unit_programs::UnitProgramFaultKind::ProgramMissing,
                program: Some("/opt/backup/run".to_string()),
                unit_file: Some("/etc/systemd/system/backup.service".to_string()),
                detail: "the program it runs, /opt/backup/run, does not exist, so systemd cannot start this service.".to_string(),
            }],
            hidden_faults: 0,
            container: false,
            detail: "1 enabled service cannot start as it stands.".to_string(),
        };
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
        assert!(text.contains("Enabled service programs"), "{}", text);
        assert!(
            text.contains("backup.service (system): the program it runs"),
            "{}",
            text
        );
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
        // No trust input: the section says so plainly.
        assert!(text.contains("Package trust (do updates prove where they came from?):"));
        assert!(text.contains("could not be verified"));
    }

    #[test]
    fn packages_render_names_unsigned_sources() {
        use clinic_core::package_trust::{PackageTrustSummary, TrustOffense, TrustState};
        use clinic_core::packages::{
            collect_from as packages_collect_from, PackagesInput, PackagesOptions,
        };
        use clinic_core::DistroInfo;
        let distro =
            DistroInfo::parse("NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n");
        let report = packages_collect_from(
            &distro,
            PackagesInput {
                inventory: Some("ii \tbash\t3000\t5.2-1\tamd64\n"),
                trust: Some(PackageTrustSummary {
                    state: TrustState::UnsignedAccepted,
                    offenses: vec![TrustOffense {
                        source: "the apt source for https://example.com/repo".to_string(),
                        file: "/etc/apt/sources.list.d/example.list".to_string(),
                        setting: "trusted=yes".to_string(),
                        repair: "remove `trusted=yes` and reference the signing key".to_string(),
                        global: false,
                    }],
                    hidden_offenses: 2,
                    global_offense: false,
                    detail: "3 package sources accept unsigned packages".to_string(),
                }),
                ..Default::default()
            },
            &PackagesOptions::default(),
        );
        let text = render_packages(&report);
        assert!(text.contains("3 sources accept unsigned packages"));
        assert!(text.contains("trusted=yes in /etc/apt/sources.list.d/example.list"));
        assert!(text.contains("and 2 more source(s)"));
        assert!(text.contains("Overall: Worth a look"));
        assert!(!text.contains('\u{2014}'));
    }

    #[test]
    fn packages_render_names_bad_states() {
        use clinic_core::package_state::{
            PackageIssueKind, PackageStateIssue, PackageStateSummary,
        };
        use clinic_core::packages::{
            collect_from as packages_collect_from, PackagesInput, PackagesOptions,
        };
        use clinic_core::DistroInfo;
        let distro =
            DistroInfo::parse("NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n");
        let report = packages_collect_from(
            &distro,
            PackagesInput {
                inventory: Some("ii \tbash\t3000\t5.2-1\tamd64\n"),
                state: Some(PackageStateSummary {
                    state: PackageStateKind::Broken,
                    issues: vec![PackageStateIssue {
                        kind: PackageIssueKind::DpkgBadState,
                        subject: "foo:amd64".to_string(),
                        detail: "dpkg lists this package as only half configured.".to_string(),
                        repair: "Run `sudo dpkg --configure -a`.".to_string(),
                    }],
                    hidden_issues: 2,
                    detail: "dpkg --audit lists 3 packages in a bad state.".to_string(),
                }),
                ..Default::default()
            },
            &PackagesOptions::default(),
        );
        let text = render_packages(&report);
        assert!(text.contains("Package state (can the package manager still work?):"));
        assert!(text.contains("3 bad states in the package database"));
        assert!(text.contains("foo:amd64: dpkg lists this package as only half configured."));
        assert!(text.contains("and 2 more in the same state"));
        assert!(text.contains("Overall: Worth a look"));
        assert!(!text.contains('\u{2014}'));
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
        let mut report = users_collect_from(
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
        report.sudo_config = clinic_core::sudo_config::SudoConfigSummary {
            state: SudoConfigState::Broken,
            errors: vec![clinic_core::sudo_config::SudoConfigError {
                kind: clinic_core::sudo_config::SudoErrorKind::Syntax,
                file: "/etc/sudoers".to_string(),
                line: Some(7),
                detail: "visudo reports a syntax error at line 7: syntax error.".to_string(),
            }],
            hidden_errors: 0,
            detail: "visudo reports 1 syntax error in the sudo rules.".to_string(),
        };
        report.pam_config = clinic_core::pam_config::PamConfigSummary {
            state: PamConfigState::Broken,
            faults: vec![clinic_core::pam_config::PamFault {
                kind: clinic_core::pam_config::PamFaultKind::MissingModule,
                file: "/etc/pam.d/sshd".to_string(),
                line: Some(3),
                subject: "pam_missing.so".to_string(),
                detail: "the auth step names pam_missing.so as required, but the module file does not exist.".to_string(),
            }],
            hidden_faults: 0,
            detail: "the sign-in stacks name 1 piece that does not exist.".to_string(),
        };
        report.sysusers = clinic_core::sysusers::SysusersSummary {
            state: clinic_core::sysusers::SysusersState::Broken,
            faults: vec![clinic_core::sysusers::SysusersFault {
                kind: clinic_core::sysusers::SysusersFaultKind::MissingUser,
                file: "/etc/sysusers.d/app.conf".to_string(),
                line: Some(2),
                subject: Some("goneuser".to_string()),
                detail: "adds the user goneuser to the group adm, but no such user exists on this machine.".to_string(),
            }],
            hidden_faults: 0,
            entries_checked: 4,
            files_checked: 2,
            unjudgeable: 0,
            detail: "the sysusers configuration has 1 fault.".to_string(),
        };
        report.login_config = clinic_core::login_config::LoginConfigSummary {
            state: LoginConfigState::Broken,
            faults: vec![clinic_core::login_config::LoginConfigFault {
                kind: clinic_core::login_config::LoginConfigFaultKind::MissingModule,
                file: "/etc/nsswitch.conf".to_string(),
                line: Some(1),
                subject: Some("sss".to_string()),
                detail: "the passwd line names the sss source, but its module file is gone."
                    .to_string(),
            }],
            hidden_faults: 0,
            entries_checked: 6,
            files_checked: 2,
            unjudgeable: 0,
            detail: "the account settings have 1 fault.".to_string(),
        };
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
        assert!(
            text.contains("Sudo rules (will sudo work when you reach for it?):"),
            "{}",
            text
        );
        assert!(
            text.contains("1 proven fault; sudo refuses commands"),
            "{}",
            text
        );
        assert!(text.contains("/etc/sudoers line 7"), "{}", text);
        assert!(
            text.contains("Sign-in rules (PAM) (will sign-in work?):"),
            "{}",
            text
        );
        assert!(
            text.contains("1 proven fault; sign-in steps that hit it fail"),
            "{}",
            text
        );
        assert!(text.contains("/etc/pam.d/sshd line 3"), "{}", text);
        assert!(
            text.contains(
                "System accounts (sysusers) (will the accounts services need be created?):"
            ),
            "{}",
            text
        );
        assert!(
            text.contains("1 proven fault; a system account or group is not created"),
            "{}",
            text
        );
        assert!(text.contains("/etc/sysusers.d/app.conf line 2"), "{}", text);
        assert!(
            text.contains(
                "Account settings (can accounts be found, and what defaults do new ones get?):"
            ),
            "{}",
            text
        );
        assert!(
            text.contains("1 proven fault; an account lookup source"),
            "{}",
            text
        );
        assert!(text.contains("/etc/nsswitch.conf line 1"), "{}", text);
    }

    #[test]
    fn hardware_render_shows_health_sections() {
        use clinic_core::hardware::{collect_from as hardware_collect_from, HardwareInput};
        use clinic_core::hwhealth::{
            BatteryHealth, DriveHealthReport, HealthVerdict, MemoryHealth, SensorKind, TempSensor,
            TempState, ThermalHealth,
        };
        let health = clinic_core::hwhealth::HardwareHealth {
            drives: vec![DriveHealthReport {
                name: "nvme0n1".to_string(),
                model: Some("Samsung SSD 990 PRO".to_string()),
                verdict: HealthVerdict::Watch,
                reasons: vec!["the drive has used 85% of its rated write life".to_string()],
                percentage_used: Some(85),
                tbw_written: Some("120 TB".to_string()),
                power_on_hours: Some(9000),
                temperature_c: Some(44),
                reallocated: None,
                pending: None,
                wear_remaining_percent: None,
                media_errors: Some(0),
                available_spare: Some(100),
                power_cycles: Some(300),
                unsafe_shutdowns: Some(2),
            }],
            batteries: vec![BatteryHealth {
                name: "BAT0".to_string(),
                model: Some("FixtureCell".to_string()),
                health_percent: Some(75.0),
                full_display: Some("42.0 Wh".to_string()),
                design_display: Some("56.0 Wh".to_string()),
                cycles: Some(812),
                charge_percent: Some(64),
                status: Some("Discharging".to_string()),
                failure: None,
                verdict: HealthVerdict::Watch,
                reasons: vec!["holds 75.0% of its design capacity".to_string()],
            }],
            thermals: ThermalHealth {
                sensors: vec![TempSensor {
                    label: "coretemp Core 0".to_string(),
                    celsius: 62.0,
                    crit_celsius: Some(100.0),
                    kind: SensorKind::Cpu,
                    state: TempState::Normal,
                }],
                fans: vec![clinic_core::hwhealth::FanReading {
                    label: "fan1".to_string(),
                    rpm: 1200,
                }],
                verdict: TempState::Normal,
                reasons: vec![],
            },
            memory: Some(MemoryHealth {
                total_bytes: 16_000_000_000,
                available_bytes: 8_000_000_000,
                swap_total_bytes: 4_000_000_000,
                swap_used_bytes: 0,
                ecc_corrected: Some(3),
                ecc_uncorrected: Some(0),
                verdict: HealthVerdict::Watch,
                reasons: vec!["the memory controller has corrected 3 memory errors".to_string()],
            }),
            gpus: vec![],
            unavailable: vec![],
        };
        let report = hardware_collect_from(HardwareInput {
            now_unix: 1_796_601_600,
            health,
            ..Default::default()
        });
        let text = render_hardware(&report);
        assert!(text.contains("Drive health:"), "{}", text);
        assert!(
            text.contains("/dev/nvme0n1 (Samsung SSD 990 PRO): Watch"),
            "{}",
            text
        );
        assert!(text.contains("85% of rated write life used"), "{}", text);
        assert!(text.contains("120 TB written"), "{}", text);
        assert!(text.contains("Battery health:"), "{}", text);
        assert!(
            text.contains("75.0% of design capacity (42.0 Wh of 56.0 Wh)"),
            "{}",
            text
        );
        assert!(text.contains("812 charge cycles"), "{}", text);
        assert!(text.contains("Temperatures and fans:"), "{}", text);
        assert!(
            text.contains("coretemp Core 0: 62°C (normal, maker limit 100°C)"),
            "{}",
            text
        );
        assert!(text.contains("fan1: 1,200 rpm"), "{}", text);
        assert!(text.contains("Memory health:"), "{}", text);
        assert!(
            text.contains("Error counters: 3 corrected, 0 uncorrected"),
            "{}",
            text
        );
        assert!(text.contains("how the parts are holding up"), "{}", text);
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
            secure_boot: clinic_core::secure_boot::SecureBootSummary {
                state: clinic_core::secure_boot::SecureBootState::Enforcing,
                secure_boot_enabled: Some(true),
                setup_mode: Some(false),
                container: false,
                detail: "Secure Boot is on".to_string(),
            },
            disk_encryption: clinic_core::disk_encryption::DiskEncryptionSummary {
                state: clinic_core::disk_encryption::EncryptionVerdict::Encrypted,
                system: clinic_core::disk_encryption::EncryptionVerdict::Encrypted,
                home: None,
                swap: clinic_core::disk_encryption::SwapEncryption::Encrypted,
                virtual_machine: false,
                container: false,
                detail: "the system filesystem is encrypted".to_string(),
            },
            udev_rules: clinic_core::udev_rules::UdevRulesSummary {
                state: clinic_core::udev_rules::UdevRulesState::Broken,
                faults: vec![clinic_core::udev_rules::UdevRulesFault {
                    kind: clinic_core::udev_rules::UdevRulesFaultKind::ProgramMissing,
                    file: "/etc/udev/rules.d/99-device.rules".to_string(),
                    line: Some(2),
                    subject: Some("/usr/local/bin/gone-helper".to_string()),
                    detail: "runs the helper program /usr/local/bin/gone-helper, but no such program exists.".to_string(),
                }],
                hidden_faults: 1,
                helpers_checked: 3,
                files_checked: 2,
                unjudgeable: 1,
                detail: "the admin-written udev rules have 2 faults".to_string(),
            },
            ..Default::default()
        });
        let text = render_hardware(&report);
        assert!(text.contains("what this machine is made of"), "{}", text);
        assert!(
            text.contains("Secure Boot: on (the firmware verifies the boot chain)"),
            "{}",
            text
        );
        assert!(
            text.contains("Disk encryption: on (a removed drive holds noise"),
            "{}",
            text
        );
        assert!(text.contains("Overall: Worth a look"), "{}", text);
        assert!(
            text.contains("Device rules that never take effect"),
            "{}",
            text
        );
        assert!(
            text.contains(
                "Device rules (udev): broken (3 helper program(s) checked in 2 admin rule file(s), 1 could not be judged)"
            ),
            "{}",
            text
        );
        assert!(
            text.contains("/etc/udev/rules.d/99-device.rules line 2"),
            "{}",
            text
        );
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
    fn env_render_shows_path_risks_and_privacy_edges() {
        use clinic_core::env::{
            collect_from as env_collect_from, DirProbe, EnvInput, EnvOptions, EnvProbes,
            ALLOWED_VARS,
        };
        let probes = EnvProbes {
            probe_dir: &|path: &str, _scan: bool| match path {
                "/home/mehdi/bin" => DirProbe {
                    exists: true,
                    is_directory: true,
                    mode: Some(0o777),
                    symlink: false,
                    canonical: Some("/home/mehdi/bin".to_string()),
                    executables: vec!["python3".to_string()],
                    truncated: false,
                    readable: true,
                },
                "/usr/bin" => DirProbe {
                    exists: true,
                    is_directory: true,
                    mode: Some(0o755),
                    symlink: false,
                    canonical: Some("/usr/bin".to_string()),
                    executables: vec!["python3".to_string(), "ls".to_string()],
                    truncated: false,
                    readable: true,
                },
                _ => DirProbe::default(),
            },
            file_exists: &|path: &str| path == "/bin/bash",
            file_size: &|path: &str| match path {
                "/home/mehdi/.bashrc" => Some((Some(2048), false)),
                _ => None,
            },
            dir_mode: &|path: &str| match path {
                "/run/user/1000" => Some(0o700),
                _ => None,
            },
        };
        let vars: Vec<(String, Option<String>)> = ALLOWED_VARS
            .iter()
            .map(|(name, _)| {
                let value = match *name {
                    "SHELL" => Some("/bin/bash".to_string()),
                    "LANG" => Some("en_US.UTF-8".to_string()),
                    "XDG_RUNTIME_DIR" => Some("/run/user/1000".to_string()),
                    _ => None,
                };
                ((*name).to_string(), value)
            })
            .collect();
        let report = env_collect_from(
            EnvInput {
                now_unix: 1_796_601_600,
                path_var: Some("/home/mehdi/bin:/usr/bin:".to_string()),
                home: Some("/home/mehdi".to_string()),
                login_shell: Some("/bin/bash".to_string()),
                umask: Some(0o022),
                vars,
                startup_candidates: vec![
                    ("/home/mehdi/.bashrc".to_string(), "home"),
                    ("/home/mehdi/.zshrc".to_string(), "home"),
                ],
            },
            &EnvOptions { top: 15 },
            &probes,
        );
        let text = render_env(&report);
        assert!(text.contains("your shell and search path"), "{}", text);
        assert!(text.contains("Overall: Worth a look"), "{}", text);
        assert!(text.contains("writable by everyone (0777)"), "{}", text);
        assert!(
            text.contains("(empty) (empty entry: searches the current folder)"),
            "{}",
            text
        );
        assert!(
            text.contains("python3: /home/mehdi/bin (#1) wins over /usr/bin (#2)"),
            "{}",
            text
        );
        assert!(text.contains("~/.bashrc:"), "{}", text);
        assert!(text.contains("contents are never read"), "{}", text);
        assert!(text.contains("only these are ever shown"), "{}", text);
        assert!(text.contains("umask 0022 (files start 0644"), "{}", text);
        assert!(text.contains("env-path check"), "{}", text);
    }

    #[test]
    fn startup_render_groups_entries_and_names_dead_ones() {
        use std::collections::HashMap;

        use clinic_core::startup::{
            collect_from as startup_collect_from, StartupInput, StartupOptions, StartupProbes,
        };
        let files: HashMap<String, String> = [
            (
                "/home/mehdi/.config/autostart/gone.desktop".to_string(),
                "[Desktop Entry]\nType=Application\nName=Gone App\nExec=/opt/gone/gone\n"
                    .to_string(),
            ),
            (
                "/etc/xdg/autostart/fixture.desktop".to_string(),
                "[Desktop Entry]\nType=Application\nName=Fixture App\nExec=fixture-app\n"
                    .to_string(),
            ),
            (
                "/etc/xdg/autostart/kde-only.desktop".to_string(),
                "[Desktop Entry]\nType=Application\nName=KDE App\nExec=fixture-app\nOnlyShowIn=KDE;\n"
                    .to_string(),
            ),
        ]
        .into_iter()
        .collect();
        let list_dir = |dir: &str| {
            let prefix = format!("{}/", dir);
            let mut names: Vec<String> = files
                .keys()
                .filter_map(|p| p.strip_prefix(&prefix).map(|s| s.to_string()))
                .filter(|n| !n.contains('/'))
                .collect();
            names.sort();
            clinic_core::startup::DirListing::Files(names)
        };
        let read_file = |path: &str| files.get(path).cloned();
        let program_found = |program: &str| Some(program == "fixture-app");
        let probes = StartupProbes {
            list_dir: &list_dir,
            read_file: &read_file,
            program_found: &program_found,
        };
        let report = startup_collect_from(
            StartupInput {
                now_unix: 1_796_601_600,
                home: Some("/home/mehdi".to_string()),
                dirs: vec![
                    ("/home/mehdi/.config/autostart".to_string(), "user"),
                    ("/etc/xdg/autostart".to_string(), "system"),
                ],
                current_desktops: vec!["GNOME".to_string()],
            },
            &StartupOptions,
            &probes,
        );
        let text = render_startup(&report);
        assert!(text.contains("what starts when you log in"), "{}", text);
        assert!(text.contains("Overall: Worth a look"), "{}", text);
        assert!(text.contains("Starts at login:"), "{}", text);
        assert!(
            text.contains("Worth a look (the program is gone):"),
            "{}",
            text
        );
        assert!(text.contains("Gone App"), "{}", text);
        assert!(text.contains("For another desktop:"), "{}", text);
        assert!(text.contains("Current desktop: GNOME."), "{}", text);
        assert!(text.contains("Entry files are read, never run"), "{}", text);
        assert!(text.contains("clinic services"), "{}", text);
    }

    fn bundle_fixture() -> BundleReport {
        serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "generated_at_unix": 1796601600,
            "generated_at": "2026-12-08T04:00:00Z",
            "clinic_version": "0.3.0",
            "verdict": "Ready to share",
            "notes": [
                {"level": "look", "text": "2 findings are high or critical. They lead the health section."},
                {"level": "good", "text": "Assembled locally. Nothing was sent anywhere."}
            ],
            "distro": {"name": "Ubuntu", "id": "ubuntu", "version_id": "24.04", "family": "debian"},
            "health": {
                "score": 87,
                "mood": "healthy",
                "findings_total": 3,
                "findings_by_severity": {"info": 0, "low": 1, "medium": 0, "high": 1, "critical": 1},
                "reclaimable_bytes": 5000000000u64,
                "flagged_bytes": 5000000000u64,
                "flagged_seconds": 0.0,
                "categories": [
                    {"category": "disk-pressure", "weight": 25.0, "deducted": 10.0},
                    {"category": "boot", "weight": 20.0, "deducted": 0.0},
                    {"category": "failed-services", "weight": 20.0, "deducted": 0.0},
                    {"category": "reclaimable-junk", "weight": 15.0, "deducted": 3.0},
                    {"category": "hygiene", "weight": 10.0, "deducted": 0.0},
                    {"category": "package-freshness", "weight": 10.0, "deducted": 0.0}
                ],
                "top_findings": [
                    {
                        "id": "giant-file-abc",
                        "title": "Giant file at ~/Videos/a`b\nc.mkv",
                        "severity": "high",
                        "family": "disk",
                        "points": 3.0,
                        "reason": "5.0 GB untouched in ~/Videos",
                        "fixable": true,
                        "bytes": 5000000000u64,
                        "seconds": null
                    },
                    {
                        "id": "smart-fail",
                        "title": "Drive reports failing health",
                        "severity": "critical",
                        "family": "disk",
                        "points": 8.0,
                        "reason": "Drive verdict FAILED",
                        "fixable": false,
                        "bytes": null,
                        "seconds": null
                    }
                ],
                "hidden_findings": 1,
                "skipped": [{"check_id": "smart-health", "reason": "smartctl is not installed"}],
                "skipped_total": 1,
                "hidden_skipped": 0,
                "changes": []
            },
            "machine": {
                "system": {
                    "vendor": "Fixture Inc",
                    "product": "FixtureBox 15",
                    "board": null,
                    "chassis": "Laptop",
                    "firmware_version": "1.2.3",
                    "firmware_date": "2019-05-01",
                    "virtual_machine": null
                },
                "cpu_model": "Fixture i5",
                "physical_cores": 4,
                "threads": 8,
                "max_mhz": 4200,
                "memory_total_bytes": 16000000000u64,
                "swap_total_bytes": 2000000000u64,
                "kernel_version": "6.8.0-45-generic",
                "architecture": "x86_64",
                "disks": [
                    {"name": "nvme0n1", "model": "Fixture NVMe", "size_bytes": 512000000000u64, "kind": "nvme", "holds_system": true}
                ],
                "disks_total": 1,
                "hidden_disks": 0,
                "graphics": [
                    {"name": "Fixture GPU", "vendor": "NVIDIA", "driver": "nvidia"}
                ],
                "hidden_graphics": 0,
                "secure_boot": "on",
                "disk_encryption": "encrypted",
                "udev_rules_problems": 2,
                "udev_rules_broken": true
            },
            "now": {
                "verdict": "Worth a look",
                "cpu_busy_percent": 42.0,
                "cpu_cores": 4,
                "load": {"one": 1.5, "five": 1.0, "fifteen": 0.5, "running": 2, "total_tasks": 300},
                "memory": {
                    "total_bytes": 16000000000u64,
                    "available_bytes": 8000000000u64,
                    "used_bytes": 7000000000u64,
                    "swap_total_bytes": 2000000000u64,
                    "swap_used_bytes": 100000000u64
                },
                "uptime_seconds": 7200,
                "hottest_temperature": {"label": "Core 0", "celsius": 71.0},
                "top_cpu": [
                    {"name": "fixture", "cpu_percent": 80.0, "cpu_share_percent": 20.0, "rss_bytes": 1000}
                ],
                "top_memory": [
                    {"name": "bigapp", "cpu_percent": 5.0, "cpu_share_percent": 1.0, "rss_bytes": 2000000000u64}
                ]
            },
            "boot": {
                "verdict": "Slow boot",
                "total_seconds": 34.0,
                "partial": false,
                "phases": [
                    {"phase": "kernel", "seconds": 2.0, "percent_of_total": 6.0},
                    {"phase": "userspace", "seconds": 32.0, "percent_of_total": 94.0}
                ],
                "slowest": [
                    {"unit": "NetworkManager-wait-online.service", "seconds": 9.0}
                ],
                "failed_units": ["sshd.service"],
                "failed_total": 1,
                "system_state": "degraded",
                "sysctl_problems": 2,
                "sysctl_broken": true,
                "modules_load_problems": 2,
                "modules_load_broken": true,
                "crypttab_problems": 2,
                "crypttab_broken": true,
                "tmpfiles_problems": 2,
                "tmpfiles_broken": true
            },
            "services": {
                "verdict": "Worth a look",
                "installed": 100,
                "running": 20,
                "running_system": 15,
                "running_user": 5,
                "finished": 3,
                "enabled_at_boot": 25,
                "enabled_not_running": 5,
                "failed": ["sshd.service"],
                "failed_total": 1,
                "masked": 1,
                "unit_programs_state": "broken",
                "unit_programs_faults": 2
            },
            "packages": {
                "verdict": "Worth a look",
                "package_manager": "apt",
                "installed": 784,
                "size_known": 780,
                "total_size_bytes": 2600000000u64,
                "manual_count": 158,
                "dependency_count": 626,
                "foreign_count": null,
                "held_count": 1,
                "orphan_count": 3,
                "orphan_size_bytes": 50000000u64,
                "pending_updates": 4,
                "security_updates": 2,
                "cache_bytes": 600000000u64,
                "snap_packages": 5,
                "flatpak_apps": 2,
                "flatpak_runtimes": 3,
                "trust_state": "unsigned-accepted",
                "unsigned_sources": 1,
                "package_state": "broken",
                "package_state_issues": 1,
                "biggest": [
                    {"name": "fonts-noto", "version": "1.0", "size_bytes": 326000000u64}
                ]
            },
            "accounts": {
                "verdict": "Worth a look",
                "accounts_total": 25,
                "human_accounts": 2,
                "system_accounts": 22,
                "root_accounts": 1,
                "administrators": 2,
                "can_log_in": 3,
                "hidden_users": 0,
                "empty_passwords": 1,
                "extra_root_accounts": 1,
                "passwordless_root": 1,
                "root_equivalent_members": 1,
                "system_login_shells": 1,
                "failed_logins_sampled": 73,
                "shadow_readable": true,
                "sudoers_readable": true,
                "sudo_config_state": "broken",
                "sudo_config_errors": 1,
                "pam_config_state": "broken",
                "pam_config_faults": 2,
                "sysusers_problems": 2,
                "sysusers_broken": true,
                "login_config_problems": 2,
                "login_config_broken": true
            },
            "scheduled": {
                "verdict": "Worth a look",
                "timers": 3,
                "timers_waiting": 2,
                "cron_entries": 6,
                "anacron_entries": 1,
                "problems": 1,
                "attention": [
                    {"kind": "timer-enabled-not-running", "subject": "idle.timer"}
                ],
                "attention_total": 1,
                "hidden_attention": 0,
                "next_job": {
                    "unit": "backup.timer",
                    "schedule_words": "every day at 03:30",
                    "next_run_unix": 1796650000,
                    "next_run_at": "2026-12-08T03:30:00Z"
                },
                "at_queued": 1
            },
            "errors": {
                "source": "journal",
                "window": "since 24 hours ago",
                "scanned": 100,
                "total_errors": 12,
                "groups": [
                    {
                        "unit": "sshd.service",
                        "count": 7,
                        "worst_priority": 3,
                        "first_seen_unix": 1000,
                        "last_seen_unix": 2000,
                        "hint": "Check disk\nspace now."
                    }
                ],
                "hidden_groups": 2,
                "busiest": {"unit": "sshd.service", "count": 7},
                "logrotate_problems": 1,
                "logrotate_broken": true
            },
            "trend": {
                "verdict": "Declining",
                "checkups": 2,
                "first_score": 97,
                "latest_score": 87,
                "score_change": -10,
                "best_score": 97,
                "worst_score": 87,
                "average_score": 92.0,
                "span_days": 3.0,
                "sparkline": "█▅"
            },
            "privacy": {
                "excluded": ["Hardware serial numbers and UUIDs (the clinic never reads them)"],
                "redactions": ["Home paths shortened to ~"]
            },
            "unavailable": [],
            "unavailable_total": 0
        }))
        .expect("bundle fixture must load")
    }

    #[test]
    fn bundle_render_shows_sections_and_privacy() {
        let text = render_bundle(&bundle_fixture());
        assert!(text.contains("# Linux Clinic support bundle"), "{}", text);
        assert!(
            text.contains("**Health score: 87/100 (Healthy)**"),
            "{}",
            text
        );
        assert!(text.contains("| Area | Points lost | Of |"), "{}", text);
        assert!(text.contains("| Disk pressure | 10 | 25 |"), "{}", text);
        assert!(text.contains("## Machine"), "{}", text);
        assert!(text.contains("NVMe drive, holds the system"), "{}", text);
        assert!(text.contains("- Secure Boot: on"), "{}", text);
        assert!(text.contains("- Disk encryption: encrypted"), "{}", text);
        assert!(
            text.contains(
                "Device rules (udev): 2 problem(s); admin-written device rules quietly never take effect"
            ),
            "{}",
            text
        );
        assert!(text.contains("## Right now"), "{}", text);
        assert!(text.contains("fixture (80% of one core)"), "{}", text);
        assert!(text.contains("## Boot"), "{}", text);
        assert!(
            text.contains("NetworkManager-wait-online.service (9.0s)"),
            "{}",
            text
        );
        assert!(
            text.contains(
                "Kernel settings (sysctl): 2 problem(s); settings written for boot never take effect"
            ),
            "{}",
            text
        );
        assert!(
            text.contains(
                "Boot module requests: 2 problem(s); kernel modules requested at boot never load"
            ),
            "{}",
            text
        );
        assert!(
            text.contains(
                "Temporary files (tmpfiles): 2 problem(s); rules systemd should apply at boot or on its cleanup timer never run"
            ),
            "{}",
            text
        );
        assert!(
            text.contains(
                "Encrypted-drive unlock list: 2 problem(s), including a drive or key the boot needs"
            ),
            "{}",
            text
        );
        assert!(text.contains("## Services"), "{}", text);
        assert!(text.contains("- Failed: sshd.service"), "{}", text);
        assert!(
            text.contains("Enabled service programs: 2 proven fault(s)"),
            "{}",
            text
        );
        assert!(text.contains("## Packages"), "{}", text);
        assert!(text.contains("(2 security)"), "{}", text);
        assert!(
            text.contains("Package trust: 1 source(s) accept unsigned packages"),
            "{}",
            text
        );
        assert!(
            text.contains("Package state: 1 bad state(s) in the package database"),
            "{}",
            text
        );
        assert!(
            text.contains("Sudo rules: 1 proven fault(s); sudo refuses commands"),
            "{}",
            text
        );
        assert!(
            text.contains(
                "Sign-in rules (PAM): 2 proven fault(s); sign-in steps that hit them fail"
            ),
            "{}",
            text
        );
        assert!(
            text.contains(
                "System accounts (sysusers): 2 problem(s); system accounts or groups systemd should create at boot are not created as written"
            ),
            "{}",
            text
        );
        assert!(
            text.contains(
                "Account settings: 2 problem(s); an account lookup source or a new-account default does not work as written"
            ),
            "{}",
            text
        );
        assert!(text.contains("## Accounts"), "{}", text);
        assert!(
            text.contains("Failed logins in recent records: 73"),
            "{}",
            text
        );
        assert!(text.contains("## Scheduled jobs"), "{}", text);
        assert!(
            text.contains("[timer enabled but not running] idle.timer"),
            "{}",
            text
        );
        assert!(text.contains("## Recent errors"), "{}", text);
        assert!(
            text.contains(
                "Log rotation: 1 problem(s); logs named by the rotation rules are not rotating as written"
            ),
            "{}",
            text
        );
        assert!(text.contains("Hint: Check disk space now."), "{}", text);
        assert!(text.contains("## Health trend"), "{}", text);
        assert!(text.contains("97 -> 87 (-10)"), "{}", text);
        assert!(text.contains("## Privacy"), "{}", text);
        assert!(text.contains("serial numbers"), "{}", text);
        assert!(text.contains("Review before posting"), "{}", text);
        assert!(text.contains("No telemetry, no network calls"), "{}", text);
        // Markdown safety: the backtick and newline in the
        // finding title are neutralized.
        assert!(text.contains("a'b c.mkv"), "{}", text);
        assert!(!text.contains("a`b"), "{}", text);
        assert!(!text.contains('\u{2014}'), "em dash in bundle render");
    }

    #[test]
    fn bundle_render_handles_gaps() {
        let mut report = bundle_fixture();
        report.trend = None;
        report.boot.total_seconds = None;
        report.boot.partial = true;
        report.errors.groups.clear();
        report.errors.busiest = None;
        report.unavailable = vec!["boot: firmware phase not reported".to_string()];
        report.unavailable_total = 3;
        let text = render_bundle(&report);
        assert!(text.contains("Total boot time: partial"), "{}", text);
        assert!(
            text.contains("Fewer than two recorded checkups"),
            "{}",
            text
        );
        assert!(text.contains("No error groups in the window."), "{}", text);
        assert!(text.contains("## Not available"), "{}", text);
        assert!(text.contains("... and 2 more gaps."), "{}", text);
    }

    #[test]
    fn md_helpers_escape_markdown() {
        assert_eq!(md_text("a`b\nc  d"), "a'b c d");
        assert_eq!(md_cell("a|b`c\nd"), "a\\|b'c d");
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
