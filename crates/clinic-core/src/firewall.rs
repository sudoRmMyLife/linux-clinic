//! Host firewall state: is anything guarding the listening ports?
//!
//! The ports check and the net tool both tell the user to make sure
//! "your firewall agrees", but nothing verified that a firewall is
//! actually running. This module reads the firewall tools' own
//! records (ufw, firewalld, nftables, iptables) plus their systemd
//! unit states and classifies what it finds. The classification is
//! conservative: a state is only claimed when the evidence proves
//! it. Reading nftables or iptables rules needs administrator
//! access, so without it those tools report "unknown" instead of a
//! guess, and the report says how to verify.
//!
//! Everything here is read-only. The clinic never enables, disables,
//! or edits a firewall: one wrong rule can cut off remote access,
//! so the check explains and hands the commands to the human.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::sys;

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_OPEN_ENTRIES: usize = 50;

/// Detail text of the default summary, used when no collection ran
/// (fixture reports in tests). The net report treats this exact
/// text as "not collected" and does not repeat it as unavailable.
pub const NOT_COLLECTED: &str = "Firewall state was not collected for this report.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FirewallState {
    /// A firewall is running and guarding incoming traffic.
    Active,
    /// A firewall tool is installed but switched off, or running
    /// with rules that guard nothing.
    Inactive,
    /// No firewall tooling was found on this machine.
    NotInstalled,
    /// Tooling exists but its state could not be verified, usually
    /// because reading the rules needs administrator access.
    Unknown,
}

impl FirewallState {
    pub fn label(&self) -> &'static str {
        match self {
            FirewallState::Active => "active",
            FirewallState::Inactive => "off",
            FirewallState::NotInstalled => "not installed",
            FirewallState::Unknown => "could not be verified",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallSummary {
    pub state: FirewallState,
    /// The tool the state refers to: "ufw", "firewalld",
    /// "nftables", or "iptables". Null when no tool was found or
    /// the state could not be tied to one tool.
    pub tool: Option<String>,
    /// Default incoming policy when known: "drop", "reject", or
    /// "accept". Null when it cannot be read.
    pub default_input_policy: Option<String>,
    /// Ports the firewall lists as open, as "22/tcp", sorted.
    /// Empty when no rules could be read; see `rules_known`.
    pub open_ports: Vec<String>,
    /// Named services the firewall lists as open, sorted.
    pub open_services: Vec<String>,
    /// True when `open_ports` and `open_services` reflect rules
    /// the clinic actually read. False when the lists are empty
    /// because the rules need administrator access to read.
    pub rules_known: bool,
    /// Plain-language read of the state and its limits.
    pub detail: String,
}

impl Default for FirewallSummary {
    fn default() -> Self {
        FirewallSummary {
            state: FirewallState::Unknown,
            tool: None,
            default_input_policy: None,
            open_ports: Vec::new(),
            open_services: Vec::new(),
            rules_known: false,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

impl FirewallSummary {
    /// Whether the read rules list this port as open, directly or
    /// through a named service. Only meaningful when
    /// `rules_known` is true.
    pub fn covers(&self, port: u16, proto: &str) -> bool {
        let needle = format!("{}/{}", port, proto);
        if self.open_ports.iter().any(|p| p == &needle) {
            return true;
        }
        self.open_services
            .iter()
            .any(|s| service_port(s) == Some(port))
    }
}

/// Well-known port for a firewall service or app-profile name, for
/// matching open services against listening ports. Covers the
/// firewalld service names and ufw app profiles a home or small
/// server machine is likely to use.
pub fn service_port(name: &str) -> Option<u16> {
    let key = name.trim().to_ascii_lowercase();
    let port = match key.as_str() {
        "ssh" | "openssh" => 22,
        "http" | "apache" | "nginx http" => 80,
        "https" | "apache secure" | "apache full" | "nginx https" | "nginx full" => 443,
        "domain" | "dns" => 53,
        "mdns" => 5353,
        "ipp" | "cups" => 631,
        "samba" | "smb" => 445,
        "nfs" => 2049,
        "mysql" => 3306,
        "postgresql" | "postgres" => 5432,
        "redis" => 6379,
        "mongodb" | "mongo" => 27017,
        "smtp" => 25,
        "submission" => 587,
        "pop3" => 110,
        "pop3s" => 995,
        "imap" => 143,
        "imaps" => 993,
        "ldap" => 389,
        "ldaps" => 636,
        "kerberos" => 88,
        "snmp" => 161,
        "openvpn" => 1194,
        "wireguard" => 51820,
        "cockpit" => 9090,
        "ftp" => 21,
        "telnet" => 23,
        "dhcpv6-client" => 546,
        "dhcp" => 67,
        "tftp" => 69,
        "rpcbind" => 111,
        "elasticsearch" => 9200,
        _ => return None,
    };
    Some(port)
}

/// True when this process runs inside a container, where the host
/// machine's firewall guards the network and judging the local
/// tooling would mislead.
pub fn in_container() -> bool {
    in_container_at(Path::new("/"))
}

fn in_container_at(root: &Path) -> bool {
    root.join(".dockerenv").exists() || root.join("run/.containerenv").exists()
}

/// Evidence gathered from the system, before classification. Kept
/// separate so the classification is a pure function tests can
/// drive with fixtures.
#[derive(Debug, Default)]
pub struct FirewallEvidence {
    pub container: bool,
    pub ufw_present: bool,
    /// ENABLED from /etc/ufw/ufw.conf, when readable.
    pub ufw_conf_enabled: Option<bool>,
    /// DEFAULT_INPUT_POLICY from /etc/default/ufw, normalized.
    pub ufw_default_policy: Option<String>,
    /// Parsed `ufw status verbose`; None when it could not be run
    /// (it needs root) or its output did not parse.
    pub ufw_status: Option<UfwStatus>,
    /// ufw.service ActiveState == "active", when systemd answered.
    pub ufw_unit_active: Option<bool>,
    pub firewalld_present: bool,
    /// `firewall-cmd --state`: Some(true) running.
    pub firewalld_running: Option<bool>,
    pub firewalld_unit_active: Option<bool>,
    pub firewalld_zone: Option<String>,
    pub firewalld_open: Option<OpenList>,
    /// Zone target from `firewall-cmd --list-all`, normalized.
    pub firewalld_policy: Option<String>,
    pub nft_present: bool,
    pub nft_unit_active: Option<bool>,
    /// Parsed `nft list ruleset`; None when unreadable.
    pub nft_rules: Option<RuleInfo>,
    pub iptables_present: bool,
    /// Parsed `iptables -S`; None when unreadable.
    pub iptables_rules: Option<RuleInfo>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UfwStatus {
    pub active: bool,
    pub default_input_policy: Option<String>,
    pub open: OpenList,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct OpenList {
    pub ports: Vec<String>,
    pub services: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RuleInfo {
    pub has_input_chain: bool,
    pub input_policy: Option<String>,
    pub input_rules: usize,
    pub open: OpenList,
}

/// Collect the firewall summary from the real system.
pub fn collect_firewall() -> FirewallSummary {
    classify(&collect_evidence())
}

pub fn collect_evidence() -> FirewallEvidence {
    let mut ev = FirewallEvidence {
        container: in_container(),
        ..FirewallEvidence::default()
    };

    let units = unit_states(&[
        "ufw.service",
        "firewalld.service",
        "nftables.service",
        "iptables.service",
    ]);
    let unit_present = |name: &str| -> bool {
        units
            .get(name)
            .is_some_and(|u| u.load_state != "not-found" && !u.load_state.is_empty())
    };
    // A unit systemd does not know (LoadState not-found) carries
    // no active-state evidence: absent is not the same as stopped.
    let unit_active = |name: &str| -> Option<bool> {
        units.get(name).and_then(|u| {
            if u.load_state == "not-found" || u.load_state.is_empty() {
                None
            } else {
                Some(u.active_state == "active")
            }
        })
    };

    // ufw. The status command needs root, but the config files are
    // world-readable and carry the enabled flag and default policy.
    ev.ufw_present = sys::which("ufw") || unit_present("ufw.service");
    ev.ufw_unit_active = unit_active("ufw.service");
    if ev.ufw_present {
        if let Some(conf) = sys::read_capped(Path::new("/etc/ufw/ufw.conf"), 64 * 1024) {
            ev.ufw_conf_enabled = parse_ufw_conf_enabled(&conf);
        }
        if let Some(defaults) = sys::read_capped(Path::new("/etc/default/ufw"), 64 * 1024) {
            ev.ufw_default_policy = parse_ufw_default_policy(&defaults);
        }
        if let Some(out) = sys::run_capture_timeout("ufw", &["status", "verbose"], PROBE_TIMEOUT) {
            if out.success {
                ev.ufw_status = parse_ufw_status(&out.stdout);
            }
        }
    }

    // firewalld. State and zone reads work without root through
    // its D-Bus interface on most setups; failures stay unknown.
    ev.firewalld_present = sys::which("firewall-cmd") || unit_present("firewalld.service");
    ev.firewalld_unit_active = unit_active("firewalld.service");
    if ev.firewalld_present {
        if let Some(out) = sys::run_capture_timeout("firewall-cmd", &["--state"], PROBE_TIMEOUT) {
            ev.firewalld_running = parse_firewalld_state(&out.stdout);
        }
        if ev.firewalld_running == Some(true) {
            if let Some(out) =
                sys::run_capture_timeout("firewall-cmd", &["--get-default-zone"], PROBE_TIMEOUT)
            {
                if out.success {
                    let zone = out.stdout.trim().to_string();
                    if !zone.is_empty() && zone.len() <= 64 {
                        ev.firewalld_zone = Some(zone);
                    }
                }
            }
            if let Some(out) =
                sys::run_capture_timeout("firewall-cmd", &["--list-all"], PROBE_TIMEOUT)
            {
                if out.success {
                    if let Some((open, policy)) = parse_firewalld_list_all(&out.stdout) {
                        ev.firewalld_open = Some(open);
                        ev.firewalld_policy = policy;
                    }
                }
            }
        }
    }

    // nftables and iptables. Reading rules needs CAP_NET_ADMIN;
    // unprivileged runs fail and the state stays honestly unknown
    // unless the service state settles it.
    ev.nft_present = sys::which("nft") || unit_present("nftables.service");
    ev.nft_unit_active = unit_active("nftables.service");
    if ev.nft_present {
        if let Some(out) = sys::run_capture_timeout("nft", &["list", "ruleset"], PROBE_TIMEOUT) {
            if out.success {
                ev.nft_rules = Some(parse_nft_ruleset(&out.stdout));
            }
        }
    }
    ev.iptables_present = sys::which("iptables") || unit_present("iptables.service");
    if ev.iptables_present {
        if let Some(out) = sys::run_capture_timeout("iptables", &["-S"], PROBE_TIMEOUT) {
            if out.success {
                ev.iptables_rules = Some(parse_iptables_s(&out.stdout));
            }
        }
    }

    ev
}

/// Classify gathered evidence into a summary. Pure: same evidence,
/// same summary. An active verdict from any tool wins over an
/// inactive one from another, because several tools can be
/// installed while only one guards the machine.
pub fn classify(ev: &FirewallEvidence) -> FirewallSummary {
    if ev.container {
        return FirewallSummary {
            state: FirewallState::Unknown,
            detail: "This looks like a container, where the host machine's firewall guards the network. The clinic does not judge firewall state inside containers.".to_string(),
            ..FirewallSummary::default()
        };
    }

    // Active verdicts, strongest evidence first.
    if ev.firewalld_running == Some(true) || ev.firewalld_unit_active == Some(true) {
        let (open, rules_known, policy) = match &ev.firewalld_open {
            Some(o) => (o.clone(), true, ev.firewalld_policy.clone()),
            None => (OpenList::default(), false, None),
        };
        let zone = ev.firewalld_zone.as_deref().unwrap_or("default");
        let detail = if rules_known {
            format!(
                "firewalld is running. Its default zone ({}) decides which incoming connections are allowed; the open ports and services below come from that zone.",
                zone
            )
        } else {
            "firewalld is running, so it guards incoming connections. Its rule list could not be read, so open ports are not listed.".to_string()
        };
        return FirewallSummary {
            state: FirewallState::Active,
            tool: Some("firewalld".to_string()),
            default_input_policy: policy,
            open_ports: open.ports,
            open_services: open.services,
            rules_known,
            detail,
        };
    }
    if let Some(status) = &ev.ufw_status {
        if status.active {
            return FirewallSummary {
                state: FirewallState::Active,
                tool: Some("ufw".to_string()),
                default_input_policy: status.default_input_policy.clone(),
                open_ports: status.open.ports.clone(),
                open_services: status.open.services.clone(),
                rules_known: true,
                detail: "ufw is active. Its rules decide which incoming connections are allowed; the open ports and services below come from its rule list.".to_string(),
            };
        }
    }
    if ev.ufw_conf_enabled == Some(true) && ev.ufw_unit_active != Some(false) {
        return FirewallSummary {
            state: FirewallState::Active,
            tool: Some("ufw".to_string()),
            default_input_policy: ev.ufw_default_policy.clone(),
            open_ports: Vec::new(),
            open_services: Vec::new(),
            rules_known: false,
            detail: "ufw is enabled in its configuration, so it guards incoming connections. Its rule list needs administrator access to read, so open ports are not listed.".to_string(),
        };
    }
    if let Some(rules) = &ev.nft_rules {
        if guards(rules) {
            return FirewallSummary {
                state: FirewallState::Active,
                tool: Some("nftables".to_string()),
                default_input_policy: rules.input_policy.clone(),
                open_ports: rules.open.ports.clone(),
                open_services: rules.open.services.clone(),
                rules_known: true,
                detail: format!(
                    "nftables rules are loaded and guard incoming traffic ({} input rule(s) read).",
                    rules.input_rules
                ),
            };
        }
    }
    if ev.nft_unit_active == Some(true) {
        return FirewallSummary {
            state: FirewallState::Active,
            tool: Some("nftables".to_string()),
            default_input_policy: None,
            open_ports: Vec::new(),
            open_services: Vec::new(),
            rules_known: false,
            detail: "The nftables service is running, so its rules load at boot and guard incoming connections. Reading the rules themselves needs administrator access, so open ports are not listed.".to_string(),
        };
    }
    if let Some(rules) = &ev.iptables_rules {
        if guards(rules) {
            return FirewallSummary {
                state: FirewallState::Active,
                tool: Some("iptables".to_string()),
                default_input_policy: rules.input_policy.clone(),
                open_ports: rules.open.ports.clone(),
                open_services: rules.open.services.clone(),
                rules_known: true,
                detail: format!(
                    "iptables rules are loaded and guard incoming traffic ({} input rule(s) read).",
                    rules.input_rules
                ),
            };
        }
    }

    // Inactive verdicts: installed, provably not guarding.
    if let Some(status) = &ev.ufw_status {
        if !status.active {
            return inactive(
                "ufw",
                "ufw is installed but switched off, so it guards nothing right now.",
            );
        }
    }
    if ev.ufw_conf_enabled == Some(false) {
        return inactive("ufw", "ufw is installed but switched off in its configuration, so it guards nothing right now.");
    }
    if ev.ufw_conf_enabled == Some(true) && ev.ufw_unit_active == Some(false) {
        return inactive("ufw", "ufw is enabled in its configuration but its service is not running, so its rules are not loaded.");
    }
    if ev.firewalld_running == Some(false) || ev.firewalld_unit_active == Some(false) {
        return inactive(
            "firewalld",
            "firewalld is installed but not running, so it guards nothing right now.",
        );
    }
    if let Some(rules) = &ev.nft_rules {
        if !guards(rules) {
            return inactive("nftables", "nftables is installed, but its loaded rules have no input guard: incoming traffic is accepted by default with no rules filtering it.");
        }
    }
    if let Some(rules) = &ev.iptables_rules {
        if !guards(rules) {
            return inactive("iptables", "iptables is installed, but its loaded rules accept incoming traffic by default with no rules filtering it, so it guards nothing right now.");
        }
    }

    if !ev.ufw_present && !ev.firewalld_present && !ev.nft_present && !ev.iptables_present {
        return FirewallSummary {
            state: FirewallState::NotInstalled,
            tool: None,
            default_input_policy: None,
            open_ports: Vec::new(),
            open_services: Vec::new(),
            rules_known: false,
            detail: "No host firewall tool (ufw, firewalld, nftables, or iptables) was found on this machine. Rules could still exist where the clinic cannot see them, such as a router or a cloud network.".to_string(),
        };
    }

    // Tooling exists but no verdict could be proven.
    let mut blockers: Vec<String> = Vec::new();
    if ev.nft_present && ev.nft_rules.is_none() {
        blockers.push(
            "nftables is installed, but reading its rules needs administrator access".to_string(),
        );
    }
    if ev.iptables_present && ev.iptables_rules.is_none() {
        blockers.push(
            "iptables is installed, but reading its rules needs administrator access".to_string(),
        );
    }
    if ev.ufw_present && ev.ufw_conf_enabled.is_none() && ev.ufw_status.is_none() {
        blockers.push(
            "ufw is installed, but neither its configuration nor its status could be read"
                .to_string(),
        );
    }
    if ev.firewalld_present && ev.firewalld_running.is_none() && ev.firewalld_unit_active.is_none()
    {
        blockers
            .push("firewalld is installed, but its service state could not be read".to_string());
    }
    let detail = if blockers.is_empty() {
        "Firewall tooling is present, but its state could not be verified from the records the clinic can read. Running with sudo can verify it.".to_string()
    } else {
        format!(
            "{}, so the clinic cannot tell whether this machine is guarded. Running with sudo can verify it.",
            capitalize(&blockers.join("; "))
        )
    };
    FirewallSummary {
        state: FirewallState::Unknown,
        tool: None,
        default_input_policy: None,
        open_ports: Vec::new(),
        open_services: Vec::new(),
        rules_known: false,
        detail,
    }
}

fn inactive(tool: &str, detail: &str) -> FirewallSummary {
    FirewallSummary {
        state: FirewallState::Inactive,
        tool: Some(tool.to_string()),
        default_input_policy: None,
        open_ports: Vec::new(),
        open_services: Vec::new(),
        rules_known: false,
        detail: detail.to_string(),
    }
}

/// Whether read rules actually filter incoming traffic: an input
/// chain that drops or rejects by default, or any input rules at
/// all (a rule set with an accept policy can still guard specific
/// ports, and the open list then says which).
fn guards(rules: &RuleInfo) -> bool {
    rules.has_input_chain
        && (matches!(rules.input_policy.as_deref(), Some("drop") | Some("reject"))
            || rules.input_rules > 0)
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

// ---- parsers ---------------------------------------------------------------

#[derive(Debug, Default)]
struct UnitState {
    load_state: String,
    active_state: String,
}

fn unit_states(units: &[&str]) -> HashMap<String, UnitState> {
    let mut args: Vec<&str> = vec!["show", "-p", "Id", "-p", "LoadState", "-p", "ActiveState"];
    args.extend(units.iter().copied());
    match sys::run_capture_timeout("systemctl", &args, PROBE_TIMEOUT) {
        Some(out) => parse_unit_show(&out.stdout),
        None => HashMap::new(),
    }
}

/// Parse `systemctl show` blocks: blank-line-separated groups of
/// Key=Value lines, one group per unit.
fn parse_unit_show(stdout: &str) -> HashMap<String, UnitState> {
    let mut map: HashMap<String, UnitState> = HashMap::new();
    let mut id: Option<String> = None;
    let mut state = UnitState::default();
    let flush =
        |map: &mut HashMap<String, UnitState>, id: &mut Option<String>, state: &mut UnitState| {
            if let Some(name) = id.take() {
                map.insert(name, std::mem::take(state));
            }
        };
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            flush(&mut map, &mut id, &mut state);
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            match key {
                "Id" => id = Some(value.to_string()),
                "LoadState" => state.load_state = value.to_string(),
                "ActiveState" => state.active_state = value.to_string(),
                _ => {}
            }
        }
    }
    flush(&mut map, &mut id, &mut state);
    map
}

/// ENABLED=yes/no from /etc/ufw/ufw.conf.
fn parse_ufw_conf_enabled(conf: &str) -> Option<bool> {
    for line in conf.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if key.trim() == "ENABLED" {
                return match value.trim().to_ascii_lowercase().as_str() {
                    "yes" => Some(true),
                    "no" => Some(false),
                    _ => None,
                };
            }
        }
    }
    None
}

/// DEFAULT_INPUT_POLICY="DROP" from /etc/default/ufw, normalized
/// to drop/reject/accept.
fn parse_ufw_default_policy(defaults: &str) -> Option<String> {
    for line in defaults.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if key.trim() == "DEFAULT_INPUT_POLICY" {
                return normalize_policy(value.trim().trim_matches('"'));
            }
        }
    }
    None
}

fn normalize_policy(raw: &str) -> Option<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "drop" | "deny" => Some("drop".to_string()),
        "reject" => Some("reject".to_string()),
        "accept" | "allow" => Some("accept".to_string()),
        _ => None,
    }
}

/// Parse `ufw status verbose`. Rule lines look like
/// "22/tcp   ALLOW IN   Anywhere" or "OpenSSH   ALLOW IN   Anywhere",
/// with "(v6)" twins that dedupe away.
fn parse_ufw_status(stdout: &str) -> Option<UfwStatus> {
    let mut active: Option<bool> = None;
    let mut policy: Option<String> = None;
    let mut open = OpenList::default();
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Status:") {
            active = Some(rest.trim() == "active");
            continue;
        }
        if let Some(rest) = line.strip_prefix("Default:") {
            // "deny (incoming), allow (outgoing), disabled (routed)"
            if let Some(first) = rest.split(',').next() {
                let word = first.split_whitespace().next().unwrap_or("");
                policy = normalize_policy(word);
            }
            continue;
        }
        // Rule rows read "<target>  ALLOW IN  <from>". LIMIT rows
        // still allow the port (rate-limited), so they count as
        // open; DENY and REJECT rows do not.
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 3 {
            let target = fields[0];
            let action = fields[1];
            if fields[2] == "IN" && (action == "ALLOW" || action == "LIMIT") {
                push_open_target(&mut open, target);
            }
        }
    }
    let active = active?;
    finish_open(&mut open);
    Some(UfwStatus {
        active,
        default_input_policy: policy,
        open,
    })
}

/// Add one ufw rule target ("22/tcp", "8080", "OpenSSH",
/// "22/tcp (v6)" already split so v6 arrives as its own row with
/// the same first field) to the open list.
fn push_open_target(open: &mut OpenList, target: &str) {
    let target = target.trim();
    if target.is_empty() || target.len() > 64 {
        return;
    }
    if let Some((port, proto)) = target.split_once('/') {
        if port.parse::<u16>().is_ok() && matches!(proto, "tcp" | "udp") {
            open.ports.push(format!("{}/{}", port, proto));
            return;
        }
    }
    if target.parse::<u16>().is_ok() {
        open.ports.push(format!("{}/tcp", target));
        open.ports.push(format!("{}/udp", target));
        return;
    }
    // Port ranges and anything else with a slash stays a service
    // name only when it reads like one; ranges are skipped rather
    // than guessed at.
    if target
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
    {
        open.services.push(target.to_string());
    }
}

fn finish_open(open: &mut OpenList) {
    open.ports.sort_by_key(|a| port_key(a));
    open.ports.dedup();
    open.ports.truncate(MAX_OPEN_ENTRIES);
    open.services.sort();
    open.services.dedup();
    open.services.truncate(MAX_OPEN_ENTRIES);
}

fn port_key(entry: &str) -> (u16, String) {
    match entry.split_once('/') {
        Some((port, proto)) => (port.parse().unwrap_or(0), proto.to_string()),
        None => (0, entry.to_string()),
    }
}

/// `firewall-cmd --state` prints "running" or "not running".
fn parse_firewalld_state(stdout: &str) -> Option<bool> {
    match stdout.trim() {
        "running" => Some(true),
        "not running" => Some(false),
        _ => None,
    }
}

/// Parse `firewall-cmd --list-all`: services, ports, and the zone
/// target. The target "default" rejects with an ICMP refusal, so
/// it normalizes to "reject".
fn parse_firewalld_list_all(stdout: &str) -> Option<(OpenList, Option<String>)> {
    let mut open = OpenList::default();
    let mut policy: Option<String> = None;
    let mut saw_zone_line = false;
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("services:") {
            saw_zone_line = true;
            for name in rest.split_whitespace() {
                if name.len() <= 64 {
                    open.services.push(name.to_string());
                }
            }
        } else if let Some(rest) = line.strip_prefix("ports:") {
            saw_zone_line = true;
            for entry in rest.split_whitespace() {
                if let Some((port, proto)) = entry.split_once('/') {
                    if port.parse::<u16>().is_ok() && matches!(proto, "tcp" | "udp") {
                        open.ports.push(format!("{}/{}", port, proto));
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("target:") {
            saw_zone_line = true;
            policy = match rest.trim().to_ascii_lowercase().as_str() {
                "accept" => Some("accept".to_string()),
                "drop" => Some("drop".to_string()),
                "reject" | "default" => Some("reject".to_string()),
                _ => None,
            };
        }
    }
    if !saw_zone_line {
        return None;
    }
    finish_open(&mut open);
    Some((open, policy))
}

/// Parse `nft list ruleset`: find input chains, their policy, rule
/// count, and accepted destination ports. The output is a nested
/// brace structure; a small state machine tracks chain blocks.
fn parse_nft_ruleset(stdout: &str) -> RuleInfo {
    let mut info = RuleInfo {
        has_input_chain: false,
        input_policy: None,
        input_rules: 0,
        open: OpenList::default(),
    };
    let mut in_input_chain = false;
    let mut depth: i32 = 0;
    let mut chain_depth: i32 = 0;
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.starts_with("chain ") {
            // "chain input {" or "chain INPUT {"
            let name = line
                .strip_prefix("chain ")
                .unwrap_or("")
                .trim_end_matches('{')
                .trim()
                .to_ascii_lowercase();
            in_input_chain = name == "input";
            if in_input_chain {
                info.has_input_chain = true;
                chain_depth = depth;
            }
        }
        if in_input_chain {
            if line.starts_with("type ") && line.contains("hook input") {
                info.has_input_chain = true;
            }
            if let Some(idx) = line.find("policy ") {
                // The policy usually rides on the type line:
                // "type filter hook input priority 0; policy drop;"
                let rest = &line[idx + "policy ".len()..];
                let word = rest.split(';').next().unwrap_or("").trim();
                info.input_policy = normalize_policy(word);
            } else if is_nft_rule_line(line) {
                info.input_rules += 1;
                collect_nft_dports(line, &mut info.open);
            }
        }
        depth += line.matches('{').count() as i32;
        depth -= line.matches('}').count() as i32;
        if in_input_chain && depth <= chain_depth && line.contains('}') {
            in_input_chain = false;
        }
    }
    finish_open(&mut info.open);
    info
}

fn is_nft_rule_line(line: &str) -> bool {
    if line.is_empty()
        || line.starts_with("type ")
        || line.starts_with("policy ")
        || line.starts_with("chain ")
        || line.starts_with("table ")
        || line == "{"
        || line == "}"
    {
        return false;
    }
    // Rule lines carry a verdict or a match. Counting every
    // remaining line inside the chain is close enough for the
    // guarding verdict; comments are the only noise to skip.
    !line.starts_with('#')
}

/// Collect accepted destination ports from one nft rule line:
/// "tcp dport 22 accept", "tcp dport { 22, 80 } accept",
/// "udp dport 53 accept".
fn collect_nft_dports(line: &str, open: &mut OpenList) {
    if !line.contains("accept") {
        return;
    }
    let proto = if line.contains("udp ") || line.starts_with("udp") {
        "udp"
    } else {
        "tcp"
    };
    let Some(idx) = line.find("dport") else {
        return;
    };
    let rest = &line[idx + "dport".len()..];
    // Port numbers sit between "dport" and the verdict word. A
    // range like 8000-8010 contributes its endpoints; ranges are
    // rare in hand-written rulesets and the endpoints still name
    // the service family honestly.
    let span = match rest.find("accept") {
        Some(end) => &rest[..end],
        None => rest,
    };
    let mut current = String::new();
    let mut numbers: Vec<u16> = Vec::new();
    for ch in span.chars() {
        if ch.is_ascii_digit() {
            current.push(ch);
        } else {
            if let Ok(n) = current.parse::<u16>() {
                numbers.push(n);
            }
            current.clear();
        }
    }
    if let Ok(n) = current.parse::<u16>() {
        numbers.push(n);
    }
    for n in numbers.into_iter().take(20) {
        open.ports.push(format!("{}/{}", n, proto));
    }
}

/// Parse `iptables -S`: "-P INPUT DROP" policies and
/// "-A INPUT ... -j ACCEPT" rules with --dport.
fn parse_iptables_s(stdout: &str) -> RuleInfo {
    let mut info = RuleInfo {
        has_input_chain: false,
        input_policy: None,
        input_rules: 0,
        open: OpenList::default(),
    };
    for line in stdout.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 3 && fields[0] == "-P" && fields[1] == "INPUT" {
            info.has_input_chain = true;
            info.input_policy = normalize_policy(fields[2]);
            continue;
        }
        if fields.len() >= 2 && fields[0] == "-A" && fields[1] == "INPUT" {
            info.has_input_chain = true;
            info.input_rules += 1;
            let accepts = fields.windows(2).any(|w| w[0] == "-j" && w[1] == "ACCEPT");
            if accepts {
                let proto = fields
                    .windows(2)
                    .find(|w| w[0] == "-p")
                    .map(|w| w[1])
                    .unwrap_or("tcp");
                if let Some(w) = fields.windows(2).find(|w| w[0] == "--dport") {
                    if let Ok(port) = w[1].parse::<u16>() {
                        if matches!(proto, "tcp" | "udp") {
                            info.open.ports.push(format!("{}/{}", port, proto));
                        }
                    }
                }
            }
        }
    }
    finish_open(&mut info.open);
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ufw_conf() {
        assert_eq!(parse_ufw_conf_enabled("ENABLED=yes\n"), Some(true));
        assert_eq!(parse_ufw_conf_enabled("# c\nENABLED=no\n"), Some(false));
        assert_eq!(parse_ufw_conf_enabled("LOGLEVEL=low\n"), None);
        assert_eq!(parse_ufw_conf_enabled("ENABLED=maybe\n"), None);
    }

    #[test]
    fn parses_ufw_default_policy() {
        assert_eq!(
            parse_ufw_default_policy("DEFAULT_INPUT_POLICY=\"DROP\"\n"),
            Some("drop".to_string())
        );
        assert_eq!(
            parse_ufw_default_policy("DEFAULT_INPUT_POLICY=\"ACCEPT\"\n"),
            Some("accept".to_string())
        );
        assert_eq!(parse_ufw_default_policy("# none\n"), None);
    }

    #[test]
    fn parses_ufw_status_active() {
        let s = "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere\nOpenSSH                    ALLOW IN    Anywhere\n8080                       ALLOW IN    Anywhere\n22/tcp (v6)                ALLOW IN    Anywhere (v6)\n443/tcp                    DENY IN     Anywhere\n";
        let st = parse_ufw_status(s).unwrap();
        assert!(st.active);
        assert_eq!(st.default_input_policy.as_deref(), Some("drop"));
        assert_eq!(st.open.ports, vec!["22/tcp", "8080/tcp", "8080/udp"]);
        assert_eq!(st.open.services, vec!["OpenSSH"]);
    }

    #[test]
    fn parses_ufw_status_inactive() {
        let st = parse_ufw_status("Status: inactive\n").unwrap();
        assert!(!st.active);
        assert!(parse_ufw_status("garbage\n").is_none());
    }

    #[test]
    fn parses_firewalld_state_and_list() {
        assert_eq!(parse_firewalld_state("running\n"), Some(true));
        assert_eq!(parse_firewalld_state("not running\n"), Some(false));
        assert_eq!(parse_firewalld_state(""), None);
        let s = "public (active)\n  target: default\n  icmp-block-inversion: no\n  interfaces: eth0\n  sources:\n  services: ssh dhcpv6-client\n  ports: 8080/tcp 53/udp\n  protocols:\n  forward: yes\n";
        let (open, policy) = parse_firewalld_list_all(s).unwrap();
        assert_eq!(open.services, vec!["dhcpv6-client", "ssh"]);
        assert_eq!(open.ports, vec!["53/udp", "8080/tcp"]);
        assert_eq!(policy.as_deref(), Some("reject"));
        assert!(parse_firewalld_list_all("nonsense\n").is_none());
    }

    #[test]
    fn parses_nft_ruleset() {
        let s = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t\tiif \"lo\" accept\n\t\tct state established,related accept\n\t\ttcp dport 22 accept\n\t\ttcp dport { 80, 443 } accept\n\t\tudp dport 53 accept\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority 0; policy drop;\n\t}\n}\n";
        let info = parse_nft_ruleset(s);
        assert!(info.has_input_chain);
        assert_eq!(info.input_policy.as_deref(), Some("drop"));
        assert_eq!(info.input_rules, 5);
        assert_eq!(
            info.open.ports,
            vec!["22/tcp", "53/udp", "80/tcp", "443/tcp"]
        );
        assert!(guards(&info));
    }

    #[test]
    fn parses_empty_nft_ruleset_as_unguarded() {
        let info = parse_nft_ruleset("");
        assert!(!info.has_input_chain);
        assert!(!guards(&info));
        let open_chain = parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n }\n}\n",
        );
        assert!(open_chain.has_input_chain);
        assert!(!guards(&open_chain));
    }

    #[test]
    fn parses_iptables_s() {
        let s = "-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -p udp --dport 53 -j ACCEPT\n";
        let info = parse_iptables_s(s);
        assert_eq!(info.input_policy.as_deref(), Some("drop"));
        assert_eq!(info.input_rules, 4);
        assert_eq!(info.open.ports, vec!["22/tcp", "53/udp"]);
        assert!(guards(&info));
        let empty = parse_iptables_s("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n");
        assert!(!guards(&empty));
    }

    #[test]
    fn parses_unit_show_blocks() {
        let s = "Id=ufw.service\nLoadState=loaded\nActiveState=active\n\nId=firewalld.service\nLoadState=not-found\nActiveState=inactive\n";
        let map = parse_unit_show(s);
        assert_eq!(map["ufw.service"].active_state, "active");
        assert_eq!(map["firewalld.service"].load_state, "not-found");
    }

    fn ev() -> FirewallEvidence {
        FirewallEvidence::default()
    }

    #[test]
    fn classify_firewalld_running() {
        let mut e = ev();
        e.firewalld_present = true;
        e.firewalld_running = Some(true);
        e.firewalld_zone = Some("public".to_string());
        let (open, policy) = parse_firewalld_list_all(
            "public (active)\n  target: default\n  services: ssh\n  ports:\n",
        )
        .unwrap();
        e.firewalld_open = Some(open);
        e.firewalld_policy = policy;
        let s = classify(&e);
        assert_eq!(s.state, FirewallState::Active);
        assert_eq!(s.tool.as_deref(), Some("firewalld"));
        assert_eq!(s.default_input_policy.as_deref(), Some("reject"));
        assert!(s.rules_known);
        assert!(s.covers(22, "tcp"));
        assert!(!s.covers(6379, "tcp"));
    }

    #[test]
    fn classify_ufw_conf_states() {
        let mut e = ev();
        e.ufw_present = true;
        e.ufw_conf_enabled = Some(true);
        e.ufw_unit_active = Some(true);
        e.ufw_default_policy = Some("drop".to_string());
        let s = classify(&e);
        assert_eq!(s.state, FirewallState::Active);
        assert!(!s.rules_known);

        e.ufw_unit_active = Some(false);
        assert_eq!(classify(&e).state, FirewallState::Inactive);

        e.ufw_conf_enabled = Some(false);
        e.ufw_unit_active = Some(true);
        assert_eq!(classify(&e).state, FirewallState::Inactive);
    }

    #[test]
    fn classify_active_any_tool_wins() {
        let mut e = ev();
        e.ufw_present = true;
        e.ufw_conf_enabled = Some(false);
        e.nft_present = true;
        e.nft_rules = Some(parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n  tcp dport 22 accept\n }\n}\n",
        ));
        let s = classify(&e);
        assert_eq!(s.state, FirewallState::Active);
        assert_eq!(s.tool.as_deref(), Some("nftables"));
    }

    #[test]
    fn classify_nft_unit_and_unknown() {
        let mut e = ev();
        e.nft_present = true;
        e.nft_unit_active = Some(true);
        assert_eq!(classify(&e).state, FirewallState::Active);

        e.nft_unit_active = Some(false);
        let s = classify(&e);
        assert_eq!(s.state, FirewallState::Unknown);
        assert!(s.detail.contains("administrator access"));

        e.nft_rules = Some(parse_nft_ruleset(""));
        assert_eq!(classify(&e).state, FirewallState::Inactive);
    }

    #[test]
    fn classify_absent_units_carry_no_verdict() {
        // A unit systemd does not know leaves unit_active None; the
        // inactive branches must not fire for tools that are not
        // installed at all.
        let s = classify(&ev());
        assert_eq!(s.state, FirewallState::NotInstalled);

        // Installed and stopped is a verdict; installed with no
        // unit evidence (no systemd unit, config enabled) is the
        // WSL/OpenRC shape and reads active from the config.
        let mut e = ev();
        e.firewalld_present = true;
        e.firewalld_unit_active = Some(false);
        assert_eq!(classify(&e).state, FirewallState::Inactive);

        let mut e = ev();
        e.ufw_present = true;
        e.ufw_conf_enabled = Some(true);
        e.ufw_unit_active = None;
        assert_eq!(classify(&e).state, FirewallState::Active);
    }

    #[test]
    fn classify_not_installed_and_container() {
        let s = classify(&ev());
        assert_eq!(s.state, FirewallState::NotInstalled);

        let mut e = ev();
        e.container = true;
        e.ufw_present = true;
        e.ufw_conf_enabled = Some(false);
        let s = classify(&e);
        assert_eq!(s.state, FirewallState::Unknown);
        assert!(s.detail.contains("container"));
    }

    #[test]
    fn container_detection_reads_marker_files() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!in_container_at(dir.path()));
        std::fs::write(dir.path().join(".dockerenv"), "").unwrap();
        assert!(in_container_at(dir.path()));
    }

    #[test]
    fn service_port_map_is_case_insensitive() {
        assert_eq!(service_port("OpenSSH"), Some(22));
        assert_eq!(service_port("ssh"), Some(22));
        assert_eq!(service_port("Apache Full"), Some(443));
        assert_eq!(service_port("nonsense"), None);
    }
}
