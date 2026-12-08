//! Name lookup configuration: can this machine turn names into
//! addresses?
//!
//! When name lookups break, everything looks broken at once:
//! browsers, package managers, and mail all fail while the
//! network itself is fine. The cause is usually configuration,
//! and the configuration is readable without sending a single
//! query: `/etc/resolv.conf` names the DNS servers programs ask,
//! `/etc/hosts` answers local names like localhost,
//! `/etc/nsswitch.conf` decides which sources are consulted and
//! in what order, and systemd-resolved, when it provides the
//! stub resolver at 127.0.0.53, must actually be running for
//! that address to answer.
//!
//! This module gathers that evidence and classifies it. The
//! classification only claims a broken state when the evidence
//! proves it: a dangling resolv.conf link, no usable nameserver
//! and nothing listening locally to fall back to, a stub
//! resolver address whose service is stopped. It sends no test
//! queries, so a configured state means the settings are
//! complete, not that a lookup was witnessed. The name-lookups
//! check scores the provable faults; `clinic net` carries the
//! same summary next to the listening ports.

use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;
use crate::sys;

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const FILE_CAP: u64 = 256 * 1024;
const MAX_LISTED: usize = 10;
/// The systemd-resolved stub resolver address.
pub const STUB_ADDRESS: &str = "127.0.0.53";
/// glibc queries at most this many nameservers from resolv.conf.
pub const GLIBC_MAX_NAMESERVERS: usize = 3;

/// Detail text of the default summary, used when no collection
/// ran (fixture reports in tests). The net report treats this
/// exact text as "not collected".
pub const NOT_COLLECTED: &str = "Name lookup settings were not collected for this report.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LookupState {
    /// The settings are complete: a usable nameserver or an
    /// equivalent local route, localhost mapped, and a name
    /// source order that consults both files and the network.
    Configured,
    /// Something is off but lookups mostly work: an ignored
    /// nameserver line, a missing localhost entry, a dead stub
    /// address with working servers behind it.
    Degraded,
    /// Name lookups fail or fall back to nothing: a dangling
    /// resolv.conf, no nameserver and no local resolver, or a
    /// stub address whose service is stopped.
    Broken,
    /// The settings could not be read, or a container runtime
    /// manages them.
    Unknown,
}

impl LookupState {
    pub fn label(&self) -> &'static str {
        match self {
            LookupState::Configured => "configured",
            LookupState::Degraded => "partly broken",
            LookupState::Broken => "broken",
            LookupState::Unknown => "could not be verified",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResolvConfState {
    Present,
    Missing,
    DanglingSymlink,
    Unreadable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocalhostState {
    /// localhost maps to a loopback address.
    Loopback,
    /// The hosts file exists but never names localhost.
    Missing,
    /// localhost is named, but only at addresses that are not
    /// loopback, so traffic for it leaves the machine.
    WrongAddress,
    /// There is no hosts file at all.
    HostsMissing,
    /// The hosts file could not be read.
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NameLookupSummary {
    pub state: LookupState,
    pub resolv_conf: ResolvConfState,
    /// The link target when resolv.conf is a dangling symlink.
    pub resolv_conf_target: Option<String>,
    /// Valid nameserver addresses from resolv.conf, in order.
    pub nameservers: Vec<String>,
    /// Nameserver lines whose value is not an address. Programs
    /// ignore these lines.
    pub invalid_nameservers: Vec<String>,
    pub search_domains: Vec<String>,
    /// The stub resolver address 127.0.0.53 is among the
    /// nameservers.
    pub stub_resolver: bool,
    /// Something listens on the stub address, so it answers
    /// even when the service state reads stopped.
    pub stub_listening: bool,
    /// systemd-resolved ActiveState == "active", when systemd
    /// answered.
    pub resolved_active: Option<bool>,
    /// The resolved unit can be started: enabled, enabled at
    /// runtime, or static. None when systemd did not answer.
    pub resolved_startable: Option<bool>,
    /// DNS servers systemd-resolved reports on its links and
    /// globally. Only read when resolved is active.
    pub upstream_dns: Vec<String>,
    /// resolvectl output parsed with recognizable sections, so
    /// an empty upstream list is evidence, not a guess.
    pub upstream_known: bool,
    /// A resolver listens on port 53 at a loopback or wildcard
    /// address, so the glibc fallback to the local machine has
    /// something to ask.
    pub local_resolver_listening: bool,
    /// The nsswitch hosts line consults the hosts file. None
    /// when no hosts line could be read.
    pub nss_files: Option<bool>,
    /// The nsswitch hosts line consults a network name source
    /// (dns, resolve, or an mdns variant). None when no hosts
    /// line could be read.
    pub nss_network_source: Option<bool>,
    /// The nsswitch hosts line uses nss-resolve, so lookups go
    /// to systemd-resolved directly and resolv.conf matters
    /// less.
    pub nss_resolve: bool,
    pub localhost: LocalhostState,
    pub container: bool,
    pub detail: String,
}

impl Default for NameLookupSummary {
    fn default() -> Self {
        NameLookupSummary {
            state: LookupState::Unknown,
            resolv_conf: ResolvConfState::Unreadable,
            resolv_conf_target: None,
            nameservers: Vec::new(),
            invalid_nameservers: Vec::new(),
            search_domains: Vec::new(),
            stub_resolver: false,
            stub_listening: false,
            resolved_active: None,
            resolved_startable: None,
            upstream_dns: Vec::new(),
            upstream_known: false,
            local_resolver_listening: false,
            nss_files: None,
            nss_network_source: None,
            nss_resolve: false,
            localhost: LocalhostState::Unknown,
            container: false,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

/// Evidence gathered from the system, before classification.
/// Kept separate so the classification is a pure function tests
/// can drive with fixtures.
#[derive(Debug, Default)]
pub struct NameLookupEvidence {
    pub container: bool,
    pub resolv_conf: ResolvConfEvidence,
    pub hosts: HostsEvidence,
    pub nsswitch_text: Option<String>,
    pub resolved_active: Option<bool>,
    pub resolved_startable: Option<bool>,
    pub resolvectl_text: Option<String>,
    pub stub_listening: bool,
    pub local_resolver_listening: bool,
}

#[derive(Debug, Default)]
pub enum ResolvConfEvidence {
    #[default]
    Unreadable,
    Missing,
    DanglingSymlink(String),
    Present(String),
}

#[derive(Debug, Default)]
pub enum HostsEvidence {
    #[default]
    Unreadable,
    Missing,
    Present(String),
}

/// Collect the name lookup summary from the real system.
pub fn collect_name_lookups() -> NameLookupSummary {
    classify(&collect_evidence())
}

pub fn collect_evidence() -> NameLookupEvidence {
    let mut ev = NameLookupEvidence {
        container: in_container(),
        resolv_conf: read_resolv_conf(Path::new("/etc/resolv.conf")),
        hosts: read_hosts(Path::new("/etc/hosts")),
        nsswitch_text: sys::read_capped(Path::new("/etc/nsswitch.conf"), FILE_CAP),
        ..NameLookupEvidence::default()
    };

    let (stub_listening, local_listening) = dns_listeners(Path::new("/proc"));
    ev.stub_listening = stub_listening;
    ev.local_resolver_listening = local_listening;

    if Path::new("/run/systemd/system").exists() {
        ev.resolved_active = unit_is_active("systemd-resolved.service");
        ev.resolved_startable = unit_is_startable("systemd-resolved.service");
    }
    if ev.resolved_active == Some(true) && sys::which("resolvectl") {
        if let Some(out) = sys::run_capture_timeout("resolvectl", &["status"], PROBE_TIMEOUT) {
            if out.success {
                ev.resolvectl_text = Some(out.stdout);
            }
        }
    }
    ev
}

fn read_resolv_conf(path: &Path) -> ResolvConfEvidence {
    match std::fs::symlink_metadata(path) {
        Err(_) => ResolvConfEvidence::Missing,
        Ok(meta) if meta.file_type().is_symlink() => {
            if path.exists() {
                match sys::read_capped(path, FILE_CAP) {
                    Some(text) => ResolvConfEvidence::Present(text),
                    None => ResolvConfEvidence::Unreadable,
                }
            } else {
                let target = std::fs::read_link(path)
                    .map(|t| sys::sanitize_display(&t.display().to_string()))
                    .unwrap_or_else(|_| "an unknown target".to_string());
                ResolvConfEvidence::DanglingSymlink(target)
            }
        }
        Ok(_) => match sys::read_capped(path, FILE_CAP) {
            Some(text) => ResolvConfEvidence::Present(text),
            None => ResolvConfEvidence::Unreadable,
        },
    }
}

fn read_hosts(path: &Path) -> HostsEvidence {
    if !path.exists() {
        return HostsEvidence::Missing;
    }
    match sys::read_capped(path, FILE_CAP) {
        Some(text) => HostsEvidence::Present(text),
        None => HostsEvidence::Unreadable,
    }
}

fn unit_is_active(unit: &str) -> Option<bool> {
    let out = sys::run_capture_timeout("systemctl", &["is-active", unit], PROBE_TIMEOUT)?;
    let word = out.stdout.trim();
    match word {
        "active" => Some(true),
        "inactive" | "failed" | "activating" | "deactivating" => Some(false),
        _ => None,
    }
}

fn unit_is_startable(unit: &str) -> Option<bool> {
    let out = sys::run_capture_timeout("systemctl", &["is-enabled", unit], PROBE_TIMEOUT)?;
    let word = out.stdout.trim();
    match word {
        "enabled" | "enabled-runtime" | "static" | "indirect" => Some(true),
        "disabled" | "masked" | "masked-runtime" => Some(false),
        _ => None,
    }
}

/// Scan the kernel socket tables for port 53 listeners. Returns
/// (stub address listening, any loopback or wildcard resolver
/// listening). A bound UDP socket counts as listening; TCP
/// counts only in the listen state.
fn dns_listeners(proc_root: &Path) -> (bool, bool) {
    let mut stub = false;
    let mut local = false;
    for (file, tcp) in [
        ("udp", false),
        ("udp6", false),
        ("tcp", true),
        ("tcp6", true),
    ] {
        let Some(text) = sys::read_capped(&proc_root.join("net").join(file), 8 * 1024 * 1024)
        else {
            continue;
        };
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 4 {
                continue;
            }
            let Some((addr, port)) = fields[1].split_once(':') else {
                continue;
            };
            if port != "0035" {
                continue;
            }
            if tcp && fields[3] != "0A" {
                continue;
            }
            match addr {
                // 127.0.0.53, the resolved stub.
                "3500007F" => {
                    stub = true;
                    local = true;
                }
                // 127.0.0.1, 0.0.0.0, ::1, and :: .
                "0100007F"
                | "00000000"
                | "00000000000000000000000001000000"
                | "00000000000000000000000000000000" => {
                    local = true;
                }
                _ => {
                    // Any other 127.x address is loopback too:
                    // the last hex pair is the first octet.
                    if addr.len() == 8 && addr.ends_with("7F") {
                        local = true;
                    }
                }
            }
        }
    }
    (stub, local)
}

/// Parsed resolv.conf content.
#[derive(Debug, Default, PartialEq)]
pub struct ResolvConf {
    pub nameservers: Vec<String>,
    pub invalid_nameservers: Vec<String>,
    pub search_domains: Vec<String>,
}

pub fn parse_resolv_conf(text: &str) -> ResolvConf {
    let mut out = ResolvConf::default();
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("");
        let mut tokens = line.split_whitespace();
        let Some(keyword) = tokens.next() else {
            continue;
        };
        match keyword {
            "nameserver" => {
                let Some(value) = tokens.next() else {
                    continue;
                };
                // A zone suffix (fe80::1%eth0) names the link;
                // the address part decides validity.
                let address_part = value.split('%').next().unwrap_or(value);
                if address_part.parse::<IpAddr>().is_ok() {
                    if out.nameservers.len() < MAX_LISTED {
                        out.nameservers.push(sys::sanitize_display(value));
                    }
                } else if out.invalid_nameservers.len() < MAX_LISTED {
                    out.invalid_nameservers.push(sys::sanitize_display(value));
                }
            }
            "search" | "domain" => {
                for domain in tokens {
                    if out.search_domains.len() < MAX_LISTED {
                        out.search_domains.push(sys::sanitize_display(domain));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Judge the localhost entries of a hosts file.
pub fn parse_localhost(text: &str) -> LocalhostState {
    let mut named = false;
    let mut loopback = false;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut tokens = line.split_whitespace();
        let Some(address) = tokens.next() else {
            continue;
        };
        let Ok(ip) = address.parse::<IpAddr>() else {
            continue;
        };
        if tokens.any(|name| name.eq_ignore_ascii_case("localhost")) {
            named = true;
            if ip.is_loopback() {
                loopback = true;
            }
        }
    }
    if loopback {
        LocalhostState::Loopback
    } else if named {
        LocalhostState::WrongAddress
    } else {
        LocalhostState::Missing
    }
}

/// The nsswitch hosts line, reduced to the sources that matter.
#[derive(Debug, Default, PartialEq)]
pub struct NssHosts {
    pub files: bool,
    pub network_source: bool,
    pub resolve: bool,
}

pub fn parse_nsswitch_hosts(text: &str) -> Option<NssHosts> {
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let Some(rest) = line.trim_start().strip_prefix("hosts:") else {
            continue;
        };
        let mut out = NssHosts::default();
        let mut in_brackets = false;
        for token in rest.split_whitespace() {
            if in_brackets {
                if token.contains(']') {
                    in_brackets = false;
                }
                continue;
            }
            if token.starts_with('[') {
                if !token.contains(']') {
                    in_brackets = true;
                }
                continue;
            }
            let source = token.trim_matches(|c| c == '[' || c == ']');
            match source {
                "files" => out.files = true,
                "dns" => out.network_source = true,
                "resolve" => {
                    out.network_source = true;
                    out.resolve = true;
                }
                "mdns" | "mdns4" | "mdns6" | "mdns_minimal" | "mdns4_minimal" | "mdns6_minimal" => {
                    out.network_source = true;
                }
                _ => {}
            }
        }
        return Some(out);
    }
    None
}

/// Parse `resolvectl status`: the DNS servers it reports,
/// globally and per link. The boolean says whether the output
/// had the recognizable section shape, so an empty server list
/// can be trusted as "none configured".
pub fn parse_resolvectl(text: &str) -> (bool, Vec<String>) {
    let known = text.contains("Global") || text.contains("Link ");
    let mut servers: Vec<String> = Vec::new();
    let mut collecting = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        let take_values = |values: &str, servers: &mut Vec<String>| {
            for value in values.split_whitespace() {
                let address_part = value.split('%').next().unwrap_or(value);
                if address_part.parse::<IpAddr>().is_ok()
                    && !servers.iter().any(|s| s == value)
                    && servers.len() < MAX_LISTED
                {
                    servers.push(sys::sanitize_display(value));
                }
            }
        };
        if let Some(values) = trimmed.strip_prefix("DNS Servers:") {
            take_values(values, &mut servers);
            collecting = true;
        } else if let Some(values) = trimmed.strip_prefix("Current DNS Server:") {
            take_values(values, &mut servers);
            collecting = false;
        } else if collecting && line.starts_with(|c: char| c.is_whitespace()) {
            // Wrapped server lists continue on indented lines
            // that carry only addresses.
            let words: Vec<&str> = trimmed.split_whitespace().collect();
            if !words.is_empty()
                && words
                    .iter()
                    .all(|w| w.split('%').next().unwrap_or(w).parse::<IpAddr>().is_ok())
            {
                take_values(trimmed, &mut servers);
            } else {
                collecting = false;
            }
        } else {
            collecting = false;
        }
    }
    (known, servers)
}

/// True when the stub address is configured but nothing answers
/// there: resolved is stopped and no socket listens on it.
pub fn stub_is_dead(summary: &NameLookupSummary) -> bool {
    summary.stub_resolver && summary.resolved_active == Some(false) && !summary.stub_listening
}

/// Classify gathered evidence into a summary. Pure: same
/// evidence, same summary.
pub fn classify(ev: &NameLookupEvidence) -> NameLookupSummary {
    let mut summary = NameLookupSummary {
        container: ev.container,
        stub_listening: ev.stub_listening,
        local_resolver_listening: ev.local_resolver_listening,
        resolved_active: ev.resolved_active,
        resolved_startable: ev.resolved_startable,
        ..NameLookupSummary::default()
    };

    if ev.container {
        summary.detail = "This looks like a container, where the container runtime manages name lookup settings. The clinic does not judge them inside containers.".to_string();
        return summary;
    }

    match &ev.resolv_conf {
        ResolvConfEvidence::Present(text) => {
            summary.resolv_conf = ResolvConfState::Present;
            let parsed = parse_resolv_conf(text);
            summary.stub_resolver = parsed.nameservers.iter().any(|n| n == STUB_ADDRESS);
            summary.nameservers = parsed.nameservers;
            summary.invalid_nameservers = parsed.invalid_nameservers;
            summary.search_domains = parsed.search_domains;
        }
        ResolvConfEvidence::Missing => summary.resolv_conf = ResolvConfState::Missing,
        ResolvConfEvidence::DanglingSymlink(target) => {
            summary.resolv_conf = ResolvConfState::DanglingSymlink;
            summary.resolv_conf_target = Some(target.clone());
        }
        ResolvConfEvidence::Unreadable => summary.resolv_conf = ResolvConfState::Unreadable,
    }

    summary.localhost = match &ev.hosts {
        HostsEvidence::Present(text) => parse_localhost(text),
        HostsEvidence::Missing => LocalhostState::HostsMissing,
        HostsEvidence::Unreadable => LocalhostState::Unknown,
    };

    if let Some(text) = &ev.nsswitch_text {
        if let Some(nss) = parse_nsswitch_hosts(text) {
            summary.nss_files = Some(nss.files);
            summary.nss_network_source = Some(nss.network_source);
            summary.nss_resolve = nss.resolve;
        }
    }

    if let Some(text) = &ev.resolvectl_text {
        let (known, servers) = parse_resolvectl(text);
        summary.upstream_known = known;
        summary.upstream_dns = servers;
    }

    if summary.resolv_conf == ResolvConfState::Unreadable {
        summary.detail =
            "The name lookup settings in /etc/resolv.conf could not be read.".to_string();
        return summary;
    }

    let no_usable_server =
        summary.nameservers.is_empty() && !summary.nss_resolve && !summary.local_resolver_listening;
    let stub_only = summary.stub_resolver && summary.nameservers.iter().all(|n| n == STUB_ADDRESS);

    let broken = summary.resolv_conf == ResolvConfState::DanglingSymlink
        || (summary.resolv_conf == ResolvConfState::Missing && no_usable_server)
        || (summary.resolv_conf == ResolvConfState::Present && no_usable_server)
        || (stub_only && stub_is_dead(&summary));
    let degraded = !summary.invalid_nameservers.is_empty()
        || stub_is_dead(&summary)
        || (summary.resolved_active == Some(true)
            && summary.stub_resolver
            && summary.upstream_known
            && summary.upstream_dns.is_empty())
        || matches!(
            summary.localhost,
            LocalhostState::Missing | LocalhostState::WrongAddress | LocalhostState::HostsMissing
        )
        || summary.nss_files == Some(false)
        || summary.nss_network_source == Some(false)
        || (summary.nameservers.len() > GLIBC_MAX_NAMESERVERS && !summary.stub_resolver);

    summary.state = if broken {
        LookupState::Broken
    } else if degraded {
        LookupState::Degraded
    } else {
        LookupState::Configured
    };
    summary.detail = detail_for(&summary);
    summary
}

fn detail_for(summary: &NameLookupSummary) -> String {
    match summary.state {
        LookupState::Broken => {
            if summary.resolv_conf == ResolvConfState::DanglingSymlink {
                format!(
                    "/etc/resolv.conf is a link to {}, which does not exist, so programs find no DNS settings at all.",
                    summary
                        .resolv_conf_target
                        .as_deref()
                        .unwrap_or("a missing file")
                )
            } else if stub_is_dead(summary) {
                "Programs are told to ask the stub resolver at 127.0.0.53, but systemd-resolved is not running, so nothing answers there.".to_string()
            } else if summary.resolv_conf == ResolvConfState::Missing {
                "There is no /etc/resolv.conf, and no resolver listens on this machine for programs to fall back to.".to_string()
            } else {
                "No usable DNS server is configured, and no resolver listens on this machine for programs to fall back to.".to_string()
            }
        }
        LookupState::Degraded => {
            "Name lookups mostly work, but part of the configuration is off. `clinic check` names each fault with its fix.".to_string()
        }
        LookupState::Configured => {
            if summary.nss_resolve && summary.nameservers.is_empty() {
                "Lookups go to systemd-resolved directly through the nsswitch resolve source. The clinic reads the configuration only; it sends no test queries.".to_string()
            } else if summary.nameservers.is_empty() && summary.local_resolver_listening {
                "No nameserver is listed, but a resolver listens on this machine and programs fall back to it. The clinic reads the configuration only; it sends no test queries.".to_string()
            } else {
                format!(
                    "Programs ask {} for names{}. The clinic reads the configuration only; it sends no test queries.",
                    summary.nameservers.join(", "),
                    if summary.stub_resolver {
                        " through the systemd-resolved stub"
                    } else {
                        ""
                    }
                )
            }
        }
        LookupState::Unknown => summary.detail.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence() -> NameLookupEvidence {
        NameLookupEvidence {
            resolv_conf: ResolvConfEvidence::Present(
                "nameserver 1.1.1.1\nnameserver 8.8.8.8\n".to_string(),
            ),
            hosts: HostsEvidence::Present(
                "127.0.0.1 localhost\n::1 localhost ip6-localhost\n".to_string(),
            ),
            nsswitch_text: Some("hosts: files dns\n".to_string()),
            ..NameLookupEvidence::default()
        }
    }

    #[test]
    fn resolv_conf_parses_servers_invalid_and_search() {
        let parsed = parse_resolv_conf(
            "# comment\nnameserver 1.1.1.1\nnameserver not-an-address\nnameserver fe80::1%eth0 ; trailing\nsearch home.lan example.org\nnameserver\n",
        );
        assert_eq!(parsed.nameservers, vec!["1.1.1.1", "fe80::1%eth0"]);
        assert_eq!(parsed.invalid_nameservers, vec!["not-an-address"]);
        assert_eq!(parsed.search_domains, vec!["home.lan", "example.org"]);
    }

    #[test]
    fn localhost_states() {
        assert_eq!(
            parse_localhost("127.0.0.1 localhost\n"),
            LocalhostState::Loopback
        );
        assert_eq!(parse_localhost("::1 localhost\n"), LocalhostState::Loopback);
        assert_eq!(
            parse_localhost("192.168.1.5 localhost\n"),
            LocalhostState::WrongAddress
        );
        assert_eq!(
            parse_localhost("127.0.0.1 myhost\n"),
            LocalhostState::Missing
        );
        // A loopback entry wins over a stray wrong one.
        assert_eq!(
            parse_localhost("192.168.1.5 localhost\n127.0.0.1 localhost\n"),
            LocalhostState::Loopback
        );
    }

    #[test]
    fn nsswitch_hosts_sources() {
        let nss = parse_nsswitch_hosts(
            "passwd: files\nhosts: files mdns4_minimal [NOTFOUND=return] dns\n",
        )
        .unwrap();
        assert!(nss.files && nss.network_source && !nss.resolve);

        let nss = parse_nsswitch_hosts("hosts: files resolve [!UNAVAIL=return]\n").unwrap();
        assert!(nss.files && nss.network_source && nss.resolve);

        let nss = parse_nsswitch_hosts("hosts: dns\n").unwrap();
        assert!(!nss.files && nss.network_source);

        let nss = parse_nsswitch_hosts("hosts: files myhostname\n").unwrap();
        assert!(nss.files && !nss.network_source);

        assert!(parse_nsswitch_hosts("passwd: files\n").is_none());
    }

    #[test]
    fn resolvectl_parses_global_and_link_servers() {
        let text = "Global\n         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n  resolv.conf mode: stub\n\nLink 2 (eth0)\n    Current Scopes: DNS\n         Protocols: +DefaultRoute\nCurrent DNS Server: 192.168.1.1\n       DNS Servers: 192.168.1.1\n                    1.1.1.1\n       DNS Domain: home.lan\n";
        let (known, servers) = parse_resolvectl(text);
        assert!(known);
        assert_eq!(servers, vec!["192.168.1.1", "1.1.1.1"]);

        let (known, servers) = parse_resolvectl("Link 2 (eth0)\n    Current Scopes: none\n");
        assert!(known);
        assert!(servers.is_empty());

        let (known, _) = parse_resolvectl("unexpected output\n");
        assert!(!known);
    }

    #[test]
    fn healthy_config_is_configured() {
        let summary = classify(&evidence());
        assert_eq!(summary.state, LookupState::Configured);
        assert!(summary.detail.contains("1.1.1.1, 8.8.8.8"));
    }

    #[test]
    fn dangling_resolv_conf_is_broken() {
        let mut ev = evidence();
        ev.resolv_conf =
            ResolvConfEvidence::DanglingSymlink("/run/systemd/resolve/stub-resolv.conf".into());
        let summary = classify(&ev);
        assert_eq!(summary.state, LookupState::Broken);
        assert!(summary.detail.contains("stub-resolv.conf"));
    }

    #[test]
    fn no_nameserver_and_no_local_resolver_is_broken() {
        let mut ev = evidence();
        ev.resolv_conf = ResolvConfEvidence::Present("# empty\n".to_string());
        let summary = classify(&ev);
        assert_eq!(summary.state, LookupState::Broken);

        // A local resolver catches the fallback.
        ev.local_resolver_listening = true;
        let summary = classify(&ev);
        assert_eq!(summary.state, LookupState::Configured);

        // nss-resolve routes around resolv.conf entirely.
        ev.local_resolver_listening = false;
        ev.nsswitch_text = Some("hosts: files resolve\n".to_string());
        let summary = classify(&ev);
        assert_eq!(summary.state, LookupState::Configured);
    }

    #[test]
    fn missing_resolv_conf_without_fallback_is_broken() {
        let mut ev = evidence();
        ev.resolv_conf = ResolvConfEvidence::Missing;
        assert_eq!(classify(&ev).state, LookupState::Broken);
        ev.local_resolver_listening = true;
        assert_eq!(classify(&ev).state, LookupState::Configured);
    }

    #[test]
    fn dead_stub_only_server_is_broken_with_backup_degraded() {
        let mut ev = evidence();
        ev.resolv_conf = ResolvConfEvidence::Present("nameserver 127.0.0.53\n".to_string());
        ev.resolved_active = Some(false);
        let summary = classify(&ev);
        assert_eq!(summary.state, LookupState::Broken);
        assert!(stub_is_dead(&summary));

        // A listening stub socket answers even if the unit
        // state reads stopped.
        ev.stub_listening = true;
        let summary = classify(&ev);
        assert_eq!(summary.state, LookupState::Configured);
        assert!(!stub_is_dead(&summary));

        // A working server behind the dead stub downgrades it.
        ev.stub_listening = false;
        ev.resolv_conf =
            ResolvConfEvidence::Present("nameserver 127.0.0.53\nnameserver 1.1.1.1\n".to_string());
        assert_eq!(classify(&ev).state, LookupState::Degraded);
    }

    #[test]
    fn resolved_without_upstream_is_degraded() {
        let mut ev = evidence();
        ev.resolv_conf = ResolvConfEvidence::Present("nameserver 127.0.0.53\n".to_string());
        ev.resolved_active = Some(true);
        ev.stub_listening = true;
        ev.resolvectl_text = Some(
            "Global\n  resolv.conf mode: stub\n\nLink 2 (eth0)\n    Current Scopes: none\n"
                .to_string(),
        );
        let summary = classify(&ev);
        assert_eq!(summary.state, LookupState::Degraded);
        assert!(summary.upstream_known && summary.upstream_dns.is_empty());

        ev.resolvectl_text = Some("Link 2 (eth0)\n       DNS Servers: 192.168.1.1\n".to_string());
        assert_eq!(classify(&ev).state, LookupState::Configured);
    }

    #[test]
    fn degraded_faults() {
        let mut ev = evidence();
        ev.resolv_conf =
            ResolvConfEvidence::Present("nameserver 1.1.1.1\nnameserver bogus\n".to_string());
        assert_eq!(classify(&ev).state, LookupState::Degraded);

        let mut ev = evidence();
        ev.hosts = HostsEvidence::Present("127.0.0.1 myhost\n".to_string());
        assert_eq!(classify(&ev).state, LookupState::Degraded);

        let mut ev = evidence();
        ev.hosts = HostsEvidence::Missing;
        assert_eq!(classify(&ev).state, LookupState::Degraded);

        let mut ev = evidence();
        ev.nsswitch_text = Some("hosts: dns\n".to_string());
        assert_eq!(classify(&ev).state, LookupState::Degraded);

        let mut ev = evidence();
        ev.nsswitch_text = Some("hosts: files\n".to_string());
        assert_eq!(classify(&ev).state, LookupState::Degraded);

        let mut ev = evidence();
        ev.resolv_conf = ResolvConfEvidence::Present(
            "nameserver 1.1.1.1\nnameserver 8.8.8.8\nnameserver 9.9.9.9\nnameserver 1.0.0.1\n"
                .to_string(),
        );
        assert_eq!(classify(&ev).state, LookupState::Degraded);
    }

    #[test]
    fn container_and_unreadable_stay_unknown() {
        let mut ev = evidence();
        ev.container = true;
        let summary = classify(&ev);
        assert_eq!(summary.state, LookupState::Unknown);
        assert!(summary.detail.contains("container"));

        let mut ev = evidence();
        ev.resolv_conf = ResolvConfEvidence::Unreadable;
        assert_eq!(classify(&ev).state, LookupState::Unknown);
    }

    #[test]
    fn dns_listener_scan_reads_proc_tables() {
        let dir = tempfile::tempdir().unwrap();
        let net = dir.path().join("net");
        std::fs::create_dir_all(&net).unwrap();
        // UDP bound to the stub, TCP listening on 127.0.0.1:53,
        // and a TCP connection to port 53 that must not count.
        std::fs::write(
            net.join("udp"),
            "  sl  local_address rem_address   st\n   0: 3500007F:0035 00000000:0000 07\n",
        )
        .unwrap();
        std::fs::write(
            net.join("tcp"),
            "  sl  local_address rem_address   st\n   0: 0100007F:0035 00000000:0000 0A\n   1: 0100007F:0035 0100007F:C000 01\n",
        )
        .unwrap();
        let (stub, local) = dns_listeners(dir.path());
        assert!(stub && local);

        std::fs::write(
            net.join("udp"),
            "  sl  local_address rem_address   st\n   0: 0100007F:0035 00000000:0000 07\n",
        )
        .unwrap();
        let (stub, local) = dns_listeners(dir.path());
        assert!(!stub && local);
    }
}
