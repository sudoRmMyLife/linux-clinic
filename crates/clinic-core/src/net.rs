//! `clinic net`: what is listening, what is connected, and whether that
//! looks expected.
//!
//! Everything comes from the kernel's local socket tables
//! (`/proc/net/tcp`, `tcp6`, `udp`, `udp6`, `dev`) plus the process table
//! (`/proc/<pid>/fd` symlinks map sockets to their owners). No network
//! traffic is sent and no names are looked up: addresses stay numeric,
//! because resolving them would need network queries, and this tool makes
//! none.
//!
//! Each listening port gets a calm read: "expected" or "worth a look",
//! with the reason in plain words. A port being reachable is not treated
//! as an emergency; the explanation says what would make it fine (a login
//! requirement, a firewall rule, an intent to share it) and what to change
//! if it was not intended.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::firewall::{FirewallState, FirewallSummary};
use crate::name_lookups::{LookupState, NameLookupSummary};
use crate::ssh_server::{SshServerState, SshServerSummary};
use crate::sys;

const MAX_SOCKETS: usize = 20_000;
const MAX_PROCESSES: usize = 4096;
const MAX_FD_ENTRIES: usize = 200_000;
const MAX_INTERFACES: usize = 64;

#[derive(Debug, Clone, Copy)]
pub struct NetOptions {
    /// Maximum active connections to list.
    pub limit: usize,
    /// Include transitional TCP states (TIME_WAIT and friends) in the
    /// connection list, not just established ones.
    pub all: bool,
}

impl Default for NetOptions {
    fn default() -> Self {
        NetOptions {
            limit: 25,
            all: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn label(&self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    /// Bound to 127.0.0.1 or ::1: only this machine can reach it.
    Loopback,
    /// Bound to 0.0.0.0 or ::: reachable on every interface.
    AllInterfaces,
    /// Bound to one specific interface address.
    Specific,
}

impl Scope {
    pub fn label(&self) -> &'static str {
        match self {
            Scope::Loopback => "this machine only",
            Scope::AllInterfaces => "all interfaces",
            Scope::Specific => "one interface",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessRef {
    pub pid: u32,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenerInfo {
    pub proto: Proto,
    /// Display address, for example "127.0.0.1" or "0.0.0.0, [::]".
    pub address: String,
    pub port: u16,
    pub scope: Scope,
    pub process: Option<ProcessRef>,
    /// What this port usually is, when the clinic recognizes it.
    pub service: Option<String>,
    /// "expected" or "worth a look".
    pub verdict: String,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub proto: Proto,
    pub local: String,
    pub remote: String,
    pub state: String,
    /// "this machine", "local network", or "internet".
    pub remote_kind: String,
    pub process: Option<ProcessRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateCount {
    pub state: String,
    pub count: usize,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceInfo {
    pub name: String,
    pub received_bytes: u64,
    pub sent_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetReport {
    /// JSON schema version for scripts and CI. Bumped only when a
    /// change breaks existing consumers; see docs/JSON.md.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub generated_at: String,
    pub listeners: Vec<ListenerInfo>,
    /// Whether a host firewall guards the listening ports. Added
    /// after the first contract release; older JSON loads with the
    /// unknown default.
    #[serde(default)]
    pub firewall: FirewallSummary,
    /// Whether name lookups (DNS) are configured to work.
    /// Added after the first contract release; older JSON
    /// loads with the unknown default.
    #[serde(default)]
    pub name_lookups: NameLookupSummary,
    /// Whether the SSH server's settings guard its door.
    /// Added after the first contract release; older JSON
    /// loads with the unknown default.
    #[serde(default)]
    pub ssh_server: SshServerSummary,
    pub connections: Vec<ConnectionInfo>,
    pub hidden_connections: usize,
    /// Counts of TCP states other than listening and established.
    pub other_states: Vec<StateCount>,
    pub interfaces: Vec<InterfaceInfo>,
    pub notes: Vec<String>,
    pub unavailable: Vec<String>,
}

fn default_schema_version() -> u32 {
    1
}

/// Collect the network report from the real system.
/// Summaries collected beside the socket tables: the
/// firewall guarding the ports, name lookup health, and
/// the SSH server's settings.
struct CollectedSummaries {
    firewall: FirewallSummary,
    name_lookups: NameLookupSummary,
    ssh_server: SshServerSummary,
}

pub fn collect_net(options: &NetOptions) -> NetReport {
    collect_from_with(
        Path::new("/proc"),
        options,
        CollectedSummaries {
            firewall: crate::firewall::collect_firewall(),
            name_lookups: crate::name_lookups::collect_name_lookups(),
            ssh_server: crate::ssh_server::collect_ssh_server(),
        },
    )
}

/// Collect from an explicit procfs root. Tests point this at
/// fixtures; the firewall summary stays at its not-collected
/// default so fixture reports do not depend on the machine
/// running the test.
pub fn collect_from(proc_root: &Path, options: &NetOptions) -> NetReport {
    collect_from_with(
        proc_root,
        options,
        CollectedSummaries {
            firewall: FirewallSummary::default(),
            name_lookups: NameLookupSummary::default(),
            ssh_server: SshServerSummary::default(),
        },
    )
}

fn collect_from_with(
    proc_root: &Path,
    options: &NetOptions,
    summaries: CollectedSummaries,
) -> NetReport {
    let mut unavailable: Vec<String> = Vec::new();
    let mut sockets: Vec<RawSocket> = Vec::new();
    let mut any_table = false;
    for (file, proto, v6) in [
        ("tcp", Proto::Tcp, false),
        ("tcp6", Proto::Tcp, true),
        ("udp", Proto::Udp, false),
        ("udp6", Proto::Udp, true),
    ] {
        let path = proc_root.join("net").join(file);
        if let Some(text) = sys::read_capped(&path, 8 * 1024 * 1024) {
            any_table = true;
            sockets.extend(parse_proc_net(&text, proto, v6));
        }
    }
    if !any_table {
        unavailable.push(
            "The kernel socket tables under /proc/net could not be read, so listening ports and connections cannot be listed on this system."
                .to_string(),
        );
    }
    sockets.truncate(MAX_SOCKETS);

    let owners = build_inode_map(proc_root);
    let interfaces = sys::read_capped(&proc_root.join("net").join("dev"), 256 * 1024)
        .map(|t| parse_net_dev(&t))
        .unwrap_or_default();

    build_report(
        sockets,
        &owners,
        interfaces,
        unavailable,
        options,
        summaries,
    )
}

fn build_report(
    sockets: Vec<RawSocket>,
    owners: &HashMap<u64, ProcessRef>,
    interfaces: Vec<InterfaceInfo>,
    mut unavailable: Vec<String>,
    options: &NetOptions,
    summaries: CollectedSummaries,
) -> NetReport {
    let CollectedSummaries {
        firewall,
        name_lookups,
        ssh_server,
    } = summaries;
    let mut listener_sockets: Vec<&RawSocket> = Vec::new();
    let mut established: Vec<&RawSocket> = Vec::new();
    let mut transitional: Vec<&RawSocket> = Vec::new();
    let mut state_counts: HashMap<&'static str, usize> = HashMap::new();

    for s in &sockets {
        match s.proto {
            Proto::Tcp => {
                if s.state == "0A" {
                    listener_sockets.push(s);
                } else if s.state == "01" {
                    established.push(s);
                } else {
                    *state_counts.entry(tcp_state_label(&s.state)).or_insert(0) += 1;
                    transitional.push(s);
                }
            }
            Proto::Udp => {
                if s.remote_port == 0 {
                    listener_sockets.push(s);
                } else {
                    established.push(s);
                }
            }
        }
    }

    let listeners = build_listeners(&listener_sockets, owners);

    let mut connection_sockets: Vec<&RawSocket> = established.clone();
    if options.all {
        connection_sockets.extend(transitional.iter().copied());
    }
    let total_connections = connection_sockets.len();
    let mut connections: Vec<ConnectionInfo> = connection_sockets
        .iter()
        .map(|s| ConnectionInfo {
            proto: s.proto,
            local: format_addr(s.local_ip, s.local_port),
            remote: format_addr(s.remote_ip, s.remote_port),
            state: match s.proto {
                Proto::Tcp => tcp_state_label(&s.state).to_string(),
                Proto::Udp => "active".to_string(),
            },
            remote_kind: remote_kind(s.remote_ip).to_string(),
            process: owners.get(&s.inode).cloned(),
        })
        .collect();
    connections.sort_by(|a, b| {
        let an = a.process.as_ref().map(|p| p.name.as_str()).unwrap_or("");
        let bn = b.process.as_ref().map(|p| p.name.as_str()).unwrap_or("");
        an.cmp(bn).then_with(|| a.remote.cmp(&b.remote))
    });
    let limit = options.limit.clamp(1, 200);
    let hidden_connections = connections.len().saturating_sub(limit);
    connections.truncate(limit);

    let mut other_states: Vec<StateCount> = state_counts
        .into_iter()
        .map(|(state, count)| StateCount {
            state: state.to_string(),
            count,
            explanation: state_explanation(state).to_string(),
        })
        .collect();
    other_states.sort_by_key(|s| std::cmp::Reverse(s.count));

    let notes = net_notes(
        &listeners,
        &established,
        &other_states,
        total_connections,
        &firewall,
        &name_lookups,
        &ssh_server,
    );

    if name_lookups.state == LookupState::Unknown
        && name_lookups.detail != crate::name_lookups::NOT_COLLECTED
    {
        unavailable.push(format!("Name lookups: {}", name_lookups.detail));
    }
    if firewall.state == FirewallState::Unknown && firewall.detail != crate::firewall::NOT_COLLECTED
    {
        unavailable.push(format!("Firewall state: {}", firewall.detail));
    }
    if ssh_server.state == SshServerState::Unknown
        && ssh_server.detail != crate::ssh_server::NOT_COLLECTED
    {
        unavailable.push(format!("SSH server: {}", ssh_server.detail));
    }

    let unnamed = sockets
        .iter()
        .any(|s| s.inode != 0 && !owners.contains_key(&s.inode));
    if unnamed {
        unavailable.push(
            "Some sockets belong to other users' programs, which cannot be named without sudo. Running `sudo clinic net` names them too; the ports and verdicts stay the same."
                .to_string(),
        );
    }

    let now = sys::now_unix();
    NetReport {
        schema_version: default_schema_version(),
        generated_at_unix: now,
        generated_at: sys::format_datetime_z(now),
        listeners,
        firewall,
        name_lookups,
        ssh_server,
        connections,
        hidden_connections,
        other_states,
        interfaces,
        notes,
        unavailable,
    }
}

fn net_notes(
    listeners: &[ListenerInfo],
    established: &[&RawSocket],
    other_states: &[StateCount],
    _total_connections: usize,
    firewall: &FirewallSummary,
    name_lookups: &NameLookupSummary,
    ssh_server: &SshServerSummary,
) -> Vec<String> {
    let mut notes = Vec::new();
    let loopback = listeners
        .iter()
        .filter(|l| l.scope == Scope::Loopback)
        .count();
    let reachable = listeners.len() - loopback;
    if listeners.is_empty() {
        notes.push(
            "Nothing is listening for network connections right now. Programs can still make outgoing connections; they just do not accept incoming ones.".to_string(),
        );
    } else {
        notes.push(format!(
            "{} listening port(s): {} reachable only from this machine, {} reachable from the network. Loopback-only is the safest arrangement for local services.",
            listeners.len(),
            loopback,
            reachable
        ));
    }
    let look = listeners
        .iter()
        .filter(|l| l.verdict == "worth a look")
        .count();
    if look > 0 {
        notes.push(format!(
            "{} listener(s) are marked \"worth a look\". That does not mean something is wrong; it means the clinic cannot tell from the outside whether the exposure is intended. The explanation under each one says what would make it fine.",
            look
        ));
    }
    notes.extend(firewall_notes(listeners, firewall));
    notes.extend(name_lookup_notes(name_lookups));
    notes.extend(ssh_server_notes(ssh_server));
    if !established.is_empty() {
        let mut this_machine = 0;
        let mut local = 0;
        let mut internet = 0;
        for s in established {
            match remote_kind(s.remote_ip) {
                "this machine" => this_machine += 1,
                "local network" => local += 1,
                _ => internet += 1,
            }
        }
        notes.push(format!(
            "{} active connection(s): {} to this machine itself, {} to the local network, {} to the internet.",
            established.len(),
            this_machine,
            local,
            internet
        ));
    }
    for sc in other_states {
        if sc.state == "TIME_WAIT" && sc.count > 0 {
            notes.push(format!(
                "{} connection(s) in TIME_WAIT: recently closed, kept briefly by the kernel so stray packets cannot confuse a new connection. This is normal.",
                sc.count
            ));
        }
        if sc.state == "CLOSE_WAIT" && sc.count > 0 {
            notes.push(format!(
                "{} connection(s) in CLOSE_WAIT: the other side closed and a local program has not finished closing its end. A few are normal; a number that keeps growing can mean a program is stuck.",
                sc.count
            ));
        }
    }
    notes.push(
        "This list comes from the kernel's local socket tables. No network traffic was sent to build it, and addresses are shown as numbers because looking up names would need network queries.".to_string(),
    );
    notes
}
/// What the name lookup settings mean next to the ports: a
/// broken resolver makes a healthy network look dead, so the
/// net report says which one it is looking at.
fn ssh_server_notes(ssh_server: &SshServerSummary) -> Vec<String> {
    match ssh_server.state {
        SshServerState::Risky => vec![ssh_server.detail.clone()],
        SshServerState::Guarded => vec![
            "The SSH server is listening and its settings refuse the risky paths: root cannot sign in with a password alone, empty passwords are refused, and the host keys are private.".to_string(),
        ],
        SshServerState::Dormant => vec![ssh_server.detail.clone()],
        SshServerState::NotInstalled | SshServerState::Unknown => Vec::new(),
    }
}

fn name_lookup_notes(name_lookups: &NameLookupSummary) -> Vec<String> {
    match name_lookups.state {
        LookupState::Broken => vec![format!(
            "Worth a look: name lookups (DNS) are broken. {} Programs will fail to reach servers by name even though the network itself may be fine. `clinic check` reports this as a finding with the exact fix.",
            name_lookups.detail
        )],
        LookupState::Degraded => vec![
            "Name lookups (DNS) mostly work, but part of the configuration is off. `clinic check` names each fault with its fix.".to_string(),
        ],
        LookupState::Configured => vec![format!(
            "Name lookups (DNS) are configured: {} That says the configuration is complete, not that a lookup was witnessed.",
            name_lookups.detail
        )],
        LookupState::Unknown => Vec::new(),
    }
}

/// Firewall-aware notes: whether anything guards the reachable
/// listeners, and whether the firewall's open list matches them.
/// A mismatch in the safe direction (listening but not open) means
/// the firewall likely blocks outside access, which is worth
/// saying plainly instead of leaving the listener looking exposed.
fn firewall_notes(listeners: &[ListenerInfo], firewall: &FirewallSummary) -> Vec<String> {
    let mut notes = Vec::new();
    let reachable: Vec<&ListenerInfo> = listeners
        .iter()
        .filter(|l| l.scope != Scope::Loopback)
        .collect();
    let tool = firewall.tool.as_deref().unwrap_or("the host firewall");
    match firewall.state {
        FirewallState::Inactive => {
            if reachable.is_empty() {
                notes.push(format!(
                    "The host firewall ({}) is off. Nothing listens on the network right now, so the exposure is theoretical; turning it on is still good practice before that changes.",
                    tool
                ));
            } else {
                notes.push(format!(
                    "Worth a look: the host firewall ({}) is off while {} port(s) listen on the network. `clinic check` reports this as a finding with the commands to turn it on safely.",
                    tool,
                    reachable.len()
                ));
            }
        }
        FirewallState::NotInstalled => {
            if !reachable.is_empty() {
                notes.push(format!(
                    "No host firewall tool was found on this machine while {} port(s) listen on the network. A router or cloud network may still shield them; `clinic check` weighs this in the health score.",
                    reachable.len()
                ));
            }
        }
        FirewallState::Active => {
            if firewall.default_input_policy.as_deref() == Some("accept") {
                notes.push(format!(
                    "The host firewall ({}) is running, but its default policy accepts incoming traffic, so only its explicit rules guard the listening ports.",
                    tool
                ));
            } else if firewall.rules_known
                && matches!(
                    firewall.default_input_policy.as_deref(),
                    Some("drop") | Some("reject")
                )
            {
                let blocked: Vec<String> = reachable
                    .iter()
                    .filter(|l| !firewall.covers(l.port, l.proto.label()))
                    .map(|l| format!("{}/{}", l.port, l.proto.label()))
                    .collect();
                if blocked.is_empty() {
                    if !reachable.is_empty() {
                        notes.push(format!(
                            "The host firewall ({}) is active, and every reachable listener matches its open list. The firewall, not this list, decides who can actually connect.",
                            tool
                        ));
                    }
                } else {
                    let shown: Vec<&str> = blocked.iter().take(3).map(|s| s.as_str()).collect();
                    let extra = if blocked.len() > 3 {
                        format!(" and {} more", blocked.len() - 3)
                    } else {
                        String::new()
                    };
                    notes.push(format!(
                        "The host firewall ({}) is active and does not list {} as open{}, so it likely blocks outside access to those listener(s). If a service should be reachable, open its port in the firewall; if not, it is already shielded.",
                        tool,
                        shown.join(", "),
                        extra
                    ));
                }
            } else if !reachable.is_empty() {
                notes.push(format!(
                    "The host firewall ({}) is active. It decides who can actually reach the listening ports above.",
                    tool
                ));
            }
        }
        FirewallState::Unknown => {}
    }
    notes
}

// ---- listeners ------------------------------------------------------------

fn build_listeners(sockets: &[&RawSocket], owners: &HashMap<u64, ProcessRef>) -> Vec<ListenerInfo> {
    // Merge the IPv4 and IPv6 forms of the same listener (0.0.0.0 and [::]
    // on one port, owned by one process) into a single entry.
    struct Acc {
        proto: Proto,
        addresses: Vec<String>,
        port: u16,
        scope: Scope,
        process: Option<ProcessRef>,
    }
    let mut map: HashMap<(Proto, u16, Scope, String), Acc> = HashMap::new();
    let mut order: Vec<(Proto, u16, Scope, String)> = Vec::new();
    for s in sockets {
        let scope = scope_of(s.local_ip);
        let process = owners.get(&s.inode).cloned();
        let owner_key = process.as_ref().map(|p| p.name.clone()).unwrap_or_default();
        let key = (s.proto, s.local_port, scope, owner_key);
        let display = format_ip(s.local_ip);
        match map.get_mut(&key) {
            Some(acc) => {
                if !acc.addresses.contains(&display) {
                    acc.addresses.push(display);
                }
            }
            None => {
                order.push(key.clone());
                map.insert(
                    key,
                    Acc {
                        proto: s.proto,
                        addresses: vec![display],
                        port: s.local_port,
                        scope,
                        process,
                    },
                );
            }
        }
    }
    // A socket whose owner could not be named (another user's process)
    // still belongs with its named twin: when exactly one group for the
    // same port and scope has a known owner, merge the unnamed one in.
    let unnamed_keys: Vec<(Proto, u16, Scope, String)> = order
        .iter()
        .filter(|k| map.get(*k).map(|a| a.process.is_none()).unwrap_or(false))
        .cloned()
        .collect();
    for key in unnamed_keys {
        let candidates: Vec<(Proto, u16, Scope, String)> = order
            .iter()
            .filter(|k| {
                k.0 == key.0
                    && k.1 == key.1
                    && k.2 == key.2
                    && map.get(*k).map(|a| a.process.is_some()).unwrap_or(false)
            })
            .cloned()
            .collect();
        if candidates.len() == 1 {
            if let Some(unnamed) = map.remove(&key) {
                if let Some(named) = map.get_mut(&candidates[0]) {
                    for addr in unnamed.addresses {
                        if !named.addresses.contains(&addr) {
                            named.addresses.push(addr);
                        }
                    }
                }
            }
        }
    }

    let mut listeners: Vec<ListenerInfo> = order
        .into_iter()
        .filter_map(|k| map.remove(&k))
        .map(|acc| {
            let service = known_service(acc.port, acc.proto).map(|s| s.to_string());
            let (verdict, explanation) = classify(
                acc.port,
                acc.scope,
                acc.process.as_ref(),
                service.as_deref(),
            );
            ListenerInfo {
                proto: acc.proto,
                address: acc.addresses.join(", "),
                port: acc.port,
                scope: acc.scope,
                process: acc.process,
                service,
                verdict,
                explanation,
            }
        })
        .collect();
    listeners.sort_by(|a, b| {
        a.port
            .cmp(&b.port)
            .then_with(|| a.proto.label().cmp(b.proto.label()))
    });
    listeners
}

/// The calm read on one listener: is this expected, or worth a look?
pub fn classify(
    port: u16,
    scope: Scope,
    process: Option<&ProcessRef>,
    service: Option<&str>,
) -> (String, String) {
    let service_text = service.unwrap_or("a service");
    match scope {
        Scope::Loopback => (
            "expected".to_string(),
            format!(
                "Only programs on this machine can reach {}. That is the safest way to run a local service, and it needs no firewall rule.",
                service_text
            ),
        ),
        Scope::AllInterfaces | Scope::Specific => {
            if let Some(reason) = risky_reason(port) {
                return (
                    "worth a look".to_string(),
                    format!(
                        "{} is reachable from the network, and this kind of service deserves care: {}. If sharing it is intended, make sure it requires a strong login and your firewall agrees. If not, bind it to 127.0.0.1 or stop the service.",
                        capitalize(service_text),
                        reason
                    ),
                );
            }
            let known_process = process.map(|p| is_known_process(&p.name)).unwrap_or(false);
            if service.is_some() && (known_process || process.is_some()) {
                let who = process
                    .map(|p| format!(" ({})", p.name))
                    .unwrap_or_default();
                (
                    "expected".to_string(),
                    format!(
                        "{}{} is reachable from the network, which is normal for this kind of service. It should still ask for a login where that applies, and your firewall decides who can actually reach it.",
                        capitalize(service_text),
                        who
                    ),
                )
            } else if service.is_some() {
                (
                    "worth a look".to_string(),
                    format!(
                        "{} is reachable from the network, but the owning program could not be named (it may belong to another user). The port itself is a recognized service; `sudo clinic net` names the program if you want to confirm it.",
                        capitalize(service_text)
                    ),
                )
            } else {
                let who = process
                    .map(|p| format!(" It belongs to {}.", p.name))
                    .unwrap_or_default();
                (
                    "worth a look".to_string(),
                    format!(
                        "Reachable from the network on a port the clinic does not recognize.{} Development servers and chat or game programs often listen like this, so it may be entirely intended. If the program name is unfamiliar, it is worth finding out what started it.",
                        who
                    ),
                )
            }
        }
    }
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// What a well-known port usually is.
pub fn known_service(port: u16, _proto: Proto) -> Option<&'static str> {
    Some(match port {
        21 => "FTP file transfer",
        22 => "SSH remote login",
        23 => "Telnet remote login",
        25 => "mail sending (SMTP)",
        53 => "DNS name lookups",
        67 | 68 => "DHCP address assignment",
        69 => "TFTP file transfer",
        80 => "a web server (HTTP)",
        111 => "rpcbind (NFS helper)",
        123 => "time sync (NTP)",
        139 | 445 => "SMB file sharing",
        443 => "a web server (HTTPS)",
        587 => "mail submission",
        631 => "printing (CUPS)",
        993 => "mail reading (IMAP)",
        995 => "mail reading (POP3)",
        1194 => "OpenVPN",
        1900 => "UPnP device discovery",
        2049 => "NFS file sharing",
        3000 | 5000 | 8000 | 8080 | 5173 => "a web server (often a development server)",
        3306 => "a MySQL or MariaDB database",
        3389 => "Remote Desktop",
        3702 => "WS-Discovery (device discovery)",
        5432 => "a PostgreSQL database",
        5900 => "VNC remote desktop",
        5353 => "mDNS service discovery",
        6379 => "a Redis database",
        9200 => "an Elasticsearch search service",
        11434 => "Ollama (local AI models)",
        27017 => "a MongoDB database",
        51820 => "WireGuard VPN",
        _ => return None,
    })
}

/// Why a reachable port deserves a second thought, in plain words.
pub fn risky_reason(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "FTP sends passwords without encryption",
        23 => "Telnet sends everything, including passwords, without encryption",
        69 => "TFTP has no authentication at all",
        111 => "rpcbind is often abused to amplify traffic",
        139 | 445 => "SMB file sharing is a frequent target when it faces a network",
        2049 => "NFS exports are easy to share more widely than intended",
        3306 => "databases usually do not need to face the network directly",
        3389 => "Remote Desktop is a frequent target for password guessing",
        5432 => "databases usually do not need to face the network directly",
        5900 => "VNC gives full control of the desktop and is often weakly protected",
        6379 => "Redis is often installed without a password",
        9200 => "Elasticsearch is often installed without authentication",
        27017 => "databases usually do not need to face the network directly",
        _ => return None,
    })
}

fn is_known_process(name: &str) -> bool {
    matches!(
        name,
        "sshd"
            | "systemd-resolved"
            | "systemd-networkd"
            | "cupsd"
            | "avahi-daemon"
            | "NetworkManager"
            | "dnsmasq"
            | "docker-proxy"
            | "containerd"
            | "nginx"
            | "apache2"
            | "httpd"
            | "postgres"
            | "mysqld"
            | "mariadbd"
            | "redis-server"
            | "mongod"
            | "smbd"
            | "nmbd"
            | "vsftpd"
            | "chronyd"
            | "ntpd"
            | "ollama"
            | "rpcbind"
            | "rpc.mountd"
            | "systemd"
    )
}

// ---- socket table parsing -------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct RawSocket {
    proto: Proto,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    /// Two-hex-digit TCP state from the table ("0A" is LISTEN).
    state: String,
    inode: u64,
}

/// Parse one /proc/net/{tcp,tcp6,udp,udp6} table.
pub(crate) fn parse_proc_net(text: &str, proto: Proto, v6: bool) -> Vec<RawSocket> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // sl local_address rem_address st tx:rx tr:tm retrnsmt uid timeout inode
        if fields.len() < 10 {
            continue;
        }
        let (local_ip, local_port) = match parse_hex_addr(fields[1], v6) {
            Some(v) => v,
            None => continue,
        };
        let (remote_ip, remote_port) = match parse_hex_addr(fields[2], v6) {
            Some(v) => v,
            None => continue,
        };
        let inode: u64 = fields[9].parse().unwrap_or(0);
        out.push(RawSocket {
            proto,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state: fields[3].to_uppercase(),
            inode,
        });
        if out.len() >= MAX_SOCKETS {
            break;
        }
    }
    out
}

fn parse_hex_addr(text: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = text.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if v6 {
        IpAddr::V6(decode_ipv6_hex(addr_hex)?)
    } else {
        IpAddr::V4(decode_ipv4_hex(addr_hex)?)
    };
    Some((ip, port))
}

/// /proc stores IPv4 addresses as little-endian hex: 0100007F is 127.0.0.1.
pub fn decode_ipv4_hex(hex: &str) -> Option<Ipv4Addr> {
    if hex.len() != 8 {
        return None;
    }
    let mut bytes = [0u8; 4];
    for i in 0..4 {
        bytes[3 - i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Ipv4Addr::from(bytes))
}

/// /proc stores IPv6 addresses as four little-endian 32-bit words.
pub fn decode_ipv6_hex(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for word in 0..4 {
        for i in 0..4 {
            let pos = word * 8 + i * 2;
            bytes[word * 4 + (3 - i)] = u8::from_str_radix(&hex[pos..pos + 2], 16).ok()?;
        }
    }
    Some(Ipv6Addr::from(bytes))
}

pub fn scope_of(ip: IpAddr) -> Scope {
    if ip.is_loopback() {
        Scope::Loopback
    } else if ip.is_unspecified() {
        Scope::AllInterfaces
    } else {
        Scope::Specific
    }
}

pub fn remote_kind(ip: IpAddr) -> &'static str {
    if ip.is_loopback() {
        return "this machine";
    }
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_private() || v4.is_link_local() {
                "local network"
            } else {
                "internet"
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unique_local() || v6.is_unicast_link_local() {
                "local network"
            } else {
                "internet"
            }
        }
    }
}

pub fn format_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{}]", v6),
    }
}

pub fn format_addr(ip: IpAddr, port: u16) -> String {
    format!("{}:{}", format_ip(ip), port)
}

pub fn tcp_state_label(code: &str) -> &'static str {
    match code {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
}

fn state_explanation(state: &str) -> &'static str {
    match state {
        "TIME_WAIT" => {
            "Recently closed; the kernel waits briefly before reusing the port pair. Normal."
        }
        "CLOSE_WAIT" => {
            "The other side closed; a local program has not finished closing. A few are normal."
        }
        "SYN_SENT" => "Trying to connect; waiting for the other side to answer.",
        "SYN_RECV" => "A connection is being set up.",
        "FIN_WAIT1" | "FIN_WAIT2" | "LAST_ACK" | "CLOSING" => {
            "A connection is in the middle of closing. Normal and brief."
        }
        _ => "A transitional connection state.",
    }
}

/// Parse /proc/net/dev into per-interface byte totals.
pub fn parse_net_dev(text: &str) -> Vec<InterfaceInfo> {
    let mut out = Vec::new();
    for line in text.lines().skip(2) {
        let (name, rest) = match line.split_once(':') {
            Some(v) => v,
            None => continue,
        };
        let fields: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|f| f.parse().ok())
            .collect();
        if fields.len() < 9 {
            continue;
        }
        out.push(InterfaceInfo {
            name: name.trim().to_string(),
            received_bytes: fields[0],
            sent_bytes: fields[8],
        });
        if out.len() >= MAX_INTERFACES {
            break;
        }
    }
    out
}

// ---- process ownership ----------------------------------------------------

/// Map socket inodes to owning processes by reading /proc/<pid>/fd
/// symlinks. Other users' processes are skipped quietly; the report notes
/// when that leaves sockets unnamed.
fn build_inode_map(proc_root: &Path) -> HashMap<u64, ProcessRef> {
    let mut map: HashMap<u64, ProcessRef> = HashMap::new();
    let entries = match std::fs::read_dir(proc_root) {
        Ok(e) => e,
        Err(_) => return map,
    };
    let mut scanned_fds = 0usize;
    let mut scanned_pids = 0usize;
    for entry in entries.flatten() {
        if scanned_pids >= MAX_PROCESSES || scanned_fds >= MAX_FD_ENTRIES {
            break;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let pid: u32 = match name.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        scanned_pids += 1;
        let dir = entry.path();
        let fd_dir = dir.join("fd");
        let fds = match std::fs::read_dir(&fd_dir) {
            Ok(f) => f,
            Err(_) => continue,
        };
        let proc_name = sys::read_capped(&dir.join("comm"), 256)
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| format!("pid {}", pid));
        for fd in fds.flatten() {
            scanned_fds += 1;
            if scanned_fds > MAX_FD_ENTRIES {
                break;
            }
            if let Ok(target) = std::fs::read_link(fd.path()) {
                let target = target.to_string_lossy();
                if let Some(inode) = parse_socket_inode(&target) {
                    map.entry(inode).or_insert_with(|| ProcessRef {
                        pid,
                        name: proc_name.clone(),
                    });
                }
            }
        }
    }
    map
}

/// "socket:[12345]" -> 12345.
pub fn parse_socket_inode(target: &str) -> Option<u64> {
    let inner = target.strip_prefix("socket:[")?.strip_suffix(']')?;
    inner.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP_TABLE: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0000000000000000 100 0 0 10 0\n   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1 0000000000000000 100 0 0 10 0\n   2: 0101A8C0:C350 08080808:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 33333 1 0000000000000000 20 4 30 10 -1\n   3: 0101A8C0:C351 08080808:01BB 06 00000000:00000000 00:00000000 00000000  1000        0 0 1 0000000000000000 20 4 30 10 -1\n";
    const TCP6_TABLE: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000000000000000000000000000:18EB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 44444 1 0000000000000000 100 0 0 10 0\n   1: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 55555 1 0000000000000000 100 0 0 10 0\n";
    const UDP_TABLE: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 66666 1 0000000000000000 100 0 0 10 0\n";

    #[test]
    fn decodes_ipv4_hex() {
        assert_eq!(
            decode_ipv4_hex("0100007F"),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            decode_ipv4_hex("0101A8C0"),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(decode_ipv4_hex("xyz"), None);
    }

    #[test]
    fn decodes_ipv6_hex() {
        assert_eq!(
            decode_ipv6_hex("00000000000000000000000001000000"),
            Some(Ipv6Addr::LOCALHOST)
        );
        assert_eq!(
            decode_ipv6_hex("00000000000000000000000000000000"),
            Some(Ipv6Addr::UNSPECIFIED)
        );
        // 2001:db8::1
        let ip = decode_ipv6_hex("B80D0120000000000000000001000000").unwrap();
        assert_eq!(ip.to_string(), "2001:db8::1");
    }

    #[test]
    fn parses_tcp_table() {
        let sockets = parse_proc_net(TCP_TABLE, Proto::Tcp, false);
        assert_eq!(sockets.len(), 4);
        assert_eq!(sockets[0].local_port, 631);
        assert_eq!(sockets[0].local_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(sockets[0].state, "0A");
        assert_eq!(sockets[0].inode, 11111);
        assert_eq!(sockets[1].local_port, 22);
        assert_eq!(sockets[2].remote_ip, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(sockets[2].remote_port, 443);
        assert_eq!(sockets[3].state, "06");
    }

    #[test]
    fn scope_and_remote_kind() {
        assert_eq!(scope_of(IpAddr::V4(Ipv4Addr::LOCALHOST)), Scope::Loopback);
        assert_eq!(
            scope_of(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            Scope::AllInterfaces
        );
        assert_eq!(
            scope_of(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))),
            Scope::Specific
        );
        assert_eq!(
            remote_kind(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            "local network"
        );
        assert_eq!(
            remote_kind(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            "internet"
        );
        assert_eq!(remote_kind(IpAddr::V6(Ipv6Addr::LOCALHOST)), "this machine");
    }

    #[test]
    fn classify_loopback_is_expected() {
        let (verdict, text) = classify(631, Scope::Loopback, None, known_service(631, Proto::Tcp));
        assert_eq!(verdict, "expected");
        assert!(text.contains("Only programs on this machine"));
    }

    #[test]
    fn classify_exposed_redis_is_worth_a_look() {
        let proc = ProcessRef {
            pid: 5,
            name: "redis-server".into(),
        };
        let (verdict, text) = classify(
            6379,
            Scope::AllInterfaces,
            Some(&proc),
            known_service(6379, Proto::Tcp),
        );
        assert_eq!(verdict, "worth a look");
        assert!(text.contains("without a password"));
    }

    #[test]
    fn classify_exposed_ssh_is_expected() {
        let proc = ProcessRef {
            pid: 9,
            name: "sshd".into(),
        };
        let (verdict, _) = classify(
            22,
            Scope::AllInterfaces,
            Some(&proc),
            known_service(22, Proto::Tcp),
        );
        assert_eq!(verdict, "expected");
    }

    #[test]
    fn classify_unknown_exposed_is_worth_a_look() {
        let (verdict, text) = classify(44444, Scope::AllInterfaces, None, None);
        assert_eq!(verdict, "worth a look");
        assert!(text.contains("does not recognize"));
    }

    #[test]
    fn parses_net_dev() {
        let text = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n  eth0: 1000000 100 0 0 0 0 0 0 2000000 200 0 0 0 0 0 0\n    lo: 5000 50 0 0 0 0 0 0 5000 50 0 0 0 0 0 0\n";
        let ifaces = parse_net_dev(text);
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[0].name, "eth0");
        assert_eq!(ifaces[0].received_bytes, 1_000_000);
        assert_eq!(ifaces[0].sent_bytes, 2_000_000);
    }

    #[test]
    fn parses_socket_inode() {
        assert_eq!(parse_socket_inode("socket:[12345]"), Some(12345));
        assert_eq!(parse_socket_inode("/dev/null"), None);
    }

    #[test]
    fn tcp_state_labels() {
        assert_eq!(tcp_state_label("0A"), "LISTEN");
        assert_eq!(tcp_state_label("01"), "ESTABLISHED");
        assert_eq!(tcp_state_label("06"), "TIME_WAIT");
    }

    #[test]
    fn collect_from_fixture_tree() {
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        std::fs::create_dir_all(proc_root.join("net")).unwrap();
        std::fs::create_dir_all(proc_root.join("123").join("fd")).unwrap();
        std::fs::write(proc_root.join("net").join("tcp"), TCP_TABLE).unwrap();
        std::fs::write(proc_root.join("net").join("tcp6"), TCP6_TABLE).unwrap();
        std::fs::write(proc_root.join("net").join("udp"), UDP_TABLE).unwrap();
        std::fs::write(proc_root.join("123").join("comm"), "cupsd\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("socket:[11111]", proc_root.join("123").join("fd").join("7"))
            .unwrap();

        let report = collect_from(&proc_root, &NetOptions::default());
        // 631 (v4 loopback + v6 loopback merged), 22, 6379, 5353 udp.
        assert_eq!(report.listeners.len(), 4);
        let cups = report.listeners.iter().find(|l| l.port == 631).unwrap();
        assert_eq!(cups.scope, Scope::Loopback);
        assert_eq!(cups.verdict, "expected");
        assert_eq!(cups.process.as_ref().unwrap().name, "cupsd");
        assert!(cups.address.contains("127.0.0.1"));
        assert!(cups.address.contains("[::1]"));
        let redis = report.listeners.iter().find(|l| l.port == 6379).unwrap();
        assert_eq!(redis.verdict, "worth a look");
        let mdns = report.listeners.iter().find(|l| l.port == 5353).unwrap();
        assert_eq!(mdns.proto, Proto::Udp);
        assert_eq!(report.connections.len(), 1);
        assert_eq!(report.connections[0].remote, "8.8.8.8:443");
        assert_eq!(report.connections[0].remote_kind, "internet");
        assert_eq!(report.other_states.len(), 1);
        assert_eq!(report.other_states[0].state, "TIME_WAIT");
        assert!(report.notes.iter().any(|n| n.contains("TIME_WAIT")));
    }

    #[test]
    fn collect_from_empty_tree_is_graceful() {
        let dir = tempfile::tempdir().unwrap();
        let report = collect_from(&dir.path().join("nope"), &NetOptions::default());
        assert!(report.listeners.is_empty());
        assert!(!report.unavailable.is_empty());
        assert!(report
            .notes
            .iter()
            .any(|n| n.contains("Nothing is listening")));
    }
}
