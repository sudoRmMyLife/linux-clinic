//! Listening ports inventory: what is listening, and is any of it risky?

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct PortsCheck;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Listener {
    pub(crate) addr: String,
    pub(crate) port: u16,
    pub(crate) process: Option<String>,
    pub(crate) exposed: bool,       // bound to 0.0.0.0 / [::] / *
    pub(crate) proto: &'static str, // "tcp" or "udp"
}

/// Ports that should never face the network unguarded.
pub(crate) const RISKY_PORTS: &[(u16, &str)] = &[
    (21, "FTP (plaintext credentials)"),
    (23, "Telnet (plaintext everything)"),
    (69, "TFTP (no authentication)"),
    (111, "rpcbind (often abused for amplification)"),
    (2049, "NFS (check your exports)"),
    (3306, "MySQL/MariaDB database"),
    (5432, "PostgreSQL database"),
    (6379, "Redis (often unauthenticated)"),
    (27017, "MongoDB database"),
    (9200, "Elasticsearch (often unauthenticated)"),
];

impl Check for PortsCheck {
    fn id(&self) -> &'static str {
        "ports"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let listeners = match listeners() {
            Some(l) => l,
            None => return CheckOutcome::skipped("ss unavailable and /proc/net unreadable"),
        };
        if listeners.is_empty() {
            return CheckOutcome::clean();
        }

        let mut findings = Vec::new();

        // Risky exposed ports get their own findings, once per port even
        // when the same service listens on IPv4 and IPv6.
        let mut risky_ports: Vec<u16> = Vec::new();
        for l in &listeners {
            if l.exposed
                && RISKY_PORTS.iter().any(|(p, _)| *p == l.port)
                && !risky_ports.contains(&l.port)
            {
                risky_ports.push(l.port);
            }
        }
        for port in risky_ports {
            let (_, what) = RISKY_PORTS.iter().find(|(p, _)| *p == port).unwrap();
            let addrs: Vec<String> = listeners
                .iter()
                .filter(|l| l.port == port && l.exposed)
                .map(|l| format!("{} ({})", l.addr, l.proto))
                .collect();
            findings.push(
                Finding::new(
                    format!("risky-port-{}", port),
                    self.id(),
                    Family::Hygiene,
                    format!("{} is listening on all interfaces (port {})", what, port),
                    format!(
                        "Port {} ({}) is bound to {}, meaning anything that can reach \
                         this machine can try to talk to it. If that is intended, make \
                         sure it requires strong authentication and your firewall agrees. \
                         If not, bind it to 127.0.0.1 or stop the service.",
                        port,
                        what,
                        addrs.join(", ")
                    ),
                    Severity::Medium,
                )
                .with_deduction(Deduction::new(
                    ScoreCategory::Hygiene,
                    2.0,
                    format!("{} exposed on port {}", what, port),
                )),
            );
        }

        // General inventory.
        let mut lines: Vec<String> = listeners
            .iter()
            .map(|l| match &l.process {
                Some(p) => format!("{}/{}:{} ({})", l.proto, l.addr, l.port, p),
                None => format!("{}/{}:{}", l.proto, l.addr, l.port),
            })
            .collect();
        lines.sort();
        lines.dedup();
        findings.push(Finding::new(
            "listening-ports",
            self.id(),
            Family::Hygiene,
            format!("{} listening ports", lines.len()),
            format!(
                "Everything currently accepting network connections on this machine:\n{}. \
                 Anything you do not recognize deserves a look (`ss -tlnp` shows the \
                 owning process; other users' processes need sudo to name).",
                lines.join("\n")
            ),
            Severity::Info,
        ));

        CheckOutcome::findings(findings)
    }
}

pub(crate) fn listeners() -> Option<Vec<Listener>> {
    // TCP and UDP: several risky services (TFTP, rpcbind, NFS) speak UDP.
    if let Some(out) = sys::run_capture("ss", &["-tulnpH"]) {
        if out.success {
            return Some(parse_ss(&out.stdout));
        }
    }
    if let Some(out) = sys::run_capture("ss", &["-tulnH"]) {
        if out.success {
            return Some(parse_ss(&out.stdout));
        }
    }
    parse_proc_net()
}

/// Parse `ss -tulnpH` lines.
fn parse_ss(stdout: &str) -> Vec<Listener> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let local = fields[3];
        let (addr, port) = match local.rsplit_once(':') {
            Some((a, p)) => (a.to_string(), p.parse::<u16>().ok()),
            None => continue,
        };
        let port = match port {
            Some(p) => p,
            None => continue,
        };
        let process = fields
            .iter()
            .find(|f| f.starts_with("users:"))
            .and_then(|f| extract_process(f));
        let exposed = addr == "0.0.0.0" || addr == "[::]" || addr == "*" || addr == "::";
        // ss prints the state first: LISTEN for TCP, UNCONN for UDP.
        let proto = if fields[0] == "UNCONN" { "udp" } else { "tcp" };
        out.push(Listener {
            addr,
            port,
            process,
            exposed,
            proto,
        });
    }
    out
}

fn extract_process(field: &str) -> Option<String> {
    // users:(("sshd",pid=123,fd=3))
    let start = field.find("((\"")? + 3;
    let rest = &field[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// Fallback: /proc/net/tcp{,6}, state 0A = LISTEN.
fn parse_proc_net() -> Option<Vec<Listener>> {
    let mut out = Vec::new();
    let mut any = false;
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        any = true;
        for line in content.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 4 || fields[3] != "0A" {
                continue;
            }
            if let Some((addr_hex, port_hex)) = fields[1].split_once(':') {
                if let Ok(port) = u16::from_str_radix(port_hex, 16) {
                    let exposed = addr_hex.chars().all(|c| c == '0');
                    out.push(Listener {
                        addr: if exposed {
                            "0.0.0.0".into()
                        } else {
                            "local".into()
                        },
                        port,
                        process: None,
                        exposed,
                        proto: "tcp",
                    });
                }
            }
        }
    }
    if any {
        Some(out)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ss_output() {
        let s = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=123,fd=3))\nLISTEN 0 4096 127.0.0.1:631 0.0.0.0:* users:((\"cupsd\",pid=99,fd=7))\nLISTEN 0 511 [::]:6379 [::]:* users:((\"redis\",pid=5,fd=6))\n";
        let l = parse_ss(s);
        assert_eq!(l.len(), 3);
        assert_eq!(l[0].port, 22);
        assert!(l[0].exposed);
        assert_eq!(l[0].process.as_deref(), Some("sshd"));
        assert!(!l[1].exposed);
        assert!(l[2].exposed);
        assert_eq!(l[2].port, 6379);
        assert_eq!(l[0].proto, "tcp");
    }

    #[test]
    fn parses_udp_listeners() {
        let s = "UNCONN 0 0 0.0.0.0:69 0.0.0.0:* users:((\"in.tftpd\",pid=9,fd=4))\n";
        let l = parse_ss(s);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].proto, "udp");
        assert_eq!(l[0].port, 69);
        assert!(l[0].exposed);
    }
}
