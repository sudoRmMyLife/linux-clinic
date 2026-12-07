//! Host firewall check: is anything guarding the listening ports?
//!
//! The ports check flags risky exposures and tells the user to
//! make sure "your firewall agrees". This check verifies the
//! other half of that sentence: whether a host firewall is
//! actually running. The verdict comes from clinic-core's
//! firewall classification, which only claims a state when the
//! evidence proves it.
//!
//! The finding is report only. Enabling a firewall with the wrong
//! rules can cut off remote access, so the clinic explains, gives
//! the exact commands (SSH allowed first where that matters), and
//! leaves the switch to the human. That restraint is deliberate:
//! a doctor that locks you out of your own machine has failed at
//! trust, however good its intentions.

use clinic_core::firewall::{collect_firewall, in_container, FirewallState, FirewallSummary};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

use crate::ports::{listeners, Listener, RISKY_PORTS};

pub struct FirewallCheck;

impl Check for FirewallCheck {
    fn id(&self) -> &'static str {
        "firewall"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        if in_container() {
            return CheckOutcome::skipped(
                "running in a container; the host machine's firewall guards this network",
            );
        }
        let all = match listeners() {
            Some(l) => l,
            None => {
                return CheckOutcome::skipped(
                    "listening ports could not be read, so firewall exposure cannot be judged",
                )
            }
        };
        let summary = collect_firewall();
        decide(&summary, &all)
    }
}

/// One exposed listener, deduplicated by port and protocol.
#[derive(Debug, Clone, PartialEq)]
struct Exposed {
    port: u16,
    proto: &'static str,
    risky_label: Option<&'static str>,
}

fn exposed_listeners(all: &[Listener]) -> Vec<Exposed> {
    let mut out: Vec<Exposed> = Vec::new();
    for l in all {
        if !l.exposed {
            continue;
        }
        if out.iter().any(|e| e.port == l.port && e.proto == l.proto) {
            continue;
        }
        out.push(Exposed {
            port: l.port,
            proto: l.proto,
            risky_label: RISKY_PORTS
                .iter()
                .find(|(p, _)| *p == l.port)
                .map(|(_, what)| *what),
        });
    }
    out.sort_by_key(|e| (e.port, e.proto));
    out
}

fn decide(summary: &FirewallSummary, all: &[Listener]) -> CheckOutcome {
    let exposed = exposed_listeners(all);
    match summary.state {
        FirewallState::Active => CheckOutcome::clean(),
        FirewallState::Inactive => {
            if exposed.is_empty() {
                CheckOutcome::clean()
            } else {
                CheckOutcome::findings(vec![off_finding(summary, &exposed)])
            }
        }
        FirewallState::NotInstalled => {
            if exposed.is_empty() {
                CheckOutcome::clean()
            } else {
                CheckOutcome::findings(vec![missing_finding(&exposed)])
            }
        }
        FirewallState::Unknown => {
            if exposed.is_empty() {
                CheckOutcome::clean()
            } else {
                CheckOutcome::skipped(
                    "firewall state could not be verified without administrator access; sudo clinic check can verify it",
                )
            }
        }
    }
}

fn port_list(exposed: &[Exposed]) -> String {
    let shown: Vec<String> = exposed
        .iter()
        .take(6)
        .map(|e| format!("{}/{}", e.port, e.proto))
        .collect();
    if exposed.len() > 6 {
        format!("{} and {} more", shown.join(", "), exposed.len() - 6)
    } else {
        shown.join(", ")
    }
}

fn risky_sentence(exposed: &[Exposed]) -> String {
    let risky: Vec<&Exposed> = exposed.iter().filter(|e| e.risky_label.is_some()).collect();
    if risky.is_empty() {
        return String::new();
    }
    let named: Vec<String> = risky
        .iter()
        .take(2)
        .map(|e| format!("{} (port {})", e.risky_label.unwrap_or(""), e.port))
        .collect();
    format!(
        " {} is among them and deserves extra care: this kind of service is often reachable without a strong login, so an unguarded port is an open door, not a theoretical one.",
        named.join(" and ")
    )
}

fn enable_guidance(tool: &str) -> &'static str {
    match tool {
        "ufw" => "To turn ufw on safely: run `sudo ufw allow OpenSSH` first if you reach this machine over SSH, then `sudo ufw enable`. Allowing SSH first keeps a remote session from being cut off; skip the first command if you do not use SSH.",
        "firewalld" => "To turn firewalld on: run `sudo systemctl enable --now firewalld`. Its default zone already allows SSH, so remote access keeps working; add rules for any other service that should stay reachable.",
        "nftables" => "To turn nftables on: review /etc/nftables.conf so its rules allow the services that should stay reachable (SSH first, if you use it), then run `sudo systemctl enable --now nftables`.",
        "iptables" => "To guard this machine: add iptables rules that allow the services that should stay reachable (SSH first, if you use it) and drop the rest, or install ufw or firewalld for a managed setup with the same care.",
        _ => "To guard this machine: enable the firewall tool for your distribution, allowing SSH first if you reach this machine remotely.",
    }
}

fn off_finding(summary: &FirewallSummary, exposed: &[Exposed]) -> Finding {
    let tool = summary.tool.as_deref().unwrap_or("host firewall");
    let risky: Vec<&Exposed> = exposed.iter().filter(|e| e.risky_label.is_some()).collect();
    let (severity, points, reason) = if let Some(first) = risky.first() {
        (
            Severity::High,
            5.0,
            format!(
                "firewall off with {} exposed on port {}",
                first.risky_label.unwrap_or("a risky service"),
                first.port
            ),
        )
    } else {
        (
            Severity::Medium,
            3.0,
            format!("firewall off with {} exposed port(s)", exposed.len()),
        )
    };
    Finding::new(
        "firewall-off",
        "firewall",
        Family::Hygiene,
        format!(
            "Host firewall ({}) is off while {} port(s) listen on all interfaces",
            tool,
            exposed.len()
        ),
        format!(
            "Ports {} accept connections from the network, and {} is installed but not guarding them. Anything on the local network can try to talk to those services. A home router still shields them from the internet unless ports are forwarded, and a cloud network may shield them too, so this is about the local network and any forwarded path, not proof of internet exposure.{} {} The clinic does not enable firewalls itself: one wrong rule can cut off remote access, and that switch belongs to you. `clinic net` shows the firewall state next to the listening ports.",
            port_list(exposed),
            tool,
            risky_sentence(exposed),
            enable_guidance(tool)
        ),
        severity,
    )
    .with_deduction(Deduction::new(ScoreCategory::Hygiene, points, reason))
}

fn missing_finding(exposed: &[Exposed]) -> Finding {
    Finding::new(
        "firewall-missing",
        "firewall",
        Family::Hygiene,
        format!(
            "No host firewall tool found while {} port(s) listen on all interfaces",
            exposed.len()
        ),
        format!(
            "Ports {} accept connections from the network, and the clinic found no ufw, firewalld, nftables, or iptables tooling on this machine. Rules could still exist where the clinic cannot see them (a router, a cloud network, or kernel rules loaded without these tools), so this is a prompt to check, not proof of exposure.{} If nothing else guards these ports, the usual fix is ufw on Debian-family systems (`sudo ufw allow OpenSSH` first if you use SSH, then `sudo ufw enable`) or firewalld on Fedora-family systems (`sudo systemctl enable --now firewalld`). The clinic does not install or enable firewalls itself: one wrong rule can cut off remote access, and that switch belongs to you.",
            port_list(exposed),
            risky_sentence(exposed)
        ),
        Severity::Low,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        2.0,
        format!(
            "no firewall tool found with {} exposed port(s)",
            exposed.len()
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::firewall::FirewallState;

    fn listener(port: u16, exposed: bool) -> Listener {
        Listener {
            addr: if exposed { "0.0.0.0" } else { "127.0.0.1" }.to_string(),
            port,
            process: None,
            exposed,
            proto: "tcp",
        }
    }

    fn summary(state: FirewallState, tool: Option<&str>) -> FirewallSummary {
        FirewallSummary {
            state,
            tool: tool.map(|t| t.to_string()),
            ..FirewallSummary::default()
        }
    }

    fn findings_of(outcome: CheckOutcome) -> Vec<Finding> {
        assert!(
            outcome.skipped.is_none(),
            "unexpected skip: {:?}",
            outcome.skipped
        );
        assert!(!outcome.findings.is_empty(), "expected findings");
        outcome.findings
    }

    fn assert_clean(outcome: &CheckOutcome) {
        assert!(outcome.findings.is_empty(), "expected no findings");
        assert!(
            outcome.skipped.is_none(),
            "unexpected skip: {:?}",
            outcome.skipped
        );
    }

    #[test]
    fn active_firewall_is_clean() {
        let out = decide(
            &summary(FirewallState::Active, Some("ufw")),
            &[listener(6379, true)],
        );
        assert_clean(&out);
    }

    #[test]
    fn off_with_nothing_exposed_is_clean() {
        let out = decide(
            &summary(FirewallState::Inactive, Some("ufw")),
            &[listener(631, false)],
        );
        assert_clean(&out);
        let out = decide(&summary(FirewallState::NotInstalled, None), &[]);
        assert_clean(&out);
    }

    #[test]
    fn off_with_exposed_ports_is_medium() {
        let out = decide(
            &summary(FirewallState::Inactive, Some("ufw")),
            &[listener(22, true), listener(8080, true)],
        );
        let f = findings_of(out);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "firewall-off");
        assert_eq!(f[0].severity, Severity::Medium);
        let d = f[0].deduction.as_ref().unwrap();
        assert_eq!(d.points, 3.0);
        assert!(f[0].explanation.contains("sudo ufw allow OpenSSH"));
        assert!(f[0].explanation.contains("22/tcp, 8080/tcp"));
        assert!(f[0].fix.is_none(), "firewall enabling stays report only");
    }

    #[test]
    fn off_with_risky_port_is_high() {
        let out = decide(
            &summary(FirewallState::Inactive, Some("firewalld")),
            &[listener(22, true), listener(6379, true)],
        );
        let f = findings_of(out);
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].deduction.as_ref().unwrap().points, 5.0);
        assert!(f[0].explanation.contains("Redis"));
        assert!(f[0]
            .explanation
            .contains("systemctl enable --now firewalld"));
    }

    #[test]
    fn missing_tool_is_low_with_caveat() {
        let out = decide(
            &summary(FirewallState::NotInstalled, None),
            &[listener(22, true)],
        );
        let f = findings_of(out);
        assert_eq!(f[0].id, "firewall-missing");
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[0].deduction.as_ref().unwrap().points, 2.0);
        assert!(f[0].explanation.contains("not proof of exposure"));
    }

    #[test]
    fn unknown_skips_only_when_exposed() {
        let out = decide(
            &summary(FirewallState::Unknown, None),
            &[listener(22, true)],
        );
        assert!(out.skipped.is_some());
        let out = decide(&summary(FirewallState::Unknown, None), &[]);
        assert_clean(&out);
    }

    #[test]
    fn exposed_list_dedupes_and_caps() {
        let mut all: Vec<Listener> = (0..9).map(|i| listener(8000 + i, true)).collect();
        all.push(listener(8000, true));
        let exposed = exposed_listeners(&all);
        assert_eq!(exposed.len(), 9);
        assert!(port_list(&exposed).ends_with("and 3 more"));
    }
}
