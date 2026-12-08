//! Name lookups: can this machine turn names into addresses?
//!
//! When DNS configuration breaks, the whole machine looks
//! offline while the network is fine, and the usual suspects
//! are all readable without sending a query: a resolv.conf
//! link whose target vanished, no nameserver and nothing
//! listening locally to fall back to, the systemd-resolved
//! stub address configured while resolved is stopped, a
//! hosts file that never names localhost, or an nsswitch
//! order that skips the hosts file or the network entirely.
//! clinic-core's name_lookups module gathers that evidence;
//! this check scores only the provable faults.
//!
//! Fixes stay narrow. Starting an enabled-but-stopped
//! systemd-resolved is reversible (undo stops it again), so
//! that one fault carries a fix. Everything else is a file
//! edit or a network-manager decision: the finding names the
//! exact commands and leaves the edit to the human, because
//! the clinic does not rewrite network configuration it did
//! not write.

use clinic_core::name_lookups::{
    collect_name_lookups, stub_is_dead, LocalhostState, LookupState, NameLookupSummary,
    ResolvConfState, GLIBC_MAX_NAMESERVERS, STUB_ADDRESS,
};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Safety,
    ScoreCategory, Severity,
};

pub struct NameLookupsCheck;

impl Check for NameLookupsCheck {
    fn id(&self) -> &'static str {
        "name-lookups"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let summary = collect_name_lookups();
        decide(&summary)
    }
}

fn decide(summary: &NameLookupSummary) -> CheckOutcome {
    if summary.container {
        return CheckOutcome::skipped(
            "running in a container; the container runtime manages name lookup settings",
        );
    }
    if summary.state == LookupState::Unknown {
        return CheckOutcome::skipped(
            "name lookup settings could not be read, so DNS configuration cannot be judged",
        );
    }

    let mut findings: Vec<Finding> = Vec::new();

    if summary.resolv_conf == ResolvConfState::DanglingSymlink {
        findings.push(
            Finding::new(
                "name-lookups-resolv-dangling",
                "name-lookups",
                Family::Hygiene,
                "/etc/resolv.conf points at a file that does not exist".to_string(),
                format!(
                    "/etc/resolv.conf is a link to {}, which is gone, so every program that looks up a name finds no DNS settings at all. This usually happens when systemd-resolved was switched off or removed while its stub link stayed behind. Two clean routes: turn resolved back on and point the link at its stub file (`sudo systemctl enable --now systemd-resolved`, then `sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf`), or remove the link and write a plain file with your network's DNS servers (`sudo rm /etc/resolv.conf`, then a line like `nameserver 1.1.1.1` in a new /etc/resolv.conf). The clinic does not rewrite network configuration itself: which route fits depends on how this machine gets its network settings.",
                    summary
                        .resolv_conf_target
                        .as_deref()
                        .unwrap_or("a missing file")
                ),
                Severity::High,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                5.0,
                "/etc/resolv.conf is a dangling link".to_string(),
            )),
        );
    }

    let no_usable_server =
        summary.nameservers.is_empty() && !summary.nss_resolve && !summary.local_resolver_listening;
    if summary.resolv_conf == ResolvConfState::Missing && no_usable_server {
        findings.push(
            Finding::new(
                "name-lookups-resolv-missing",
                "name-lookups",
                Family::Hygiene,
                "No DNS configuration file, and nothing to fall back to".to_string(),
                "There is no /etc/resolv.conf. Without it, programs fall back to asking a resolver on this machine itself (127.0.0.1), and the clinic checked: nothing listens there either, so name lookups fail. Let the tool that manages your network write the file again: reconnecting the network in NetworkManager or `sudo systemctl enable --now systemd-resolved` followed by `sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf` both restore it. The clinic does not write network configuration itself, because the right DNS servers come from your network, not from a guess.".to_string(),
                Severity::Medium,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                3.0,
                "no /etc/resolv.conf and no local resolver".to_string(),
            )),
        );
    }

    if summary.resolv_conf == ResolvConfState::Present
        && summary.nameservers.is_empty()
        && no_usable_server
    {
        let invalid_note = if summary.invalid_nameservers.is_empty() {
            String::new()
        } else {
            format!(
                " The file does carry nameserver lines, but none of them is a usable address ({}), and programs ignore lines they cannot parse.",
                summary.invalid_nameservers.join(", ")
            )
        };
        findings.push(
            Finding::new(
                "name-lookups-no-nameserver",
                "name-lookups",
                Family::Hygiene,
                "No usable DNS server is configured".to_string(),
                format!(
                    "/etc/resolv.conf names no DNS server programs can ask, and no resolver listens on this machine for the local fallback either, so name lookups fail while the network itself may be fine.{} Reconnecting the network usually rewrites the file with the servers your network provides; on a hand-configured machine, add a line like `nameserver 1.1.1.1` to /etc/resolv.conf, or let systemd-resolved manage it (`sudo systemctl enable --now systemd-resolved`, then `sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf`). The clinic does not pick DNS servers for you: that choice belongs to your network and your trust.",
                    invalid_note
                ),
                Severity::High,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                4.0,
                "no usable DNS server configured".to_string(),
            )),
        );
    }

    if !summary.invalid_nameservers.is_empty() && !summary.nameservers.is_empty() {
        findings.push(
            Finding::new(
                "name-lookups-invalid-nameserver",
                "name-lookups",
                Family::Hygiene,
                format!(
                    "{} nameserver line(s) in resolv.conf are not addresses",
                    summary.invalid_nameservers.len()
                ),
                format!(
                    "These nameserver values in /etc/resolv.conf are not IP addresses, so programs silently ignore them: {}. Lookups still work through {}, but the ignored lines mislead anyone reading the file, and if they were meant as the fallback, that fallback does not exist. Fix or remove those lines where the file is managed (your network settings, or the file itself on a hand-configured machine).",
                    summary.invalid_nameservers.join(", "),
                    summary.nameservers.join(", ")
                ),
                Severity::Low,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                1.0,
                "invalid nameserver lines in resolv.conf".to_string(),
            )),
        );
    }

    if stub_is_dead(summary) {
        findings.push(stub_dead_finding(summary));
    }

    if summary.resolved_active == Some(true)
        && summary.stub_resolver
        && summary.upstream_known
        && summary.upstream_dns.is_empty()
    {
        findings.push(
            Finding::new(
                "name-lookups-no-upstream",
                "name-lookups",
                Family::Hygiene,
                "systemd-resolved is running but has no DNS server to ask".to_string(),
                "Programs ask the systemd-resolved stub at 127.0.0.53, and resolved is running, but `resolvectl status` shows no DNS server on any network link and none globally, so resolved has nobody to forward questions to and lookups fail. Connect a network that provides DNS, or set one for the link yourself, for example `resolvectl dns eth0 1.1.1.1` with your interface name (`resolvectl status` lists them). The clinic does not choose DNS servers or reconfigure links: both belong to your network setup.".to_string(),
                Severity::Medium,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                3.0,
                "systemd-resolved has no upstream DNS server".to_string(),
            )),
        );
    }

    match summary.localhost {
        LocalhostState::WrongAddress => findings.push(
            Finding::new(
                "name-lookups-localhost-wrong",
                "name-lookups",
                Family::Hygiene,
                "localhost points away from this machine".to_string(),
                "In /etc/hosts, the name localhost maps only to addresses that are not loopback. Programs that connect to localhost expecting this machine (local development servers, databases, test tools) will instead reach another machine or fail. Replace that line with `127.0.0.1 localhost` and add `::1 localhost` for IPv6. The clinic does not edit /etc/hosts itself: it is a hand-kept file and the edit is one line.".to_string(),
                Severity::Medium,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                3.0,
                "localhost does not map to loopback".to_string(),
            )),
        ),
        LocalhostState::Missing => findings.push(
            Finding::new(
                "name-lookups-localhost-missing",
                "name-lookups",
                Family::Hygiene,
                "localhost is not in /etc/hosts".to_string(),
                "The hosts file never names localhost. Plenty of software assumes localhost means this machine, and without the entry those lookups fall through to DNS, where they can stall, leak to your provider, or fail outright. Add `127.0.0.1 localhost` and `::1 localhost` to /etc/hosts, for example with `echo '127.0.0.1 localhost' | sudo tee -a /etc/hosts`. The clinic does not edit /etc/hosts itself: it is a hand-kept file and the edit is one line.".to_string(),
                Severity::Low,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                2.0,
                "localhost missing from /etc/hosts".to_string(),
            )),
        ),
        LocalhostState::HostsMissing => findings.push(
            Finding::new(
                "name-lookups-hosts-missing",
                "name-lookups",
                Family::Hygiene,
                "There is no /etc/hosts file".to_string(),
                "Without /etc/hosts, local names like localhost have no home: lookups for them fall through to DNS, where they can stall or fail, and local development tools that expect localhost to mean this machine misbehave. Create the file with the standard lines: `127.0.0.1 localhost`, `::1 localhost`, and a `127.0.1.1` line with this machine's hostname. The clinic does not create system files itself; the three lines above are the whole job.".to_string(),
                Severity::Medium,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                3.0,
                "no /etc/hosts file".to_string(),
            )),
        ),
        LocalhostState::Loopback | LocalhostState::Unknown => {}
    }

    if summary.nss_files == Some(false) {
        findings.push(
            Finding::new(
                "name-lookups-nss-files",
                "name-lookups",
                Family::Hygiene,
                "The hosts file is skipped during name lookups".to_string(),
                "The hosts line in /etc/nsswitch.conf does not list `files`, so /etc/hosts is never consulted: entries you add there (localhost, local test names, blocked domains) have no effect, and every lookup goes to the network sources instead. Add `files` at the start of the hosts line, for example `hosts: files dns`. The clinic does not edit nsswitch.conf itself: the source order is a deliberate choice on some machines, and the edit is one word.".to_string(),
                Severity::Low,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                2.0,
                "nsswitch hosts line skips the hosts file".to_string(),
            )),
        );
    }

    if summary.nss_network_source == Some(false) {
        findings.push(
            Finding::new(
                "name-lookups-nss-no-dns",
                "name-lookups",
                Family::Hygiene,
                "Name lookups never ask the network".to_string(),
                "The hosts line in /etc/nsswitch.conf lists no network name source (no dns, resolve, or mdns), so only names written in /etc/hosts can resolve and every other name fails, even with a perfect DNS server configured. Add `dns` to the hosts line, for example `hosts: files dns`, or `resolve` when systemd-resolved should answer. The clinic does not edit nsswitch.conf itself: the source order is a deliberate choice on some machines, and the edit is one word.".to_string(),
                Severity::Medium,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                3.0,
                "nsswitch hosts line has no network source".to_string(),
            )),
        );
    }

    if summary.nameservers.len() > GLIBC_MAX_NAMESERVERS && !summary.stub_resolver {
        findings.push(
            Finding::new(
                "name-lookups-extra-nameservers",
                "name-lookups",
                Family::Hygiene,
                format!(
                    "{} nameservers listed, but only the first {} are ever asked",
                    summary.nameservers.len(),
                    GLIBC_MAX_NAMESERVERS
                ),
                format!(
                    "Programs built on the standard C library query at most the first {} nameservers in /etc/resolv.conf, so {} is never asked, however the earlier servers behave. If that address was meant as a fallback, it is not one. Keep the three servers you trust most in the file, in order, and drop the rest. (The systemd-resolved stub is exempt: resolved itself handles the full list.)",
                    GLIBC_MAX_NAMESERVERS,
                    summary.nameservers[GLIBC_MAX_NAMESERVERS..].join(", ")
                ),
                Severity::Low,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                1.0,
                "nameservers past the first three are never asked".to_string(),
            )),
        );
    }

    if findings.is_empty() {
        CheckOutcome::clean()
    } else {
        CheckOutcome::findings(findings)
    }
}

fn stub_dead_finding(summary: &NameLookupSummary) -> Finding {
    let stub_only = summary.nameservers.iter().all(|n| n == STUB_ADDRESS);
    let others: Vec<&str> = summary
        .nameservers
        .iter()
        .map(String::as_str)
        .filter(|n| *n != STUB_ADDRESS)
        .collect();

    let (title, severity, points, reason) = if stub_only {
        (
            "Programs ask a DNS stub that is not running".to_string(),
            Severity::High,
            5.0,
            "DNS stub configured but systemd-resolved is stopped".to_string(),
        )
    } else {
        (
            "The first DNS server programs ask is not running".to_string(),
            Severity::Medium,
            3.0,
            "dead DNS stub ahead of working servers".to_string(),
        )
    };

    let impact = if stub_only {
        "so every name lookup fails while the network itself may be perfectly fine".to_string()
    } else {
        format!(
            "so lookups stall on timeouts before falling back to {}",
            others.join(", ")
        )
    };

    let startable = summary.resolved_startable == Some(true);
    let closing = if startable {
        "The fix starts systemd-resolved, and `clinic undo` stops it again, so the change is fully reversible.".to_string()
    } else {
        "Start it with `sudo systemctl enable --now systemd-resolved`, or point /etc/resolv.conf at DNS servers directly if resolved should stay off. The clinic offers no automatic fix here: the unit is disabled or masked, which reads as a deliberate choice to settle first.".to_string()
    };

    let mut finding = Finding::new(
        "name-lookups-stub-dead",
        "name-lookups",
        Family::Hygiene,
        title,
        format!(
            "/etc/resolv.conf sends name lookups to {}, the stub address of systemd-resolved, but systemd-resolved is not running and nothing listens on that address, {}. This is the classic half-finished switch: resolved was stopped or never started, while its stub stayed in the file. {}",
            STUB_ADDRESS, impact, closing
        ),
        severity,
    )
    .with_deduction(Deduction::new(ScoreCategory::Hygiene, points, reason));

    if startable {
        finding = finding.with_fix(
            FixPlan::new(
                "Start systemd-resolved",
                Safety::Confirm,
                vec![FixStep::Command {
                    program: "systemctl".into(),
                    args: vec!["start".to_string(), "systemd-resolved.service".to_string()],
                    sudo: true,
                    description: "Start systemd-resolved".to_string(),
                    undo: Some(Box::new(FixStep::Command {
                        program: "systemctl".into(),
                        args: vec!["stop".to_string(), "systemd-resolved.service".to_string()],
                        sudo: true,
                        description: "Stop systemd-resolved again".to_string(),
                        undo: None,
                    })),
                }],
            )
            .with_warning(
                "Name lookups start flowing through systemd-resolved again, which is what the current resolv.conf already expects.",
            ),
        );
    }
    finding
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::name_lookups::{
        classify, HostsEvidence, NameLookupEvidence, ResolvConfEvidence,
    };

    fn summary_with(resolv: &str) -> NameLookupSummary {
        let ev = NameLookupEvidence {
            resolv_conf: ResolvConfEvidence::Present(resolv.to_string()),
            hosts: HostsEvidence::Present("127.0.0.1 localhost\n::1 localhost\n".to_string()),
            nsswitch_text: Some("hosts: files dns\n".to_string()),
            ..NameLookupEvidence::default()
        };
        classify(&ev)
    }

    fn findings_of(outcome: CheckOutcome) -> Vec<Finding> {
        assert!(
            outcome.skipped.is_none(),
            "unexpected skip: {:?}",
            outcome.skipped
        );
        outcome.findings
    }

    #[test]
    fn healthy_config_is_clean() {
        let out = decide(&summary_with("nameserver 1.1.1.1\nnameserver 8.8.8.8\n"));
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_none());
    }

    #[test]
    fn dangling_link_is_high_report_only() {
        let ev = NameLookupEvidence {
            resolv_conf: ResolvConfEvidence::DanglingSymlink(
                "/run/systemd/resolve/stub-resolv.conf".to_string(),
            ),
            hosts: HostsEvidence::Present("127.0.0.1 localhost\n".to_string()),
            nsswitch_text: Some("hosts: files dns\n".to_string()),
            ..NameLookupEvidence::default()
        };
        let f = findings_of(decide(&classify(&ev)));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "name-lookups-resolv-dangling");
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].deduction.as_ref().unwrap().points, 5.0);
        assert!(f[0].fix.is_none());
        assert!(f[0].explanation.contains("stub-resolv.conf"));
    }

    #[test]
    fn no_nameserver_is_high_and_names_invalid_lines() {
        let f = findings_of(decide(&summary_with("nameserver not-an-ip\n")));
        assert_eq!(f.len(), 1, "invalid lines fold into the main finding");
        assert_eq!(f[0].id, "name-lookups-no-nameserver");
        assert_eq!(f[0].severity, Severity::High);
        assert!(f[0].explanation.contains("not-an-ip"));
    }

    #[test]
    fn invalid_lines_with_valid_servers_are_low() {
        let f = findings_of(decide(&summary_with(
            "nameserver 1.1.1.1\nnameserver bogus\n",
        )));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "name-lookups-invalid-nameserver");
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[0].deduction.as_ref().unwrap().points, 1.0);
    }

    #[test]
    fn dead_stub_startable_gets_start_fix_with_stop_undo() {
        let ev = NameLookupEvidence {
            resolv_conf: ResolvConfEvidence::Present("nameserver 127.0.0.53\n".to_string()),
            hosts: HostsEvidence::Present("127.0.0.1 localhost\n".to_string()),
            nsswitch_text: Some("hosts: files dns\n".to_string()),
            resolved_active: Some(false),
            resolved_startable: Some(true),
            ..NameLookupEvidence::default()
        };
        let f = findings_of(decide(&classify(&ev)));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "name-lookups-stub-dead");
        assert_eq!(f[0].severity, Severity::High);
        let fix = f[0].fix.as_ref().expect("start fix offered");
        assert_eq!(fix.safety, Safety::Confirm);
        assert!(fix.warning.is_some());
        match &fix.steps[0] {
            FixStep::Command {
                program,
                args,
                sudo,
                undo,
                ..
            } => {
                assert_eq!(program, "systemctl");
                assert_eq!(
                    args,
                    &vec!["start".to_string(), "systemd-resolved.service".to_string()]
                );
                assert!(*sudo);
                match undo.as_deref() {
                    Some(FixStep::Command { args, .. }) => {
                        assert_eq!(
                            args,
                            &vec!["stop".to_string(), "systemd-resolved.service".to_string()]
                        );
                    }
                    _ => panic!("undo must be a stop command"),
                }
            }
            other => panic!("expected command step, got {:?}", other),
        }
    }

    #[test]
    fn dead_stub_disabled_is_report_only() {
        let ev = NameLookupEvidence {
            resolv_conf: ResolvConfEvidence::Present("nameserver 127.0.0.53\n".to_string()),
            hosts: HostsEvidence::Present("127.0.0.1 localhost\n".to_string()),
            nsswitch_text: Some("hosts: files dns\n".to_string()),
            resolved_active: Some(false),
            resolved_startable: Some(false),
            ..NameLookupEvidence::default()
        };
        let f = findings_of(decide(&classify(&ev)));
        assert_eq!(f[0].id, "name-lookups-stub-dead");
        assert!(f[0].fix.is_none(), "a disabled unit is a deliberate choice");
        assert!(f[0].explanation.contains("enable --now"));
    }

    #[test]
    fn dead_stub_with_backup_server_is_medium() {
        let ev = NameLookupEvidence {
            resolv_conf: ResolvConfEvidence::Present(
                "nameserver 127.0.0.53\nnameserver 1.1.1.1\n".to_string(),
            ),
            hosts: HostsEvidence::Present("127.0.0.1 localhost\n".to_string()),
            nsswitch_text: Some("hosts: files dns\n".to_string()),
            resolved_active: Some(false),
            resolved_startable: Some(true),
            ..NameLookupEvidence::default()
        };
        let f = findings_of(decide(&classify(&ev)));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Medium);
        assert!(f[0].explanation.contains("falling back to 1.1.1.1"));
    }

    #[test]
    fn resolved_without_upstream_is_medium() {
        let ev = NameLookupEvidence {
            resolv_conf: ResolvConfEvidence::Present("nameserver 127.0.0.53\n".to_string()),
            hosts: HostsEvidence::Present("127.0.0.1 localhost\n".to_string()),
            nsswitch_text: Some("hosts: files dns\n".to_string()),
            resolved_active: Some(true),
            stub_listening: true,
            resolvectl_text: Some("Link 2 (eth0)\n    Current Scopes: none\n".to_string()),
            ..NameLookupEvidence::default()
        };
        let f = findings_of(decide(&classify(&ev)));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "name-lookups-no-upstream");
        assert_eq!(f[0].severity, Severity::Medium);
    }

    #[test]
    fn localhost_and_nsswitch_faults() {
        let ev = NameLookupEvidence {
            resolv_conf: ResolvConfEvidence::Present("nameserver 1.1.1.1\n".to_string()),
            hosts: HostsEvidence::Present("192.168.1.5 localhost\n".to_string()),
            nsswitch_text: Some("hosts: dns\n".to_string()),
            ..NameLookupEvidence::default()
        };
        let f = findings_of(decide(&classify(&ev)));
        let ids: Vec<&str> = f.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["name-lookups-localhost-wrong", "name-lookups-nss-files"]
        );

        let ev = NameLookupEvidence {
            resolv_conf: ResolvConfEvidence::Present("nameserver 1.1.1.1\n".to_string()),
            hosts: HostsEvidence::Missing,
            nsswitch_text: Some("hosts: files\n".to_string()),
            ..NameLookupEvidence::default()
        };
        let f = findings_of(decide(&classify(&ev)));
        let ids: Vec<&str> = f.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["name-lookups-hosts-missing", "name-lookups-nss-no-dns"]
        );
    }

    #[test]
    fn extra_nameservers_past_three_are_low() {
        let f = findings_of(decide(&summary_with(
            "nameserver 1.1.1.1\nnameserver 8.8.8.8\nnameserver 9.9.9.9\nnameserver 1.0.0.1\n",
        )));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "name-lookups-extra-nameservers");
        assert!(f[0].explanation.contains("1.0.0.1"));
    }

    #[test]
    fn container_skips_with_reason() {
        let ev = NameLookupEvidence {
            container: true,
            ..NameLookupEvidence::default()
        };
        let out = decide(&classify(&ev));
        assert!(out.findings.is_empty());
        assert!(out.skipped.unwrap().contains("container"));
    }

    #[test]
    fn nss_resolve_without_resolv_conf_servers_is_clean() {
        let ev = NameLookupEvidence {
            resolv_conf: ResolvConfEvidence::Present("# managed elsewhere\n".to_string()),
            hosts: HostsEvidence::Present("127.0.0.1 localhost\n".to_string()),
            nsswitch_text: Some("hosts: files resolve\n".to_string()),
            ..NameLookupEvidence::default()
        };
        let out = decide(&classify(&ev));
        assert!(out.findings.is_empty(), "findings: {:?}", out.findings);
    }
}
