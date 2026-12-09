//! SSH server: is the remote-login door guarded?
//!
//! SSH is the door most servers expose to the network, and
//! its guard settings drift quietly: root password login
//! stays on from install day, empty passwords get permitted
//! during a debugging session and never turned back off,
//! key sign-in gets switched off so passwords are the only
//! way in, or a host key file ends up readable by every
//! local account, which sshd itself refuses to load. The
//! ports check names the listening door and `clinic users`
//! explains the accounts behind it, but nothing read the
//! server's own settings, so a machine accepting root
//! password guesses from the whole internet scored clean.
//!
//! This check scores the provable faults from the same
//! summary `clinic net` carries, so the tool and the check
//! never disagree. Configuration faults score only while
//! the server listens: settings on a stopped server guard
//! nothing and threaten nothing. A loose host key scores
//! either way, because the server's private identity is
//! readable by other local accounts whether or not sshd
//! is running today.
//!
//! The host key repair is a tightening sudo chmod with an
//! undo that restores the old mode; the executor refuses
//! a sudo chmod that would add permission bits. Settings
//! repairs stay report only with the exact lines: the
//! clinic does not edit sshd_config itself, because a
//! wrong edit there can lock out the remote access that
//! would fix it. In a container the image owns the SSH
//! configuration, so the check skips there.

use std::path::PathBuf;

use clinic_core::ssh_server::settings_faults;
use clinic_core::{
    collect_ssh_server, Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan,
    FixStep, Safety, ScoreCategory, Severity, SshServerState, SshServerSummary,
};

pub struct SshServerCheck;

impl Check for SshServerCheck {
    fn id(&self) -> &'static str {
        "ssh-server"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let summary = collect_ssh_server();
        decide(ctx, &summary)
    }
}

fn decide(ctx: &CheckContext, summary: &SshServerSummary) -> CheckOutcome {
    if summary.container {
        return CheckOutcome::skipped(
            "running in a container; the container image owns the SSH server configuration",
        );
    }
    if !summary.config_present {
        return CheckOutcome::skipped("no SSH server configuration found on this system");
    }
    if summary.state == SshServerState::Unknown {
        return CheckOutcome::skipped(
            "the SSH server configuration could not be read on this system",
        );
    }
    let mut findings: Vec<Finding> = Vec::new();
    if summary.listening {
        let settings = settings_of(summary);
        for fault in settings_faults(&settings) {
            findings.push(match fault {
                "empty-passwords" => empty_passwords_finding(),
                "root-password" => root_password_finding(summary),
                _ => password_only_finding(),
            });
        }
    }
    if !summary.loose_host_keys.is_empty() {
        findings.push(host_key_finding(ctx, summary));
    }
    if findings.is_empty() {
        CheckOutcome::clean()
    } else {
        CheckOutcome::findings(findings)
    }
}

/// Rebuild the settings view the fault list reads from the
/// summary the check was handed.
fn settings_of(summary: &SshServerSummary) -> clinic_core::ssh_server::SshSettings {
    clinic_core::ssh_server::SshSettings {
        ports: summary.ports.clone(),
        permit_root_login: summary.permit_root_login,
        password_authentication: summary.password_authentication,
        kbd_interactive_authentication: summary.kbd_interactive_authentication,
        pubkey_authentication: summary.pubkey_authentication,
        permit_empty_passwords: summary.permit_empty_passwords,
        auth_methods_require_pubkey: summary.auth_methods_require_pubkey,
        max_auth_tries: summary.max_auth_tries,
        restrictions_present: summary.restrictions_present,
        match_blocks_present: summary.match_blocks_present,
    }
}

const EDIT_GUIDANCE: &str = "Make the edit in /etc/ssh/sshd_config or the included file that sets the line, test it with `sudo sshd -t`, and reload the service (`sudo systemctl reload ssh` on Debian and Ubuntu, `sshd` on Fedora and Arch) while keeping your current session open until a fresh login works. The clinic does not edit sshd_config itself: a wrong edit there can lock out the remote access that would fix it.";

fn empty_passwords_finding() -> Finding {
    Finding::new(
        "ssh-server-empty-passwords".to_string(),
        "ssh-server",
        Family::Hygiene,
        "The SSH server permits empty passwords".to_string(),
        format!(
            "`PermitEmptyPasswords yes` is set in the SSH server configuration, so an account whose password is empty signs in over SSH by pressing Enter at the password prompt. The accounts check in this checkup names any account that is empty today, but the setting arms the door for the next empty account as well. Set `PermitEmptyPasswords no` (the default) and the door closes. {}",
            EDIT_GUIDANCE
        ),
        Severity::Critical,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        8.0,
        "SSH server permits empty passwords".to_string(),
    ))
}

fn root_password_finding(summary: &SshServerSummary) -> Finding {
    let restriction_note = if summary.restrictions_present {
        " A user or group restriction narrows who may try, which lowers the exposure but leaves root password guessing open to whoever passes it."
    } else {
        ""
    };
    Finding::new(
        "ssh-server-root-password".to_string(),
        "ssh-server",
        Family::Hygiene,
        "Root can sign in over SSH with a password".to_string(),
        format!(
            "`PermitRootLogin yes` together with password sign-in means anyone who can reach the SSH port can guess at the root password, the one account that owns everything, and automated guessing runs around the clock.{} Set `PermitRootLogin prohibit-password` to keep root key sign-in while refusing root passwords, or `PermitRootLogin no` to refuse root sign-in entirely and use a personal account with sudo. `clinic users` shows which accounts can administer this machine. {}",
            restriction_note, EDIT_GUIDANCE
        ),
        Severity::High,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        5.0,
        "root password sign-in over SSH".to_string(),
    ))
}

fn password_only_finding() -> Finding {
    Finding::new(
        "ssh-server-password-only".to_string(),
        "ssh-server",
        Family::Hygiene,
        "SSH key sign-in is switched off".to_string(),
        format!(
            "`PubkeyAuthentication no` refuses SSH keys, so passwords are the only way in: every login rides on a guessable secret, and the stronger key path is closed even to people who set keys up. Set `PubkeyAuthentication yes` (the default), confirm a key login works, and consider `PasswordAuthentication no` afterward so guessing has nothing to aim at. {}",
            EDIT_GUIDANCE
        ),
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        2.0,
        "SSH key sign-in switched off".to_string(),
    ))
}

fn host_key_finding(ctx: &CheckContext, summary: &SshServerSummary) -> Finding {
    let names: Vec<String> = summary
        .loose_host_keys
        .iter()
        .map(|k| format!("{} (mode {:o})", k.path, k.mode))
        .collect();
    let protected = summary
        .loose_host_keys
        .iter()
        .any(|k| ctx.config.is_protected(&PathBuf::from(&k.path)));
    let mut finding = Finding::new(
        "ssh-server-host-key-perms".to_string(),
        "ssh-server",
        Family::Hygiene,
        "An SSH host key is readable by other accounts".to_string(),
        format!(
            "The SSH server's private host key {} can be read by accounts other than root. sshd refuses to load a host key with loose permissions, so the server may be running without this key or fail to start with it, and any local account can copy the server's private identity and impersonate it. Tighten each key to mode 600 with `sudo chmod 600` on the file, then restart the SSH service (`sudo systemctl restart ssh` on Debian and Ubuntu, `sshd` on Fedora and Arch) so sshd loads the key again; existing sessions are not dropped by the restart.",
            names.join(", ")
        ),
        Severity::High,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        4.0,
        format!(
            "{} loose SSH host key{}",
            summary.loose_host_keys.len(),
            if summary.loose_host_keys.len() == 1 {
                ""
            } else {
                "s"
            }
        ),
    ));
    if !protected {
        let steps: Vec<FixStep> = summary
            .loose_host_keys
            .iter()
            .map(|k| FixStep::Chmod {
                path: PathBuf::from(&k.path),
                mode: 0o600,
                sudo: true,
                description: format!("sudo chmod 600 {}", k.path),
            })
            .collect();
        finding = finding.with_fix(
            FixPlan::new("Tighten the SSH host key permissions", Safety::Safe, steps)
                .with_warning(
                    "Restart the SSH service afterward so sshd loads the key again. The undo restores the old permissions.",
                ),
        );
    }
    finding
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::config::Config;
    use clinic_core::ssh_server::LooseHostKey;
    use clinic_core::DistroInfo;
    use clinic_core::RootLogin;

    fn ctx() -> CheckContext {
        CheckContext {
            home: PathBuf::from("/home/test"),
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: 1_796_601_600,
        }
    }

    fn summary() -> SshServerSummary {
        SshServerSummary {
            state: SshServerState::Guarded,
            config_present: true,
            listening: true,
            ports: vec![22],
            ..SshServerSummary::default()
        }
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
    fn guarded_server_is_clean() {
        let out = decide(&ctx(), &summary());
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_none());
    }

    #[test]
    fn missing_and_unreadable_configurations_skip() {
        let mut missing = summary();
        missing.config_present = false;
        missing.state = SshServerState::NotInstalled;
        assert!(decide(&ctx(), &missing)
            .skipped
            .unwrap()
            .contains("no SSH server configuration"));
        let mut unreadable = summary();
        unreadable.state = SshServerState::Unknown;
        assert!(decide(&ctx(), &unreadable)
            .skipped
            .unwrap()
            .contains("could not be read"));
        let mut container = summary();
        container.container = true;
        assert!(decide(&ctx(), &container)
            .skipped
            .unwrap()
            .contains("container"));
    }

    #[test]
    fn root_password_login_scores_high() {
        let mut s = summary();
        s.permit_root_login = RootLogin::Yes;
        let f = findings_of(decide(&ctx(), &s));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "ssh-server-root-password");
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].deduction.as_ref().unwrap().points, 5.0);
        assert!(f[0].fix.is_none(), "config edits stay human");
        assert!(f[0].explanation.contains("prohibit-password"));
        assert!(f[0].explanation.contains("sshd -t"));
    }

    #[test]
    fn root_key_only_login_stays_quiet() {
        let mut s = summary();
        s.permit_root_login = RootLogin::Yes;
        s.password_authentication = false;
        s.kbd_interactive_authentication = false;
        s.password_path_sufficient = false;
        let out = decide(&ctx(), &s);
        assert!(out.findings.is_empty(), "findings: {:?}", out.findings);
    }

    #[test]
    fn empty_passwords_and_password_only_score() {
        let mut s = summary();
        s.permit_empty_passwords = true;
        s.pubkey_authentication = false;
        let f = findings_of(decide(&ctx(), &s));
        let ids: Vec<&str> = f.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["ssh-server-empty-passwords", "ssh-server-password-only"]
        );
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].deduction.as_ref().unwrap().points, 8.0);
        assert_eq!(f[1].severity, Severity::Medium);
    }

    #[test]
    fn dormant_settings_do_not_score_but_host_keys_do() {
        let mut s = summary();
        s.listening = false;
        s.state = SshServerState::Dormant;
        s.permit_root_login = RootLogin::Yes;
        s.permit_empty_passwords = true;
        let out = decide(&ctx(), &s);
        assert!(out.findings.is_empty(), "findings: {:?}", out.findings);

        s.loose_host_keys = vec![LooseHostKey {
            path: "/etc/ssh/ssh_host_rsa_key".to_string(),
            mode: 0o644,
        }];
        s.host_keys_checked = 1;
        let f = findings_of(decide(&ctx(), &s));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "ssh-server-host-key-perms");
        assert_eq!(f[0].severity, Severity::High);
        let fix = f[0].fix.as_ref().expect("host key fix");
        assert_eq!(fix.safety, Safety::Safe);
        match &fix.steps[0] {
            FixStep::Chmod { mode, sudo, .. } => {
                assert_eq!(*mode, 0o600);
                assert!(*sudo);
            }
            other => panic!("expected a chmod step, got {:?}", other),
        }
        assert!(fix.steps[0].preview()[0].starts_with("sudo chmod 600"));
    }
}
