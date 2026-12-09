//! Account files: can the wrong person sign in, and can
//! anyone still administer the machine?
//!
//! The local account files go stale and break in ways
//! nothing announces: an account keeps an empty password
//! from install day, a second name quietly holds user id
//! 0, a shell package is removed and the login session
//! can no longer start, a home folder is deleted or
//! changes owner, or the last administrator account is
//! locked and nobody can administer the machine.
//! `clinic users` explains all of this, but explanation
//! alone left the checkup score clean on a machine with
//! a passwordless account. This check scores the faults
//! the account files prove, using the same fault list
//! the users report carries, so the tool and the check
//! never disagree.
//!
//! Deliberate states stay unscored and belong to the
//! users tool's explanation: passwordless sudo (cloud
//! images ship it on purpose), container-runtime group
//! membership (the docker group is a deliberate grant),
//! a root password login, expired passwords, and
//! accounts that have never logged in. Only local
//! accounts are judged; directory accounts (LDAP, SSSD)
//! live outside /etc/passwd.
//!
//! Report only, on purpose. The repairs are account
//! edits (`passwd`, `usermod`, `vipw`), and a wrong edit
//! to the account files can lock every account out,
//! including the one that would fix it. The clinic names
//! the exact commands and leaves the edit to the human
//! who owns the accounts. In a container the account
//! files belong to the image, so the check skips there.

use clinic_core::firewall::in_container;
use clinic_core::{
    collect_users, AccountFault, AccountFaultKind, Check, CheckContext, CheckOutcome, Deduction,
    Family, Finding, PasswordStatus, ScoreCategory, Severity, UsersReport,
};

pub struct AccountsCheck;

impl Check for AccountsCheck {
    fn id(&self) -> &'static str {
        "accounts"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        if in_container() {
            return CheckOutcome::skipped(
                "running in a container; the container image owns the account files",
            );
        }
        let report = collect_users();
        decide(&report)
    }
}

fn decide(report: &UsersReport) -> CheckOutcome {
    if report.accounts_total == 0 {
        return CheckOutcome::skipped(
            "the account list in /etc/passwd could not be read on this system",
        );
    }
    let findings: Vec<Finding> = report
        .faults
        .iter()
        .map(|fault| finding_for(report, fault))
        .collect();
    if findings.is_empty() {
        CheckOutcome::clean()
    } else {
        CheckOutcome::findings(findings)
    }
}

/// "alice, bob and 2 more" for finding titles.
fn name_list(names: &[String], cap: usize) -> String {
    let shown: Vec<&str> = names.iter().take(cap).map(|n| n.as_str()).collect();
    let rest = names.len().saturating_sub(shown.len());
    if rest > 0 {
        format!("{} and {} more", shown.join(", "), rest)
    } else {
        shown.join(", ")
    }
}

fn finding_for(report: &UsersReport, fault: &AccountFault) -> Finding {
    let names = name_list(&fault.accounts, 3);
    match fault.kind {
        AccountFaultKind::ExtraRoot => {
            // An extra root-power account that can sign in
            // with a password is a second root login
            // waiting to be found; a locked one still
            // holds full power through keys and su.
            let sign_in_ready = report.users.iter().any(|u| {
                u.uid == 0
                    && u.name != "root"
                    && u.can_log_in
                    && u.password_status != PasswordStatus::Locked
            });
            let (severity, points) = if sign_in_ready {
                (Severity::Critical, 8.0)
            } else {
                (Severity::High, 6.0)
            };
            Finding::new(
                "accounts-extra-root".to_string(),
                "accounts",
                Family::Hygiene,
                format!("Another account holds full root power: {}", names),
                format!(
                    "{} User id 0 is root whatever the name says: the account can read and change every file, install anything, and become any other account. A second root-power name is sometimes a deliberate break-glass account, but more often it is a leftover from setup or a sign someone added a quiet way in. If it is not deliberate, remove it with `sudo userdel NAME` (add `-r` only when its home folder should go too), or take the power away with `sudo usermod -u NEWID NAME` and then `sudo chown -R NAME` on the files it owned. Check its home folder for SSH keys in `.ssh/authorized_keys` either way. The clinic does not edit the account files itself: a wrong edit there can lock every account out.",
                    fault.detail
                ),
                severity,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                points,
                format!("extra root-power account: {}", names),
            ))
        }
        AccountFaultKind::EmptyPasswordLogin => {
            let root_involved = fault.accounts.iter().any(|n| n == "root");
            let (severity, points) = if root_involved {
                (Severity::Critical, 8.0)
            } else {
                (Severity::High, 5.0)
            };
            Finding::new(
                "accounts-empty-password".to_string(),
                "accounts",
                Family::Hygiene,
                format!("An account can sign in with no password: {}", names),
                format!(
                    "{} An empty password means the login prompt asks for nothing: anyone who reaches a login screen, a console, or an SSH password prompt that accepts it signs in as that account. Set a password with `sudo passwd NAME`, or lock the account with `sudo usermod -L NAME` when it should not sign in at all (SSH keys keep working on a locked password). `clinic users` shows each account's password state, and the ports check in this checkup names what is listening. The clinic does not set passwords or edit the account files itself: choosing and guarding a password belongs to the account's owner.",
                    fault.detail
                ),
                severity,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                points,
                format!("empty password on a sign-in account: {}", names),
            ))
        }
        AccountFaultKind::EmptyPasswordNoLogin => Finding::new(
            "accounts-empty-password-nologin".to_string(),
            "accounts",
            Family::Hygiene,
            format!("An account has an empty password: {}", names),
            format!(
                "{} The account cannot sign in today, so the empty password is a doubt rather than an open door: if the shell is ever changed back to a login shell, the account becomes sign-in ready with no password. Set a password with `sudo passwd NAME`, or lock the account with `sudo usermod -L NAME`, and the doubt is gone either way. The clinic does not edit the account files itself.",
                fault.detail
            ),
            Severity::Low,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Hygiene,
            1.0,
            format!("empty password on a no-login account: {}", names),
        )),
        AccountFaultKind::NoAdministrator => Finding::new(
            "accounts-no-administrator".to_string(),
            "accounts",
            Family::Hygiene,
            "No account can administer this machine".to_string(),
            format!(
                "{} Without an administrator path, package updates, service changes, and account repairs all stop, and the next problem that needs root becomes a rescue-boot problem. The repair needs root access once: boot the machine's recovery or rescue mode, mount the system, and either set a root password with `passwd root` in the mounted system or add a personal account to the administrator group (`usermod -aG sudo NAME` on Debian and Ubuntu, `wheel` on Fedora and Arch). When the root account itself is missing from the list, recreate it with `vipw` in the mounted system. The clinic does not edit the account files itself: a wrong edit there can lock every account out.",
                fault.detail
            ),
            Severity::Medium,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Hygiene,
            3.0,
            "no account can administer the machine".to_string(),
        )),
        AccountFaultKind::DuplicateUid => Finding::new(
            "accounts-duplicate-uid".to_string(),
            "accounts",
            Family::Hygiene,
            format!("Two account names share one user id: {}", names),
            format!(
                "{} The kernel and the filesystem only know the number, so both names own the same files, run with the same rights, and can read each other's home folders; audit records cannot tell them apart either. Keep the name that should own the files, give the other a fresh id with `sudo usermod -u NEWID NAME`, then hand its files over with `sudo find / -xdev -user OLDID -exec chown NAME {{}} +` limited to the folders that account uses, or remove the spare name with `sudo userdel NAME` when it is a leftover. `getent passwd` lists the records to compare. The clinic does not edit the account files itself: a wrong edit there can lock every account out.",
                fault.detail
            ),
            Severity::Medium,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Hygiene,
            3.0,
            format!("shared user id: {}", names),
        )),
        AccountFaultKind::DuplicateName => Finding::new(
            "accounts-duplicate-name".to_string(),
            "accounts",
            Family::Hygiene,
            format!("An account name appears twice: {}", names),
            format!(
                "{} Account lookups stop at the first matching record, so the later record never takes effect; the confusion shows up when an edit lands on the wrong copy and nothing changes. Compare the records with `getent passwd NAME`, keep the one with the right user id, home folder, and shell, and delete the other with `sudo vipw`, which locks the file while editing. Run `sudo pwck` afterward; it checks the account files for exactly this kind of damage. The clinic does not edit the account files itself.",
                fault.detail
            ),
            Severity::Medium,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Hygiene,
            2.0,
            format!("duplicate account name: {}", names),
        )),
        AccountFaultKind::MissingShell => {
            let root_involved = fault.accounts.iter().any(|n| n == "root");
            let human_involved = report.users.iter().any(|u| {
                u.uid != 0 && fault.accounts.iter().any(|n| n == &u.name)
            });
            let (severity, points) = if root_involved {
                (Severity::High, 4.0)
            } else if human_involved {
                (Severity::Medium, 3.0)
            } else {
                (Severity::Low, 1.0)
            };
            Finding::new(
                "accounts-missing-shell".to_string(),
                "accounts",
                Family::Hygiene,
                format!("A login shell does not exist: {}", names),
                format!(
                    "{} A login session ends the moment it starts when the shell program is gone, and SSH key login fails the same way, so the account looks locked out for no visible reason. Either install the shell package again, or point the account at a shell that exists with `sudo chsh -s /bin/bash NAME` (the choices are listed in /etc/shells). `clinic users` shows the shell recorded for each account. The clinic does not edit the account files itself.",
                    fault.detail
                ),
                severity,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                points,
                format!("missing login shell: {}", names),
            ))
        }
        AccountFaultKind::SystemLoginPassword => Finding::new(
            "accounts-system-login-password".to_string(),
            "accounts",
            Family::Hygiene,
            format!("A system account can sign in like a person: {}", names),
            format!(
                "{} Service accounts run programs; they are not meant to hold a login session. One with a working shell and a set password is a sign-in path nobody watches, often with rights over the service's data. Confirm the service does not need the shell, then refuse login with `sudo usermod -s /usr/sbin/nologin NAME` or lock the password with `sudo usermod -L NAME`. A few services run scheduled jobs through a shell, so check the service's own documentation first when in doubt. The clinic does not edit the account files itself.",
                fault.detail
            ),
            Severity::Medium,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Hygiene,
            3.0,
            format!("system account with login shell and password: {}", names),
        )),
        AccountFaultKind::MissingHome => {
            let root_involved = fault.accounts.iter().any(|n| n == "root");
            let points = if root_involved { 3.0 } else { 2.0 };
            Finding::new(
                "accounts-missing-home".to_string(),
                "accounts",
                Family::Hygiene,
                format!("An account has no home folder: {}", names),
                format!(
                    "{} The session starts in the home folder, SSH reads its keys there, and programs keep their settings there, so a missing folder means a broken or refused login. If the folder should exist, create it with `sudo mkdir -p HOME`, hand it over with `sudo chown NAME:NAME HOME`, and copy the starting files with `sudo cp -r /etc/skel/. HOME/`; `clinic users` shows the recorded path. If the home moved, correct the record with `sudo usermod -d NEWHOME NAME` instead. The clinic does not create home folders or edit the account files itself.",
                    fault.detail
                ),
                Severity::Medium,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                points,
                format!("missing home folder: {}", names),
            ))
        }
        AccountFaultKind::HomeWrongOwner => Finding::new(
            "accounts-home-wrong-owner".to_string(),
            "accounts",
            Family::Hygiene,
            format!("A home folder belongs to someone else: {}", names),
            format!(
                "{} A home folder owned by another user can refuse the session's own files and makes SSH reject key login, which reads as a password problem while the keys are fine. Hand the folder back with `sudo chown NAME:NAME HOME` (`clinic users` shows the recorded path); add `-R` when the files inside changed owner too, after checking nothing inside belongs to another account on purpose. The clinic does not change ownership itself.",
                fault.detail
            ),
            Severity::Low,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Hygiene,
            1.0,
            format!("home folder owned by another user: {}", names),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::users::{collect_from, UserProbes, UsersInput};

    const NOW: u64 = 1_796_601_600;

    fn shell_exists(shell: &str) -> bool {
        matches!(
            shell,
            "/bin/bash" | "/bin/sh" | "/usr/sbin/nologin" | "/bin/false"
        )
    }

    fn home_state(home: &str, _uid: u32) -> (bool, Option<bool>) {
        match home {
            "/home/gone" => (false, None),
            "/home/shared" => (true, Some(false)),
            _ => (true, Some(true)),
        }
    }

    fn report_with(passwd: &str, shadow: Option<&str>) -> UsersReport {
        let probes = UserProbes {
            shell_exists: &shell_exists,
            home_state: &home_state,
        };
        collect_from(
            UsersInput {
                passwd: Some(passwd),
                group: Some("root:x:0:\nsudo:x:27:alice\n"),
                shadow,
                login_defs: None,
                sudoers: Some("root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n"),
                sudoers_present: true,
                sudoers_d: &[],
                sudoers_d_unreadable: 0,
                lastlog: None,
                who: None,
                lastb: None,
                lastb_permission_denied: false,
                nsswitch: None,
                now_unix: NOW,
            },
            &probes,
        )
    }

    fn findings_of(outcome: CheckOutcome) -> Vec<Finding> {
        assert!(
            outcome.skipped.is_none(),
            "unexpected skip: {:?}",
            outcome.skipped
        );
        outcome.findings
    }

    const SOUND_PASSWD: &str = "\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
alice:x:1000:1000:Alice:/home/alice:/bin/bash
";
    const SOUND_SHADOW: &str = "\
root:!:20000:0:99999:7:::
daemon:*:20000:0:99999:7:::
alice:$6$hash:20000:0:99999:7:::
";

    #[test]
    fn sound_accounts_are_clean() {
        let out = decide(&report_with(SOUND_PASSWD, Some(SOUND_SHADOW)));
        assert!(out.findings.is_empty(), "findings: {:?}", out.findings);
        assert!(out.skipped.is_none());
    }

    #[test]
    fn empty_password_on_login_account_is_high() {
        let shadow = "\
root:!:20000:0:99999:7:::
daemon:*:20000:0:99999:7:::
alice::20000:0:99999:7:::
";
        let f = findings_of(decide(&report_with(SOUND_PASSWD, Some(shadow))));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "accounts-empty-password");
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].deduction.as_ref().unwrap().points, 5.0);
        assert!(f[0].fix.is_none(), "account edits stay human");
        assert!(f[0].explanation.contains("sudo passwd NAME"));
    }

    #[test]
    fn empty_root_password_is_critical() {
        let shadow = "\
root::20000:0:99999:7:::
daemon:*:20000:0:99999:7:::
alice:$6$hash:20000:0:99999:7:::
";
        let f = findings_of(decide(&report_with(SOUND_PASSWD, Some(shadow))));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].deduction.as_ref().unwrap().points, 8.0);
    }

    #[test]
    fn extra_root_and_missing_shell_and_home_score() {
        let passwd = "\
root:x:0:0:root:/root:/bin/bash
toor:x:0:0:backup:/root:/bin/bash
alice:x:1000:1000:Alice:/home/gone:/usr/bin/fish
";
        let shadow = "\
root:!:20000:0:99999:7:::
toor:$6$hash:20000:0:99999:7:::
alice:$6$hash:20000:0:99999:7:::
";
        let f = findings_of(decide(&report_with(passwd, Some(shadow))));
        let ids: Vec<&str> = f.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "accounts-extra-root",
                "accounts-missing-shell",
                "accounts-missing-home"
            ]
        );
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[1].severity, Severity::Medium);
        assert!(f[1].explanation.contains("chsh"));
        assert!(f[2].explanation.contains("/etc/skel"));
    }

    #[test]
    fn duplicates_and_system_login_password_score() {
        let passwd = "\
root:x:0:0:root:/root:/bin/bash
svcbackup:x:150:150:Backup:/var/lib/backup:/bin/bash
alice:x:1000:1000:Alice:/home/alice:/bin/bash
alice2:x:1000:1000:Alice Two:/home/alice2:/bin/bash
alice:x:1001:1001:Alice Again:/home/alice:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
nfsnobody:x:65534:65534:nfsnobody:/var/lib/nfs:/usr/sbin/nologin
";
        let shadow = "\
root:!:20000:0:99999:7:::
svcbackup:$6$hash:20000:0:99999:7:::
alice:$6$hash:20000:0:99999:7:::
alice2:$6$hash:20000:0:99999:7:::
";
        let f = findings_of(decide(&report_with(passwd, Some(shadow))));
        let ids: Vec<&str> = f.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "accounts-duplicate-uid",
                "accounts-duplicate-name",
                "accounts-system-login-password"
            ]
        );
        // The designed nobody/nfsnobody pair stays quiet:
        // only the alice/alice2 sharing is named.
        assert!(f[0].explanation.contains("user id 1000"));
        assert!(!f[0].explanation.contains("65534"));
    }

    #[test]
    fn locked_root_without_admin_is_no_administrator() {
        // alice is not in the sudo group in this fixture's
        // group file variant: rebuild with an empty sudo
        // group by using a passwd whose only human is bob.
        let passwd = "\
root:x:0:0:root:/root:/bin/bash
bob:x:1000:1000:Bob:/home/bob:/bin/bash
";
        let shadow = "\
root:!:20000:0:99999:7:::
bob:$6$hash:20000:0:99999:7:::
";
        let f = findings_of(decide(&report_with(passwd, Some(shadow))));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "accounts-no-administrator");
        assert_eq!(f[0].severity, Severity::Medium);
    }

    #[test]
    fn unreadable_shadow_cannot_claim_no_administrator() {
        let passwd = "\
root:x:0:0:root:/root:/bin/bash
bob:x:1000:1000:Bob:/home/bob:/bin/bash
";
        let out = decide(&report_with(passwd, None));
        assert!(out.findings.is_empty(), "findings: {:?}", out.findings);
    }

    #[test]
    fn unreadable_account_list_skips() {
        let probes = UserProbes {
            shell_exists: &shell_exists,
            home_state: &home_state,
        };
        let report = collect_from(
            UsersInput {
                passwd: None,
                now_unix: NOW,
                ..UsersInput::default()
            },
            &probes,
        );
        let out = decide(&report);
        assert!(out.skipped.unwrap().contains("could not be read"));
    }
}
