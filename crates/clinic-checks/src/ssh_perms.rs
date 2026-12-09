//! SSH permission hygiene: private keys must not be readable by
//! others, and the home directory must not be writable by others
//! (sshd's StrictModes refuses key login when it is).

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Safety,
    ScoreCategory, Severity,
};

pub struct SshPermsCheck;

struct Issue {
    path: PathBuf,
    current: u32,
    want: u32,
    what: &'static str,
}

impl Check for SshPermsCheck {
    fn id(&self) -> &'static str {
        "ssh-perms"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let ssh_dir = ctx.home.join(".ssh");
        match std::fs::symlink_metadata(&ssh_dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return CheckOutcome::skipped("~/.ssh is a symlink; permission fix skipped");
            }
            Ok(meta) if meta.is_dir() => {}
            _ => return CheckOutcome::clean(),
        }
        let mut issues: Vec<Issue> = Vec::new();

        // The directory itself: flag group/world writability, which is
        // what sshd StrictModes rejects. A 755 directory whose keys are
        // 600 is accepted by OpenSSH; flagging it would be a false alarm.
        if let Some(mode) = mode_of(&ssh_dir) {
            if mode & 0o022 != 0 {
                issues.push(Issue {
                    path: ssh_dir.clone(),
                    current: mode,
                    want: 0o700,
                    what: "the .ssh directory (writable by others)",
                });
            }
        }

        if let Ok(entries) = std::fs::read_dir(&ssh_dir) {
            for e in entries.flatten() {
                let path = e.path();
                match std::fs::symlink_metadata(&path) {
                    Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {}
                    _ => continue,
                }
                let name = e.file_name().to_string_lossy().into_owned();
                let want =
                    if name.ends_with(".pub") || name == "known_hosts" || name == "known_hosts.old"
                    {
                        None // public material, 644 is fine
                    } else if name == "config" || name == "authorized_keys" {
                        Some((0o600, "SSH config/authorized_keys"))
                    } else if is_private_key(&path, &name) {
                        Some((0o600, "a private key"))
                    } else {
                        None
                    };
                if let Some((want, what)) = want {
                    if let Some(mode) = mode_of(&path) {
                        if mode & 0o077 != 0 {
                            issues.push(Issue {
                                path,
                                current: mode,
                                want,
                                what,
                            });
                        }
                    }
                }
            }
        }

        let mut findings: Vec<Finding> = Vec::new();

        if !issues.is_empty() {
            let listing: Vec<String> = issues
                .iter()
                .map(|i| {
                    format!(
                        "{} is {:o}, should be {:o} ({})",
                        i.path.display(),
                        i.current,
                        i.want,
                        i.what
                    )
                })
                .collect();
            let points = (2.0 + issues.len() as f32).clamp(2.0, 5.0);
            let steps: Vec<FixStep> = issues
                .iter()
                .map(|i| FixStep::Chmod {
                    path: i.path.clone(),
                    mode: i.want,
                    sudo: false,
                    description: format!("chmod {:o} {}", i.want, i.path.display()),
                })
                .collect();

            findings.push(
                Finding::new(
                    "ssh-perms",
                    self.id(),
                    Family::Hygiene,
                    format!("{} SSH permission problem(s)", issues.len()),
                    format!(
                        "SSH refuses to use keys that other users can read, and for good reason: \
                         a readable private key is a copied private key. Found:\n{}",
                        listing.join("\n")
                    ),
                    Severity::Medium,
                )
                .with_deduction(Deduction::new(
                    ScoreCategory::Hygiene,
                    points,
                    format!("{} SSH files with loose permissions", issues.len()),
                ))
                .with_fix(FixPlan::new(
                    "Tighten SSH permissions",
                    Safety::Safe,
                    steps,
                )),
            );
        }

        // The home directory itself: sshd's StrictModes checks the
        // home directory, ~/.ssh, and authorized_keys, and refuses
        // key login when any of them is writable by group or
        // others. The failure is silent on the client (a password
        // prompt, or "Permission denied (publickey)"), so a 775
        // home from a shared umask setup breaks key login with no
        // hint why. Only the write bits for group and others are
        // removed; read, execute, and special bits (a setgid home
        // directory keeps its setgid) stay as they are.
        if let Some(home_mode) = full_mode_of(&ctx.home) {
            if home_mode & 0o022 != 0 {
                let want = (home_mode & 0o7000) | (home_mode & 0o777 & !0o022);
                let mut finding = Finding::new(
                    "ssh-home-perms",
                    self.id(),
                    Family::Hygiene,
                    "Home directory is writable by others".to_string(),
                    format!(
                        "Your home directory {} is {:o}, writable by {}. The SSH \
                         server refuses key login when the home directory is \
                         writable by group or others (its StrictModes check), and \
                         the refusal is silent on the client: you get a password \
                         prompt or \"Permission denied (publickey)\" while the \
                         server log says \"bad ownership or modes\". Removing the \
                         group and other write bits (chmod {:o}) lets key login \
                         work again.",
                        ctx.home.display(),
                        home_mode,
                        if home_mode & 0o002 != 0 {
                            "everyone"
                        } else {
                            "the group"
                        },
                        want
                    ),
                    Severity::Medium,
                )
                .with_deduction(Deduction::new(
                    ScoreCategory::Hygiene,
                    2.0,
                    "home directory writable by group or others".to_string(),
                ));
                if home_chmod_fixable(ctx) {
                    finding = finding.with_fix(FixPlan::new(
                        "Remove group and other write access from the home directory",
                        Safety::Safe,
                        vec![FixStep::Chmod {
                            path: ctx.home.clone(),
                            mode: want,
                            sudo: false,
                            description: format!("chmod {:o} {}", want, ctx.home.display()),
                        }],
                    ));
                } else {
                    finding.explanation.push_str(&format!(
                        "\nThe automatic fix is withheld because {} is a symlink \
                         or a protected path from your config sits inside it, so \
                         run `chmod go-w {}` yourself when ready.",
                        ctx.home.display(),
                        ctx.home.display()
                    ));
                }
                findings.push(finding);
            }
        }

        if findings.is_empty() {
            return CheckOutcome::clean();
        }
        CheckOutcome::findings(findings)
    }
}

/// Whether the executor will accept a chmod on the home directory
/// itself. It refuses symlinks and any target that is a protected
/// path, inside one, or an ancestor of one, and the home directory
/// is an ancestor of every protected path under it. Mirroring that
/// rule here keeps the check from offering a fix that validation
/// would refuse after the user consents.
fn home_chmod_fixable(ctx: &CheckContext) -> bool {
    match std::fs::symlink_metadata(&ctx.home) {
        Ok(meta) if !meta.file_type().is_symlink() => {}
        _ => return false,
    }
    let home = resolved(&ctx.home);
    !ctx.config
        .protected_paths
        .iter()
        .any(|p| resolved(p).starts_with(&home))
}

fn resolved(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn mode_of(path: &std::path::Path) -> Option<u32> {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

/// Mode including the special bits (setuid, setgid, sticky), for
/// targets whose fix adjusts bits instead of setting an absolute
/// mode: the home directory keeps its setgid when the group and
/// other write bits come off.
fn full_mode_of(path: &std::path::Path) -> Option<u32> {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o7777)
}

/// Heuristic: the file is a private key. PEM and OpenSSH keys
/// carry a "PRIVATE KEY" header line; PuTTY keys (.ppk) start
/// with "PuTTY-User-Key-File-" and are private by extension even
/// when the header read fails.
fn is_private_key(path: &Path, name: &str) -> bool {
    if name.ends_with(".ppk") {
        return true;
    }
    let mut buf = [0u8; 64];
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open(path) {
        if f.read(&mut buf).is_ok() {
            let head = String::from_utf8_lossy(&buf);
            return head.contains("PRIVATE KEY") || head.contains("PuTTY-User-Key-File-");
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::{Config, DistroInfo};

    fn ctx_for(home: &Path) -> CheckContext {
        CheckContext {
            home: home.to_path_buf(),
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: clinic_core::sys::now_unix(),
        }
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn flags_loose_private_key() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
        let key = ssh.join("id_ed25519");
        std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nxyz\n").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();

        let ctx = CheckContext {
            home: home.to_path_buf(),
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: clinic_core::sys::now_unix(),
        };
        let outcome = SshPermsCheck.run(&ctx);
        assert_eq!(outcome.findings.len(), 1);
        let fix = outcome.findings[0].fix.as_ref().unwrap();
        assert_eq!(fix.steps.len(), 1);
    }

    #[test]
    fn readable_dir_with_tight_keys_passes() {
        // 755 .ssh with a 600 key is fine for OpenSSH.
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
        let key = ssh.join("id_ed25519");
        std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nxyz\n").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();

        let ctx = CheckContext {
            home: home.to_path_buf(),
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: clinic_core::sys::now_unix(),
        };
        assert!(SshPermsCheck.run(&ctx).findings.is_empty());
    }

    #[test]
    fn clean_ssh_dir_passes() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
        let key = ssh.join("id_ed25519");
        std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nxyz\n").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();

        let ctx = CheckContext {
            home: home.to_path_buf(),
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: clinic_core::sys::now_unix(),
        };
        assert!(SshPermsCheck.run(&ctx).findings.is_empty());
    }

    #[test]
    fn flags_loose_putty_key() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        set_mode(&ssh, 0o700);
        let key = ssh.join("server.ppk");
        std::fs::write(&key, "PuTTY-User-Key-File-3: ssh-ed25519\nxyz\n").unwrap();
        set_mode(&key, 0o644);

        let outcome = SshPermsCheck.run(&ctx_for(home));
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].id, "ssh-perms");
        let fix = outcome.findings[0].fix.as_ref().unwrap();
        assert_eq!(fix.steps.len(), 1);
    }

    #[test]
    fn tight_putty_key_passes() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        set_mode(&ssh, 0o700);
        let key = ssh.join("server.ppk");
        std::fs::write(&key, "PuTTY-User-Key-File-3: ssh-ed25519\nxyz\n").unwrap();
        set_mode(&key, 0o600);

        assert!(SshPermsCheck.run(&ctx_for(home)).findings.is_empty());
    }

    #[test]
    fn group_writable_home_gets_its_own_finding_with_fix() {
        // 775 home: key login breaks under StrictModes even when
        // every key is tight. The fix removes only the write bits
        // for group and others, so 775 becomes 755.
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o775);
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        set_mode(&ssh, 0o700);
        let key = ssh.join("id_ed25519");
        std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nxyz\n").unwrap();
        set_mode(&key, 0o600);

        let outcome = SshPermsCheck.run(&ctx_for(home));
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.id, "ssh-home-perms");
        let fix = finding.fix.as_ref().unwrap();
        assert_eq!(fix.steps.len(), 1);
        match &fix.steps[0] {
            FixStep::Chmod { path, mode, .. } => {
                assert_eq!(path, home);
                assert_eq!(*mode, 0o755);
            }
            other => panic!("expected a chmod step, got {:?}", other),
        }
    }

    #[test]
    fn world_writable_home_fix_keeps_read_bits() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o777);
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        set_mode(&ssh, 0o700);

        let outcome = SshPermsCheck.run(&ctx_for(home));
        assert_eq!(outcome.findings.len(), 1);
        let fix = outcome.findings[0].fix.as_ref().unwrap();
        match &fix.steps[0] {
            FixStep::Chmod { mode, .. } => assert_eq!(*mode, 0o755),
            other => panic!("expected a chmod step, got {:?}", other),
        }
    }

    #[test]
    fn setgid_home_keeps_its_setgid() {
        // A setgid home directory (2770) becomes 2750, not 750:
        // the fix removes write bits, nothing else.
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o2770);
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        set_mode(&ssh, 0o700);

        let outcome = SshPermsCheck.run(&ctx_for(home));
        assert_eq!(outcome.findings.len(), 1);
        let fix = outcome.findings[0].fix.as_ref().unwrap();
        match &fix.steps[0] {
            FixStep::Chmod { mode, .. } => assert_eq!(*mode, 0o2750),
            other => panic!("expected a chmod step, got {:?}", other),
        }
    }

    #[test]
    fn home_finding_is_report_only_when_a_protected_path_sits_inside() {
        // The executor refuses a chmod on an ancestor of a
        // protected path, so the check must not offer one.
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o775);
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        set_mode(&ssh, 0o700);

        let mut ctx = ctx_for(home);
        ctx.config.protected_paths = vec![home.join("keep")];
        let outcome = SshPermsCheck.run(&ctx);
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].id, "ssh-home-perms");
        assert!(outcome.findings[0].fix.is_none());
    }

    #[test]
    fn loose_key_and_loose_home_report_together() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o775);
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        set_mode(&ssh, 0o700);
        let key = ssh.join("id_ed25519");
        std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nxyz\n").unwrap();
        set_mode(&key, 0o644);

        let outcome = SshPermsCheck.run(&ctx_for(home));
        assert_eq!(outcome.findings.len(), 2);
        assert_eq!(outcome.findings[0].id, "ssh-perms");
        assert_eq!(outcome.findings[1].id, "ssh-home-perms");
    }
}
