//! SSH permission hygiene: private keys must not be readable by others.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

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
                    } else if is_private_key(&path) {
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

        if issues.is_empty() {
            return CheckOutcome::clean();
        }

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
                description: format!("chmod {:o} {}", i.want, i.path.display()),
            })
            .collect();

        let finding = Finding::new(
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
        .with_fix(FixPlan::new("Tighten SSH permissions", Safety::Safe, steps));
        CheckOutcome::findings(vec![finding])
    }
}

fn mode_of(path: &std::path::Path) -> Option<u32> {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

/// Heuristic: file starts with a PEM/OpenSSH private key header.
fn is_private_key(path: &std::path::Path) -> bool {
    let mut buf = [0u8; 64];
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open(path) {
        if f.read(&mut buf).is_ok() {
            let head = String::from_utf8_lossy(&buf);
            return head.contains("PRIVATE KEY");
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::{Config, DistroInfo};

    #[test]
    fn flags_loose_private_key() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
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
}
