//! GnuPG permission hygiene: private keys and revocation
//! certificates must not be readable by others.
//!
//! GnuPG itself warns about an unsafe homedir, and for good
//! reason: a private key another user can read is a private key
//! another user can copy, and a readable revocation certificate
//! lets its holder revoke your key. The check mirrors the
//! ssh-perms rules: directories that hold key material at 700,
//! the key files themselves at 600, symlinks never followed.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Safety,
    ScoreCategory, Severity,
};

/// Most loose files listed per directory. A keyring with more
/// loose files than this still reports, with the count stated.
const MAX_LISTED: usize = 64;

pub struct GnupgPermsCheck;

struct Issue {
    path: PathBuf,
    current: u32,
    want: u32,
    what: &'static str,
}

impl Check for GnupgPermsCheck {
    fn id(&self) -> &'static str {
        "gnupg-perms"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let gnupg_dir = ctx.home.join(".gnupg");
        match std::fs::symlink_metadata(&gnupg_dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return CheckOutcome::skipped("~/.gnupg is a symlink; permission fix skipped");
            }
            Ok(meta) if meta.is_dir() => {}
            _ => return CheckOutcome::clean(),
        }
        let mut issues: Vec<Issue> = Vec::new();
        let mut capped = false;

        // The directory itself: GnuPG warns "unsafe permissions on
        // homedir" when group or others can reach it, and anything
        // inside inherits that exposure.
        if let Some(mode) = mode_of(&gnupg_dir) {
            if mode & 0o077 != 0 {
                issues.push(Issue {
                    path: gnupg_dir.clone(),
                    current: mode,
                    want: 0o700,
                    what: "the .gnupg directory (accessible by others)",
                });
            }
        }

        // Directories holding key material, and the files in them.
        for (dir_name, dir_what, file_what) in [
            (
                "private-keys-v1.d",
                "the private key directory",
                "a private key",
            ),
            (
                "openpgp-revocs.d",
                "the revocation certificate directory",
                "a revocation certificate",
            ),
        ] {
            let dir = gnupg_dir.join(dir_name);
            match std::fs::symlink_metadata(&dir) {
                Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
                _ => continue,
            }
            if let Some(mode) = mode_of(&dir) {
                if mode & 0o077 != 0 {
                    issues.push(Issue {
                        path: dir.clone(),
                        current: mode,
                        want: 0o700,
                        what: dir_what,
                    });
                }
            }
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for e in entries.flatten() {
                    let path = e.path();
                    match std::fs::symlink_metadata(&path) {
                        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {}
                        _ => continue,
                    }
                    if let Some(mode) = mode_of(&path) {
                        if mode & 0o077 != 0 {
                            if issues.len() >= MAX_LISTED {
                                capped = true;
                                continue;
                            }
                            issues.push(Issue {
                                path,
                                current: mode,
                                want: 0o600,
                                what: file_what,
                            });
                        }
                    }
                }
            }
        }

        // The legacy secret keyring from older GnuPG versions.
        let secring = gnupg_dir.join("secring.gpg");
        match std::fs::symlink_metadata(&secring) {
            Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
                if let Some(mode) = mode_of(&secring) {
                    if mode & 0o077 != 0 {
                        issues.push(Issue {
                            path: secring,
                            current: mode,
                            want: 0o600,
                            what: "the legacy secret keyring",
                        });
                    }
                }
            }
            _ => {}
        }

        if issues.is_empty() {
            return CheckOutcome::clean();
        }

        let mut listing: Vec<String> = issues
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
        if capped {
            listing.push(format!(
                "and more loose files beyond the first {} listed",
                MAX_LISTED
            ));
        }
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

        let finding = Finding::new(
            "gnupg-perms",
            self.id(),
            Family::Hygiene,
            format!("{} GnuPG permission problem(s)", issues.len()),
            format!(
                "GnuPG keeps your private keys in ~/.gnupg, and a private key \
                 another user can read is a private key another user can copy. \
                 Revocation certificates are just as sensitive: anyone holding \
                 one can revoke your key. Found:\n{}",
                listing.join("\n")
            ),
            Severity::Medium,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Hygiene,
            points,
            format!("{} GnuPG files with loose permissions", issues.len()),
        ))
        .with_fix(FixPlan::new(
            "Tighten GnuPG permissions",
            Safety::Safe,
            steps,
        ));
        CheckOutcome::findings(vec![finding])
    }
}

fn mode_of(path: &Path) -> Option<u32> {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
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
    fn flags_loose_dir_and_private_key() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let gnupg = home.join(".gnupg");
        let keys = gnupg.join("private-keys-v1.d");
        std::fs::create_dir_all(&keys).unwrap();
        set_mode(&gnupg, 0o755);
        set_mode(&keys, 0o700);
        let key = keys.join("ABC123.key");
        std::fs::write(&key, "key material").unwrap();
        set_mode(&key, 0o644);

        let outcome = GnupgPermsCheck.run(&ctx_for(home));
        assert_eq!(outcome.findings.len(), 1);
        let fix = outcome.findings[0].fix.as_ref().unwrap();
        assert_eq!(fix.steps.len(), 2);
    }

    #[test]
    fn flags_loose_revocation_certificate_and_secring() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let gnupg = home.join(".gnupg");
        let revocs = gnupg.join("openpgp-revocs.d");
        std::fs::create_dir_all(&revocs).unwrap();
        set_mode(&gnupg, 0o700);
        set_mode(&revocs, 0o700);
        let cert = revocs.join("ABC123.rev");
        std::fs::write(&cert, "revocation").unwrap();
        set_mode(&cert, 0o640);
        let secring = gnupg.join("secring.gpg");
        std::fs::write(&secring, "legacy").unwrap();
        set_mode(&secring, 0o644);

        let outcome = GnupgPermsCheck.run(&ctx_for(home));
        assert_eq!(outcome.findings.len(), 1);
        let fix = outcome.findings[0].fix.as_ref().unwrap();
        assert_eq!(fix.steps.len(), 2);
    }

    #[test]
    fn tight_gnupg_dir_passes() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let gnupg = home.join(".gnupg");
        let keys = gnupg.join("private-keys-v1.d");
        std::fs::create_dir_all(&keys).unwrap();
        set_mode(&gnupg, 0o700);
        set_mode(&keys, 0o700);
        let key = keys.join("ABC123.key");
        std::fs::write(&key, "key material").unwrap();
        set_mode(&key, 0o600);
        // Public material stays unflagged even when readable.
        let pubring = gnupg.join("pubring.kbx");
        std::fs::write(&pubring, "public").unwrap();
        set_mode(&pubring, 0o644);

        assert!(GnupgPermsCheck.run(&ctx_for(home)).findings.is_empty());
    }

    #[test]
    fn missing_gnupg_dir_passes() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(GnupgPermsCheck
            .run(&ctx_for(tmp.path()))
            .findings
            .is_empty());
    }

    #[test]
    fn symlinked_gnupg_dir_skips() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let real = home.join("real-gnupg");
        std::fs::create_dir_all(&real).unwrap();
        set_mode(&real, 0o755);
        std::os::unix::fs::symlink(&real, home.join(".gnupg")).unwrap();

        let outcome = GnupgPermsCheck.run(&ctx_for(home));
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.is_some());
    }
}
