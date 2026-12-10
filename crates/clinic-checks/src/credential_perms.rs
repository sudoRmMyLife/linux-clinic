//! Credential file permissions: files that hold passwords and
//! access tokens must not be readable by other local accounts.
//!
//! The ssh-perms and gnupg-perms checks guard key material, but
//! plenty of everyday tools keep plain secrets in the home
//! directory: cloud access keys, registry logins, database
//! passwords, API tokens. A readable credential file is a copied
//! credential, and the copy works from anywhere. The check judges
//! a fixed list of files whose documented purpose is holding
//! credentials, by mode bits alone; contents are never read.
//!
//! Only provable exposure scores at full weight. A file counts
//! as exposed to everyone when others hold read or write on it
//! and every folder above it lets others through. Group exposure
//! needs the same traversal for the file's group, and a group
//! that provably has no other members does not count as exposure
//! at all. A loose mode that a private folder currently shields
//! still reports, at Low, because tightening it keeps the secret
//! safe if the folder permissions ever change.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Safety,
    ScoreCategory, Severity,
};

pub struct CredentialPermsCheck;

struct Candidate {
    path: PathBuf,
    holds: &'static str,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Exposure {
    Everyone,
    Group,
    NotExposed,
}

struct Issue {
    path: PathBuf,
    holds: &'static str,
    mode: u32,
    want: u32,
    exposure: Exposure,
    access: String,
    fixable: bool,
    unfixable_reason: Option<&'static str>,
}

impl Check for CredentialPermsCheck {
    fn id(&self) -> &'static str {
        "credential-perms"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let passwd = sys::read_capped(Path::new("/etc/passwd"), 4 * 1024 * 1024);
        let group = sys::read_capped(Path::new("/etc/group"), 4 * 1024 * 1024);
        self.run_with(
            ctx,
            &|name| std::env::var(name).ok(),
            passwd.as_deref(),
            group.as_deref(),
        )
    }
}

impl CredentialPermsCheck {
    fn run_with(
        &self,
        ctx: &CheckContext,
        env: &dyn Fn(&str) -> Option<String>,
        passwd: Option<&str>,
        group: Option<&str>,
    ) -> CheckOutcome {
        let home_uid = std::fs::metadata(&ctx.home).map(|m| m.uid()).ok();
        let mut issues: Vec<Issue> = Vec::new();

        for cand in candidates(&ctx.home, env) {
            let meta = match std::fs::symlink_metadata(&cand.path) {
                Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => meta,
                _ => continue,
            };
            let mode = meta.permissions().mode();
            let perm = mode & 0o777;
            if perm & 0o077 == 0 {
                continue;
            }
            let gid = meta.gid();
            let group_others = group_has_other_members(gid, meta.uid(), passwd, group);
            let other_effective = perm & 0o006 != 0 && traversable_by_others(&cand.path);
            let group_effective = perm & 0o060 != 0
                && traversable_by_group(&cand.path, gid)
                && group_others != Some(false);
            let exposure = if other_effective {
                Exposure::Everyone
            } else if group_effective {
                Exposure::Group
            } else {
                Exposure::NotExposed
            };
            let access = access_phrase(perm, exposure, gid, group, group_others);
            let (fixable, unfixable_reason) = fixability(ctx, &cand.path, meta.uid(), home_uid);
            issues.push(Issue {
                path: cand.path,
                holds: cand.holds,
                mode: perm,
                want: (mode & 0o7000) | 0o600,
                exposure,
                access,
                fixable,
                unfixable_reason,
            });
        }

        if issues.is_empty() {
            return CheckOutcome::clean();
        }

        let effective: Vec<&Issue> = issues
            .iter()
            .filter(|i| i.exposure != Exposure::NotExposed)
            .collect();
        let (severity, points, title, reason) =
            if effective.iter().any(|i| i.exposure == Exposure::Everyone) {
                (
                    Severity::High,
                    (4.0 + 0.5 * (effective.len() - 1) as f32).min(6.0),
                    format!(
                        "{} credential file(s) exposed to other accounts",
                        effective.len()
                    ),
                    format!(
                        "{} credential file(s) exposed to other local accounts",
                        effective.len()
                    ),
                )
            } else if !effective.is_empty() {
                (
                    Severity::Medium,
                    (2.5 + 0.5 * (effective.len() - 1) as f32).min(5.0),
                    format!(
                        "{} credential file(s) exposed to other accounts",
                        effective.len()
                    ),
                    format!(
                        "{} credential file(s) exposed to other local accounts",
                        effective.len()
                    ),
                )
            } else {
                (
                    Severity::Low,
                    1.0,
                    format!("{} credential file(s) with loose permissions", issues.len()),
                    format!("{} credential file(s) with loose permissions", issues.len()),
                )
            };

        let listing: Vec<String> = issues
            .iter()
            .map(|i| {
                format!(
                    "{} is {:o}, should be 600: it holds {}, and it is {}.",
                    i.path.display(),
                    i.mode,
                    i.holds,
                    i.access
                )
            })
            .collect();
        let mut explanation = format!(
            "Some programs keep passwords and access tokens in plain files in \
             your home directory. Any other local account, and any program \
             running as another account, that can read one of these files can \
             copy the secret and use it from anywhere. Tightening the \
             permissions to 600 (only you can read or change the file) closes \
             that door. If this machine is shared and a file below was \
             exposed, consider replacing the secret it holds, because \
             tightening the file cannot uncopy it.\nFound:\n{}",
            listing.join("\n")
        );
        if issues.iter().any(|i| i.holds == "PostgreSQL passwords") {
            explanation.push_str(
                "\nPostgreSQL also ignores a .pgpass file that group or others \
                 can read, so a loose mode breaks the password-free login the \
                 file exists for.",
            );
        }

        let steps: Vec<FixStep> = issues
            .iter()
            .filter(|i| i.fixable)
            .map(|i| FixStep::Chmod {
                path: i.path.clone(),
                mode: i.want,
                sudo: false,
                description: format!("chmod {:o} {}", i.want, i.path.display()),
            })
            .collect();
        let manual: Vec<String> = issues
            .iter()
            .filter(|i| !i.fixable)
            .map(|i| {
                format!(
                    "chmod 600 {} ({})",
                    i.path.display(),
                    i.unfixable_reason
                        .unwrap_or("left out of the automatic fix")
                )
            })
            .collect();
        if !manual.is_empty() {
            explanation.push_str(&format!(
                "\nThe automatic fix leaves these out, so run these yourself \
                 when ready:\n{}",
                manual.join("\n")
            ));
        }

        let mut finding = Finding::new(
            "credential-perms",
            self.id(),
            Family::Hygiene,
            title,
            explanation,
            severity,
        )
        .with_deduction(Deduction::new(ScoreCategory::Hygiene, points, reason));
        if !steps.is_empty() {
            finding = finding.with_fix(FixPlan::new(
                "Tighten credential file permissions",
                Safety::Safe,
                steps,
            ));
        }
        CheckOutcome::findings(vec![finding])
    }
}

/// The credential files to judge. Environment overrides are
/// honored only when absolute: a relative override resolves
/// against each program's working folder, which the clinic
/// cannot know, so it is left out rather than guessed.
fn candidates(home: &Path, env: &dyn Fn(&str) -> Option<String>) -> Vec<Candidate> {
    let abs_env = |name: &str| -> Option<PathBuf> {
        env(name).and_then(|v| {
            let p = PathBuf::from(v.trim());
            if p.is_absolute() {
                Some(p)
            } else {
                None
            }
        })
    };
    let xdg = abs_env("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
    let cargo_home = abs_env("CARGO_HOME").unwrap_or_else(|| home.join(".cargo"));

    let kube_paths: Vec<PathBuf> = env("KUBECONFIG")
        .map(|v| {
            v.split(':')
                .map(|e| PathBuf::from(e.trim()))
                .filter(|p| p.is_absolute())
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec![home.join(".kube/config")]);

    let mut out: Vec<Candidate> = vec![
        Candidate {
            path: abs_env("NETRC").unwrap_or_else(|| home.join(".netrc")),
            holds: "login passwords for remote machines",
        },
        Candidate {
            path: abs_env("PGPASSFILE").unwrap_or_else(|| home.join(".pgpass")),
            holds: "PostgreSQL passwords",
        },
        Candidate {
            path: home.join(".git-credentials"),
            holds: "git passwords and tokens in plain text",
        },
        Candidate {
            path: xdg.join("git/credentials"),
            holds: "git passwords and tokens in plain text",
        },
        Candidate {
            path: abs_env("AWS_SHARED_CREDENTIALS_FILE")
                .unwrap_or_else(|| home.join(".aws/credentials")),
            holds: "AWS access keys",
        },
        Candidate {
            path: abs_env("DOCKER_CONFIG")
                .map(|d| d.join("config.json"))
                .unwrap_or_else(|| home.join(".docker/config.json")),
            holds: "container registry logins, encoded rather than encrypted",
        },
        Candidate {
            path: abs_env("GH_CONFIG_DIR")
                .map(|d| d.join("hosts.yml"))
                .unwrap_or_else(|| xdg.join("gh/hosts.yml")),
            holds: "GitHub CLI access tokens",
        },
        Candidate {
            path: home.join(".pypirc"),
            holds: "PyPI upload passwords and tokens",
        },
        Candidate {
            path: home.join(".gem/credentials"),
            holds: "RubyGems API keys",
        },
        Candidate {
            path: cargo_home.join("credentials.toml"),
            holds: "your crates.io access token",
        },
        Candidate {
            path: cargo_home.join("credentials"),
            holds: "your crates.io access token",
        },
        Candidate {
            path: home.join(".vault-token"),
            holds: "a HashiCorp Vault token",
        },
    ];
    for path in kube_paths {
        out.push(Candidate {
            path,
            holds: "Kubernetes tokens, certificates and keys",
        });
    }
    // Keep the first occurrence of each path; an environment
    // override can repeat a default.
    let mut seen: Vec<PathBuf> = Vec::new();
    out.retain(|c| {
        if seen.contains(&c.path) {
            false
        } else {
            seen.push(c.path.clone());
            true
        }
    });
    out
}

/// Plain words for how the file is exposed.
fn access_phrase(
    perm: u32,
    exposure: Exposure,
    gid: u32,
    group: Option<&str>,
    group_others: Option<bool>,
) -> String {
    let verbs = |read: bool, write: bool| match (read, write) {
        (true, true) => "readable and changeable",
        (true, false) => "readable",
        (false, true) => "changeable",
        (false, false) => "reachable",
    };
    match exposure {
        Exposure::Everyone => format!(
            "{} by everyone on this machine",
            verbs(perm & 0o004 != 0, perm & 0o002 != 0)
        ),
        Exposure::Group => {
            let who = match group_name(gid, group) {
                Some(name) => format!("the group `{}`", name),
                None => "its group".to_string(),
            };
            format!("{} by {}", verbs(perm & 0o040 != 0, perm & 0o020 != 0), who)
        }
        Exposure::NotExposed => {
            if perm & 0o066 == 0 {
                "loose only in its execute bits, which do not expose the contents".to_string()
            } else if perm & 0o006 == 0 && group_others == Some(false) {
                "readable by its group on paper, but the group has no other members right now"
                    .to_string()
            } else {
                "loose, though a folder above it currently blocks other accounts from reaching it"
                    .to_string()
            }
        }
    }
}

/// Whether every folder above the file lets others through
/// (other-execute on each ancestor). Unreadable ancestors prove
/// nothing, so they block the claim.
fn traversable_by_others(path: &Path) -> bool {
    path.ancestors().skip(1).all(|dir| {
        std::fs::metadata(dir)
            .map(|m| m.permissions().mode() & 0o001 != 0)
            .unwrap_or(false)
    })
}

/// Whether a member of the file's group can reach the file:
/// each ancestor must grant execute to others, or to that same
/// group.
fn traversable_by_group(path: &Path, gid: u32) -> bool {
    path.ancestors().skip(1).all(|dir| {
        std::fs::metadata(dir)
            .map(|m| {
                let mode = m.permissions().mode();
                mode & 0o001 != 0 || (mode & 0o010 != 0 && m.gid() == gid)
            })
            .unwrap_or(false)
    })
}

/// Whether the group provably contains an account besides the
/// file's owner, from the local account files: another account
/// with the group as its primary group, or a listed member.
/// `Some(false)` only when the group is listed locally and no
/// other member appears; anything unprovable is `None`.
fn group_has_other_members(
    gid: u32,
    owner_uid: u32,
    passwd: Option<&str>,
    group: Option<&str>,
) -> Option<bool> {
    let passwd = passwd?;
    let group = group?;
    let mut owner_name: Option<&str> = None;
    let mut others = false;
    for line in passwd.lines() {
        let mut f = line.split(':');
        let (Some(name), Some(_), Some(uid_s), Some(gid_s)) =
            (f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        let (Ok(uid), Ok(pgid)) = (uid_s.parse::<u32>(), gid_s.parse::<u32>()) else {
            continue;
        };
        if uid == owner_uid && owner_name.is_none() {
            owner_name = Some(name);
        }
        if pgid == gid && uid != owner_uid {
            others = true;
        }
    }
    let owner_name = owner_name?;
    let mut group_seen = false;
    for line in group.lines() {
        let mut f = line.split(':');
        let (Some(_name), Some(_), Some(gid_s), Some(members)) =
            (f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        if gid_s.parse::<u32>() != Ok(gid) {
            continue;
        }
        group_seen = true;
        if members.split(',').any(|m| !m.is_empty() && m != owner_name) {
            others = true;
        }
    }
    if others {
        Some(true)
    } else if group_seen {
        Some(false)
    } else {
        None
    }
}

fn group_name(gid: u32, group: Option<&str>) -> Option<String> {
    let group = group?;
    for line in group.lines() {
        let mut f = line.split(':');
        let (Some(name), Some(_), Some(gid_s)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        if gid_s.parse::<u32>() == Ok(gid) && !name.is_empty() {
            return Some(sys::sanitize_display(name));
        }
    }
    None
}

/// Whether the executor will accept a chmod on this file. It
/// refuses targets outside the home directory and protected
/// paths, and a chmod by a non-owner fails, so all three are
/// mirrored here: the finding lists such files with the manual
/// command instead of offering a fix that would be refused.
fn fixability(
    ctx: &CheckContext,
    path: &Path,
    file_uid: u32,
    home_uid: Option<u32>,
) -> (bool, Option<&'static str>) {
    let resolved = resolved_location(path);
    let protected = ctx.config.protected_paths.iter().any(|p| {
        let prot = resolved_location(p);
        resolved == prot || resolved.starts_with(&prot) || prot.starts_with(&resolved)
    });
    if protected {
        return (false, Some("protected by your config"));
    }
    if !resolved.starts_with(resolved_location(&ctx.home)) {
        return (false, Some("outside your home directory"));
    }
    if home_uid != Some(file_uid) {
        return (false, Some("owned by another account, so it needs sudo"));
    }
    (true, None)
}

/// The path with symlinks resolved, mirroring the executor: a
/// symlink itself resolves to its parent plus its name, an
/// existing path canonicalizes, and a missing path resolves its
/// nearest existing ancestor plus the remainder.
fn resolved_location(path: &Path) -> PathBuf {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
                let base = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
                return base.join(name);
            }
        }
    }
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    let mut ancestor = path;
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match ancestor.parent() {
            Some(parent) => {
                if let Some(name) = ancestor.file_name() {
                    rest.push(name.to_os_string());
                }
                ancestor = parent;
                if let Ok(base) = std::fs::canonicalize(ancestor) {
                    let mut out = base;
                    for part in rest.iter().rev() {
                        out.push(part);
                    }
                    return out;
                }
            }
            None => return path.to_path_buf(),
        }
    }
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

    fn write_mode(path: &Path, mode: u32) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
            set_mode(parent, 0o755);
        }
        std::fs::write(path, "secret").unwrap();
        set_mode(path, mode);
    }

    fn ids_of(home: &Path) -> (u32, u32) {
        let meta = std::fs::metadata(home).unwrap();
        (meta.uid(), meta.gid())
    }

    /// Account files where the test user is the only member of
    /// their group.
    fn private_group_files(uid: u32, gid: u32) -> (String, String) {
        (
            format!("me:x:{}:{}::/home/me:/bin/bash\n", uid, gid),
            format!("me:x:{}:\n", gid),
        )
    }

    fn run_fixture(ctx: &CheckContext, passwd: &str, group: &str) -> CheckOutcome {
        CredentialPermsCheck.run_with(ctx, &|_| None, Some(passwd), Some(group))
    }

    #[test]
    fn world_readable_aws_credentials_score_high() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        let creds = home.join(".aws/credentials");
        write_mode(&creds, 0o644);
        let (uid, gid) = ids_of(home);
        let (passwd, group) = private_group_files(uid, gid);

        let outcome = run_fixture(&ctx_for(home), &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.deduction.as_ref().unwrap().points, 4.0);
        assert!(
            f.explanation.contains("readable by everyone"),
            "{}",
            f.explanation
        );
        let fix = f.fix.as_ref().expect("fix offered");
        assert_eq!(fix.steps.len(), 1);
        match &fix.steps[0] {
            FixStep::Chmod { mode, .. } => assert_eq!(*mode, 0o600),
            other => panic!("expected chmod step, got {:?}", other),
        }
    }

    #[test]
    fn group_readable_with_other_members_scores_medium() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        write_mode(&home.join(".netrc"), 0o640);
        let (uid, gid) = ids_of(home);
        let passwd = format!(
            "me:x:{}:{}::/home/me:/bin/bash\nother:x:{}:{}::/home/other:/bin/bash\n",
            uid,
            gid,
            uid + 1000,
            gid
        );
        let group = format!("me:x:{}:\n", gid);

        let outcome = run_fixture(&ctx_for(home), &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.deduction.as_ref().unwrap().points, 2.5);
        assert!(
            f.explanation.contains("the group `me`"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn group_readable_private_group_is_low() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        write_mode(&home.join(".netrc"), 0o640);
        let (uid, gid) = ids_of(home);
        let (passwd, group) = private_group_files(uid, gid);

        let outcome = run_fixture(&ctx_for(home), &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::Low);
        assert_eq!(f.deduction.as_ref().unwrap().points, 1.0);
        assert!(
            f.explanation.contains("no other members"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn shielded_by_private_folder_is_low() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        let creds = home.join(".aws/credentials");
        write_mode(&creds, 0o644);
        set_mode(&home.join(".aws"), 0o700);
        let (uid, gid) = ids_of(home);
        let (passwd, group) = private_group_files(uid, gid);

        let outcome = run_fixture(&ctx_for(home), &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::Low);
        assert!(
            f.explanation.contains("blocks other accounts"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn tight_and_missing_files_pass() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        write_mode(&home.join(".aws/credentials"), 0o600);
        write_mode(&home.join(".netrc"), 0o600);
        let (uid, gid) = ids_of(home);
        let (passwd, group) = private_group_files(uid, gid);

        assert!(run_fixture(&ctx_for(home), &passwd, &group)
            .findings
            .is_empty());
    }

    #[test]
    fn symlinked_credential_file_is_ignored() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        let real = home.join("real-netrc");
        write_mode(&real, 0o644);
        std::os::unix::fs::symlink(&real, home.join(".netrc")).unwrap();
        let (uid, gid) = ids_of(home);
        let (passwd, group) = private_group_files(uid, gid);

        assert!(run_fixture(&ctx_for(home), &passwd, &group)
            .findings
            .is_empty());
    }

    #[test]
    fn protected_file_is_reported_without_a_fix() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        let creds = home.join(".aws/credentials");
        write_mode(&creds, 0o644);
        let (uid, gid) = ids_of(home);
        let (passwd, group) = private_group_files(uid, gid);
        let mut ctx = ctx_for(home);
        ctx.config.protected_paths = vec![creds.clone()];

        let outcome = run_fixture(&ctx, &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert!(f.fix.is_none(), "protected file must not get a fix");
        assert!(
            f.explanation.contains("chmod 600") && f.explanation.contains("protected"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn writable_only_file_scores_as_exposed() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        write_mode(&home.join(".vault-token"), 0o602);
        let (uid, gid) = ids_of(home);
        let (passwd, group) = private_group_files(uid, gid);

        let outcome = run_fixture(&ctx_for(home), &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert!(
            f.explanation.contains("changeable by everyone"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn pgpass_note_names_the_ignored_file() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        write_mode(&home.join(".pgpass"), 0o644);
        let (uid, gid) = ids_of(home);
        let (passwd, group) = private_group_files(uid, gid);

        let outcome = run_fixture(&ctx_for(home), &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        assert!(
            outcome.findings[0]
                .explanation
                .contains("ignores a .pgpass file"),
            "{}",
            outcome.findings[0].explanation
        );
    }

    #[test]
    fn kubeconfig_env_paths_are_judged() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        let kube = home.join("kube-alt/config");
        write_mode(&kube, 0o644);
        let (uid, gid) = ids_of(home);
        let (passwd, group) = private_group_files(uid, gid);
        let kube_str = kube.to_string_lossy().into_owned();
        let env = |name: &str| -> Option<String> {
            if name == "KUBECONFIG" {
                Some(kube_str.clone())
            } else {
                None
            }
        };

        let outcome =
            CredentialPermsCheck.run_with(&ctx_for(home), &env, Some(&passwd), Some(&group));
        assert_eq!(outcome.findings.len(), 1);
        assert!(
            outcome.findings[0]
                .explanation
                .contains("Kubernetes tokens"),
            "{}",
            outcome.findings[0].explanation
        );
    }

    #[test]
    fn fix_tightens_and_undo_restores_the_old_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        set_mode(home, 0o755);
        let creds = home.join(".aws/credentials");
        write_mode(&creds, 0o644);
        let (uid, gid) = ids_of(home);
        let (passwd, group) = private_group_files(uid, gid);

        let outcome = run_fixture(&ctx_for(home), &passwd, &group);
        let plan = outcome.findings[0].fix.clone().expect("fix offered");
        let executor = clinic_core::Executor::for_home(home.to_path_buf(), vec![]);
        executor
            .apply(&plan, "credential-perms", 1_700_000_000)
            .unwrap();
        assert_eq!(
            std::fs::metadata(&creds).unwrap().permissions().mode() & 0o777,
            0o600
        );
        executor.undo_last().unwrap();
        assert_eq!(
            std::fs::metadata(&creds).unwrap().permissions().mode() & 0o777,
            0o644,
            "undo restores the old mode exactly"
        );
    }

    #[test]
    fn group_membership_proof() {
        let passwd = "me:x:1000:1000::/home/me:/bin/bash\n";
        // Listed member besides the owner.
        assert_eq!(
            group_has_other_members(1000, 1000, Some(passwd), Some("me:x:1000:other\n")),
            Some(true)
        );
        // Nobody else anywhere: provably private.
        assert_eq!(
            group_has_other_members(1000, 1000, Some(passwd), Some("me:x:1000:\n")),
            Some(false)
        );
        // Group not listed locally: unprovable.
        assert_eq!(
            group_has_other_members(1000, 1000, Some(passwd), Some("wheel:x:10:\n")),
            None
        );
        // Owner not in passwd: unprovable.
        assert_eq!(
            group_has_other_members(1000, 4242, Some(passwd), Some("me:x:1000:\n")),
            None
        );
        // Missing files: unprovable.
        assert_eq!(group_has_other_members(1000, 1000, None, None), None);
    }

    #[test]
    fn candidates_honor_absolute_env_only() {
        let home = Path::new("/home/me");
        let env = |name: &str| -> Option<String> {
            match name {
                "NETRC" => Some("relative/netrc".to_string()),
                "KUBECONFIG" => Some("/home/me/k1:/home/me/k2".to_string()),
                "XDG_CONFIG_HOME" => Some("/home/me/xdg".to_string()),
                _ => None,
            }
        };
        let cands = candidates(home, &env);
        let paths: Vec<&Path> = cands.iter().map(|c| c.path.as_path()).collect();
        assert!(
            paths.contains(&Path::new("/home/me/.netrc")),
            "relative NETRC ignored"
        );
        assert!(paths.contains(&Path::new("/home/me/k1")));
        assert!(paths.contains(&Path::new("/home/me/k2")));
        assert!(!paths.contains(&Path::new("/home/me/.kube/config")));
        assert!(paths.contains(&Path::new("/home/me/xdg/gh/hosts.yml")));
        assert!(paths.contains(&Path::new("/home/me/xdg/git/credentials")));
    }
}
