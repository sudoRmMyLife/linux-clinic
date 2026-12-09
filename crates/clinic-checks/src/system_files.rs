//! The files that decide who is root: who can read or change them?
//!
//! A handful of files under /etc decide who may sign in and
//! who may become root: the password files (/etc/shadow and
//! /etc/gshadow hold the password hashes), the public account
//! lists (/etc/passwd and /etc/group), and the sudo rules
//! (/etc/sudoers and the files sudo reads from
//! /etc/sudoers.d). The accounts check scores what is written
//! inside the account files, and the SSH server check guards
//! the host keys, but nothing scored the permissions on the
//! files themselves. A world-readable /etc/shadow lets any
//! local account copy every password hash and crack it
//! offline, and a writable /etc/sudoers or /etc/passwd lets
//! an unprivileged account grant itself root, so a machine
//! with either fault scored clean until now.
//!
//! Only provable faults score. The designed states stay
//! quiet: /etc/passwd and /etc/group are readable by everyone
//! on purpose, /etc/shadow at mode 640 with group read for
//! the dedicated shadow group (or the root group) is how the
//! password tools read it, and sudoers files at mode 440 are
//! the shape sudo expects. A group-read fault on a password
//! file is only claimed when the owning group can be named
//! through /etc/group and is neither of those; an unnamed
//! group proves nothing and stays quiet. Files sudo itself
//! ignores in /etc/sudoers.d (names with a dot, names ending
//! in a tilde) are not judged, and a missing file, such as
//! sudoers on a machine without sudo, is simply not judged.
//!
//! Repairs are tightening chmods through the sudo route,
//! computed by masking the current mode so bits are only
//! ever removed, with undo restoring the old mode exactly.
//! Three shapes stay report only: a file owned by someone
//! other than root (the owner can rewrite it whatever the
//! mode says, and the clinic has no ownership-changing
//! route), the /etc/sudoers.d folder itself (the sudo chmod
//! route covers regular files only), and symbolic links,
//! which are never changed through because the link target
//! is managed elsewhere. In a container the image owns
//! these files, so the check skips there.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use clinic_core::firewall::in_container;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Safety,
    ScoreCategory, Severity,
};

/// Most sudoers.d files judged in one run. Sudo reads them
/// all, but a folder with hundreds of rule files is a
/// configuration smell of its own; the cap keeps the check
/// bounded and a rescan after a fix finds the rest.
const MAX_SUDOERS_D_FILES: usize = 32;

pub struct SystemFilesCheck;

/// What a judged path is. The same mode means different
/// things on a password file and on a public account list.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// /etc/shadow and /etc/gshadow: password hash secrets.
    Secret,
    /// /etc/passwd and /etc/group: public account lists,
    /// readable by everyone by design.
    PublicList,
    /// /etc/sudoers and the files sudo includes from
    /// /etc/sudoers.d.
    Sudoers,
    /// The /etc/sudoers.d folder itself.
    SudoersDir,
}

/// Stat evidence for one judged path. Contents are never
/// read; /etc/group is read only to map a group id to a
/// name. For a symbolic link the mode and owner come from
/// the link target, because that is the file the system
/// actually uses.
#[derive(Clone, Debug)]
struct Evidence {
    path: PathBuf,
    kind: Kind,
    mode: u32,
    uid: u32,
    gid: u32,
    group_name: Option<String>,
    is_symlink: bool,
    is_dir: bool,
}

/// One provable fault on one file.
struct Fault<'a> {
    evidence: &'a Evidence,
    kind: FaultKind,
    /// Hygiene points this file alone would cost.
    points: f32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FaultKind {
    /// A password file other accounts can read.
    SecretsReadable,
    /// A file (or the sudoers.d folder) other accounts can
    /// write.
    Writable,
    /// A file not owned by root, so its owner can rewrite
    /// it whatever the mode says.
    WrongOwner,
}

impl Check for SystemFilesCheck {
    fn id(&self) -> &'static str {
        "system-files"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        self.run_with_root(ctx, Path::new("/"), in_container())
    }
}

impl SystemFilesCheck {
    fn run_with_root(&self, ctx: &CheckContext, root: &Path, container: bool) -> CheckOutcome {
        if container {
            return CheckOutcome::skipped(
                "running in a container; the container image owns the account and sudo files",
            );
        }
        let evidence = collect(root);
        if evidence.is_empty() {
            return CheckOutcome::skipped(
                "none of the account and sudo files this check judges exist on this system",
            );
        }
        let findings = build_findings(ctx, &evidence);
        if findings.is_empty() {
            CheckOutcome::clean()
        } else {
            CheckOutcome::findings(findings)
        }
    }

    /// Fixture entry for tests over a fake /etc. Fixture files
    /// belong to whoever runs the test suite (root on a
    /// developer machine, an unprivileged runner in CI), so
    /// ownership is normalized to root-owned with the root
    /// group before judging: the fixture tests then exercise
    /// modes, names, and fixes the same way everywhere. The
    /// wrong-owner logic itself is covered by the pure
    /// classification tests, which need no real ownership.
    #[cfg(test)]
    fn run_fixture(&self, ctx: &CheckContext, root: &Path) -> CheckOutcome {
        let mut evidence = collect(root);
        if evidence.is_empty() {
            return CheckOutcome::skipped(
                "none of the account and sudo files this check judges exist on this system",
            );
        }
        for ev in &mut evidence {
            ev.uid = 0;
            ev.gid = 0;
            ev.group_name = Some("root".to_string());
        }
        let findings = build_findings(ctx, &evidence);
        if findings.is_empty() {
            CheckOutcome::clean()
        } else {
            CheckOutcome::findings(findings)
        }
    }
}

/// Gather stat evidence for every judged path under `root`.
/// Missing paths are simply not judged.
fn collect(root: &Path) -> Vec<Evidence> {
    let etc = root.join("etc");
    let group_names = read_group_names(&etc.join("group"));
    let mut evidence = Vec::new();
    let fixed: [(&str, Kind); 5] = [
        ("shadow", Kind::Secret),
        ("gshadow", Kind::Secret),
        ("passwd", Kind::PublicList),
        ("group", Kind::PublicList),
        ("sudoers", Kind::Sudoers),
    ];
    for (name, kind) in fixed {
        if let Some(ev) = evidence_for(&etc.join(name), kind, &group_names) {
            evidence.push(ev);
        }
    }
    let sudoers_d = etc.join("sudoers.d");
    if let Some(ev) = evidence_for(&sudoers_d, Kind::SudoersDir, &group_names) {
        evidence.push(ev);
    }
    // The rule files sudo actually includes, in name order
    // so reports and caps are stable. Sudo skips names
    // containing a dot and names ending in a tilde; those
    // files grant nothing and are not judged.
    let mut names: Vec<String> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&sudoers_d) {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
                continue;
            };
            if name.contains('.') || name.ends_with('~') {
                continue;
            }
            names.push(name);
        }
    }
    names.sort();
    for name in names.into_iter().take(MAX_SUDOERS_D_FILES) {
        if let Some(ev) = evidence_for(&sudoers_d.join(name), Kind::Sudoers, &group_names) {
            evidence.push(ev);
        }
    }
    evidence
}

/// Stat one judged path. Returns None when the path is
/// missing, is a dangling link, or is not the shape its
/// kind expects (a folder where a file belongs proves
/// nothing about permissions on a file that is not there).
fn evidence_for(path: &Path, kind: Kind, group_names: &HashMap<u32, String>) -> Option<Evidence> {
    let link_meta = std::fs::symlink_metadata(path).ok()?;
    let is_symlink = link_meta.file_type().is_symlink();
    let meta = std::fs::metadata(path).ok()?;
    let is_dir = meta.is_dir();
    match kind {
        Kind::SudoersDir => {
            if !is_dir {
                return None;
            }
        }
        _ => {
            if !meta.is_file() {
                return None;
            }
        }
    }
    Some(Evidence {
        path: path.to_path_buf(),
        kind,
        mode: meta.mode() & 0o7777,
        uid: meta.uid(),
        gid: meta.gid(),
        group_name: group_names.get(&meta.gid()).cloned(),
        is_symlink,
        is_dir,
    })
}

/// Map group ids to names from /etc/group. An unreadable
/// file yields an empty map; group-read faults then stay
/// unclaimed rather than guessed.
fn read_group_names(path: &Path) -> HashMap<u32, String> {
    let mut names = HashMap::new();
    let Ok(content) = std::fs::read_to_string(path) else {
        return names;
    };
    for line in content.lines() {
        let mut fields = line.split(':');
        let (Some(name), Some(_password), Some(gid)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if let Ok(gid) = gid.trim().parse::<u32>() {
            names.entry(gid).or_insert_with(|| name.to_string());
        }
    }
    names
}

/// True when group read on a password file is the designed
/// state: the dedicated shadow group, which the password
/// tools run with, or the root group. Any other named group
/// reading the hashes is a fault; an unnamed group proves
/// nothing either way.
fn designed_secret_group(ev: &Evidence) -> bool {
    ev.gid == 0 || ev.group_name.as_deref() == Some("shadow")
}

/// Decide the provable faults on one file, as (kind,
/// points) pairs. Pure over the evidence so owner logic
/// is testable without changing real ownership.
fn classify(ev: &Evidence) -> Vec<(FaultKind, f32)> {
    let mut faults = Vec::new();
    let other_read = ev.mode & 0o004 != 0;
    let group_read = ev.mode & 0o040 != 0;
    let other_write = ev.mode & 0o002 != 0;
    let group_write = ev.mode & 0o020 != 0;

    if ev.kind == Kind::Secret {
        if other_read {
            // Any local account can copy every hash and
            // crack it offline at leisure.
            faults.push((FaultKind::SecretsReadable, 8.0));
        } else if group_read && !designed_secret_group(ev) && ev.group_name.is_some() {
            faults.push((FaultKind::SecretsReadable, 3.0));
        }
    }

    if other_write || group_write {
        let points = match ev.kind {
            Kind::PublicList => {
                if other_write {
                    6.0
                } else {
                    3.0
                }
            }
            // Group write by the root group still scores:
            // root-group members are not root, and these
            // files decide who becomes root.
            _ => {
                if other_write {
                    8.0
                } else {
                    6.0
                }
            }
        };
        faults.push((FaultKind::Writable, points));
    }

    if ev.uid != 0 {
        let points = match ev.kind {
            Kind::PublicList => 3.0,
            _ => 5.0,
        };
        faults.push((FaultKind::WrongOwner, points));
    }

    faults
}

/// The tightened mode a fix applies: the current mode with
/// bits masked off, never an absolute mode that could add
/// bits back.
fn tightened_mode(ev: &Evidence) -> u32 {
    match ev.kind {
        Kind::Secret => {
            // Remove other read, write, and execute plus
            // group write. Group read stays only for the
            // designed groups (0640-style), so the password
            // tools keep working.
            let mut want = ev.mode & !0o027;
            if !designed_secret_group(ev) {
                want &= !0o040;
            }
            want
        }
        Kind::PublicList => ev.mode & !0o022,
        Kind::Sudoers => {
            // 0440 is the designed shape: group read stays,
            // group write and every other bit go.
            ev.mode & !0o027
        }
        Kind::SudoersDir => ev.mode & !0o022,
    }
}

fn severity_for(points: f32) -> Severity {
    if points >= 8.0 {
        Severity::Critical
    } else if points >= 5.0 {
        Severity::High
    } else if points >= 3.0 {
        Severity::Medium
    } else {
        Severity::Low
    }
}

/// Group the per-file faults into at most three findings,
/// one per fault kind. A finding costs the highest points
/// among its files, and its score reason names the worst
/// file.
fn build_findings(ctx: &CheckContext, evidence: &[Evidence]) -> Vec<Finding> {
    let mut faults: Vec<Fault> = Vec::new();
    for ev in evidence {
        for (kind, points) in classify(ev) {
            faults.push(Fault {
                evidence: ev,
                kind,
                points,
            });
        }
    }
    let mut findings = Vec::new();
    for kind in [
        FaultKind::SecretsReadable,
        FaultKind::Writable,
        FaultKind::WrongOwner,
    ] {
        let group: Vec<&Fault> = faults.iter().filter(|f| f.kind == kind).collect();
        if group.is_empty() {
            continue;
        }
        findings.push(match kind {
            FaultKind::SecretsReadable => secrets_finding(ctx, &group),
            FaultKind::Writable => writable_finding(ctx, &group),
            FaultKind::WrongOwner => wrong_owner_finding(&group),
        });
    }
    findings
}

/// The worst file in a group: highest points, first in
/// path order on a tie so the reason is stable.
fn worst<'a>(group: &[&'a Fault]) -> &'a Fault<'a> {
    group
        .iter()
        .max_by(|a, b| {
            a.points
                .partial_cmp(&b.points)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.evidence.path.cmp(&a.evidence.path))
        })
        .expect("groups are never empty")
}

fn group_phrase(ev: &Evidence) -> String {
    match &ev.group_name {
        Some(name) => format!("the {} group", name),
        None => format!("its group (group id {})", ev.gid),
    }
}

fn describe_secret(f: &Fault) -> String {
    let ev = f.evidence;
    let reach = if ev.mode & 0o004 != 0 {
        "readable by every local account".to_string()
    } else {
        format!("readable by {}", group_phrase(ev))
    };
    format!(
        "{} (mode {:o}, {}){}",
        ev.path.display(),
        ev.mode,
        reach,
        symlink_note(ev)
    )
}

fn describe_writable(f: &Fault) -> String {
    let ev = f.evidence;
    let reach = if ev.mode & 0o002 != 0 {
        "writable by everyone".to_string()
    } else {
        format!("writable by {}", group_phrase(ev))
    };
    let shape = if ev.is_dir { ", a folder" } else { "" };
    format!(
        "{} (mode {:o}{}, {}){}",
        ev.path.display(),
        ev.mode,
        shape,
        reach,
        symlink_note(ev)
    )
}

fn describe_wrong_owner(f: &Fault) -> String {
    let ev = f.evidence;
    format!(
        "{} (mode {:o}, owned by user id {} instead of root){}",
        ev.path.display(),
        ev.mode,
        ev.uid,
        symlink_note(ev)
    )
}

fn symlink_note(ev: &Evidence) -> &'static str {
    if ev.is_symlink {
        " (a symbolic link)"
    } else {
        ""
    }
}

const SYMLINK_SENTENCE: &str = "\nFiles marked as symbolic links carry no automatic fix: the clinic never changes permissions through a link, and the link target is managed elsewhere, so tighten the target file where it lives.";

const PROTECTED_SENTENCE: &str = "\nFiles under a protected path from your config are listed but left out of the fix; tighten those by hand with the sudo chmod shown in the preview style above.";

/// Fix steps for the files in a group that the sudo chmod
/// route may tighten: regular files, not links, not
/// protected. Returns the steps and whether any file was
/// left out only because of a protected path.
fn chmod_steps(ctx: &CheckContext, group: &[&Fault]) -> (Vec<FixStep>, bool) {
    let mut steps = Vec::new();
    let mut any_protected = false;
    for f in group {
        let ev = f.evidence;
        if ev.is_dir || ev.is_symlink {
            continue;
        }
        if ctx.config.is_protected(&ev.path) {
            any_protected = true;
            continue;
        }
        let want = tightened_mode(ev);
        if want == ev.mode {
            continue;
        }
        steps.push(FixStep::Chmod {
            path: ev.path.clone(),
            mode: want,
            sudo: true,
            description: format!("sudo chmod {:o} {}", want, ev.path.display()),
        });
    }
    (steps, any_protected)
}

fn fix_warning(group: &[&Fault]) -> String {
    let names: Vec<String> = group
        .iter()
        .filter(|f| !f.evidence.is_dir && !f.evidence.is_symlink)
        .map(|f| f.evidence.path.display().to_string())
        .collect();
    format!(
        "This runs sudo chmod on: {}. Programs that read these files as root keep working; only other accounts lose access. Undo restores the old permissions exactly.",
        names.join(", ")
    )
}

fn secrets_finding(ctx: &CheckContext, group: &[&Fault]) -> Finding {
    let worst = worst(group);
    let points = worst.points;
    let lines: Vec<String> = group.iter().map(|f| describe_secret(f)).collect();
    let title = if group.len() == 1 {
        "A password file can be read by other accounts".to_string()
    } else {
        format!(
            "{} password files can be read by other accounts",
            group.len()
        )
    };
    let mut explanation = format!(
        "The password files hold every account's password hash, the scrambled form a login checks a typed password against. They are meant to be readable by root alone (mode 640 with group read for the dedicated shadow group is the designed shape the password tools use). These files can be read more widely, so the hashes can be copied and cracked offline, where guessing is unlimited and unlogged:\n{}",
        lines.join("\n")
    );
    if group.iter().any(|f| f.evidence.is_symlink) {
        explanation.push_str(SYMLINK_SENTENCE);
    }
    let (steps, any_protected) = chmod_steps(ctx, group);
    if any_protected {
        explanation.push_str(PROTECTED_SENTENCE);
    }
    let reason = if worst.evidence.mode & 0o004 != 0 {
        format!(
            "{} is readable by every local account",
            worst.evidence.path.display()
        )
    } else {
        format!(
            "{} is readable by {}",
            worst.evidence.path.display(),
            group_phrase(worst.evidence)
        )
    };
    let finding = Finding::new(
        "system-files-secrets-readable",
        "system-files",
        Family::Hygiene,
        title,
        explanation,
        severity_for(points),
    )
    .with_deduction(Deduction::new(ScoreCategory::Hygiene, points, reason));
    if steps.is_empty() {
        finding
    } else {
        finding.with_fix(
            FixPlan::new(
                "Stop other accounts from reading the password files",
                Safety::Safe,
                steps,
            )
            .with_warning(fix_warning(group)),
        )
    }
}

fn writable_finding(ctx: &CheckContext, group: &[&Fault]) -> Finding {
    let worst = worst(group);
    let points = worst.points;
    let lines: Vec<String> = group.iter().map(|f| describe_writable(f)).collect();
    let title = if group.len() == 1 {
        "A file that decides who is root can be changed by other accounts".to_string()
    } else {
        format!(
            "{} files that decide who is root can be changed by other accounts",
            group.len()
        )
    };
    let mut explanation = format!(
        "These files decide who may sign in and who may become root: the account lists name every account, the password files hold the hashes, and the sudo rules say who may act as root. A writable copy lets an unprivileged account rewrite that decision and grant itself root, and a writable /etc/sudoers.d folder lets someone add a brand new sudo rule file:\n{}",
        lines.join("\n")
    );
    if group.iter().any(|f| f.evidence.is_symlink) {
        explanation.push_str(SYMLINK_SENTENCE);
    }
    for f in group.iter().filter(|f| f.evidence.is_dir) {
        explanation.push_str(&format!(
            "\nTighten the folder by hand with `sudo chmod {:o} {}`: the clinic's sudo chmod route covers regular files only, so it does not change folders.",
            tightened_mode(f.evidence),
            f.evidence.path.display()
        ));
    }
    let (steps, any_protected) = chmod_steps(ctx, group);
    if any_protected {
        explanation.push_str(PROTECTED_SENTENCE);
    }
    let reason = if worst.evidence.mode & 0o002 != 0 {
        format!("{} is writable by everyone", worst.evidence.path.display())
    } else {
        format!(
            "{} is writable by {}",
            worst.evidence.path.display(),
            group_phrase(worst.evidence)
        )
    };
    let finding = Finding::new(
        "system-files-writable",
        "system-files",
        Family::Hygiene,
        title,
        explanation,
        severity_for(points),
    )
    .with_deduction(Deduction::new(ScoreCategory::Hygiene, points, reason));
    if steps.is_empty() {
        finding
    } else {
        finding.with_fix(
            FixPlan::new(
                "Tighten the account and sudo files so other accounts cannot change them",
                Safety::Safe,
                steps,
            )
            .with_warning(fix_warning(group)),
        )
    }
}

fn wrong_owner_finding(group: &[&Fault]) -> Finding {
    let worst = worst(group);
    let points = worst.points;
    let lines: Vec<String> = group.iter().map(|f| describe_wrong_owner(f)).collect();
    let commands: Vec<String> = group
        .iter()
        .map(|f| format!("sudo chown root {}", f.evidence.path.display()))
        .collect();
    let title = if group.len() == 1 {
        "A file that decides who is root is not owned by root".to_string()
    } else {
        format!(
            "{} files that decide who is root are not owned by root",
            group.len()
        )
    };
    let mut explanation = format!(
        "A file's owner can rewrite it whatever the mode says, so a system file owned by an ordinary account hands that account the decision the file carries: new password hashes, new accounts, or new sudo rules. Hand each file back to root with {} (the group is left as it is, which keeps the designed shadow group read working). The clinic does not change file ownership itself, so this stays a hand repair:\n{}",
        commands.join(", "),
        lines.join("\n")
    );
    if group.iter().any(|f| f.evidence.is_symlink) {
        explanation.push_str(SYMLINK_SENTENCE);
    }
    let reason = format!(
        "{} is owned by user id {} instead of root",
        worst.evidence.path.display(),
        worst.evidence.uid
    );
    Finding::new(
        "system-files-wrong-owner",
        "system-files",
        Family::Hygiene,
        title,
        explanation,
        severity_for(points),
    )
    .with_deduction(Deduction::new(ScoreCategory::Hygiene, points, reason))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::{Config, DistroInfo};
    use std::os::unix::fs::PermissionsExt;

    fn ev(kind: Kind, mode: u32, uid: u32, gid: u32, group_name: Option<&str>) -> Evidence {
        Evidence {
            path: PathBuf::from(match kind {
                Kind::Secret => "/etc/shadow",
                Kind::PublicList => "/etc/passwd",
                Kind::Sudoers => "/etc/sudoers",
                Kind::SudoersDir => "/etc/sudoers.d",
            }),
            kind,
            mode,
            uid,
            gid,
            group_name: group_name.map(|s| s.to_string()),
            is_symlink: false,
            is_dir: kind == Kind::SudoersDir,
        }
    }

    fn ctx_for(home: &Path) -> CheckContext {
        CheckContext {
            home: home.to_path_buf(),
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: clinic_core::sys::now_unix(),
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
    fn designed_states_stay_quiet() {
        // The shapes the system ships on purpose.
        assert!(classify(&ev(Kind::Secret, 0o640, 0, 42, Some("shadow"))).is_empty());
        assert!(classify(&ev(Kind::Secret, 0o600, 0, 0, Some("root"))).is_empty());
        assert!(classify(&ev(Kind::Secret, 0o640, 0, 0, Some("root"))).is_empty());
        assert!(classify(&ev(Kind::Secret, 0o000, 0, 0, Some("root"))).is_empty());
        assert!(classify(&ev(Kind::PublicList, 0o644, 0, 0, Some("root"))).is_empty());
        assert!(classify(&ev(Kind::Sudoers, 0o440, 0, 0, Some("root"))).is_empty());
        assert!(classify(&ev(Kind::SudoersDir, 0o755, 0, 0, Some("root"))).is_empty());
        // Group read by an unnamed group proves nothing.
        assert!(classify(&ev(Kind::Secret, 0o640, 0, 42, None)).is_empty());
    }

    #[test]
    fn secrets_readable_scores_by_who_can_copy_the_hashes() {
        assert_eq!(
            classify(&ev(Kind::Secret, 0o644, 0, 0, Some("root"))),
            vec![(FaultKind::SecretsReadable, 8.0)]
        );
        assert_eq!(
            classify(&ev(Kind::Secret, 0o640, 0, 100, Some("users"))),
            vec![(FaultKind::SecretsReadable, 3.0)]
        );
        // Other read outranks group read on the same file.
        assert_eq!(
            classify(&ev(Kind::Secret, 0o644, 0, 100, Some("users"))),
            vec![(FaultKind::SecretsReadable, 8.0)]
        );
    }

    #[test]
    fn writable_scores_by_file_and_who_can_write() {
        assert_eq!(
            classify(&ev(Kind::Secret, 0o602, 0, 0, Some("root"))),
            vec![(FaultKind::Writable, 8.0)]
        );
        assert_eq!(
            classify(&ev(Kind::Secret, 0o620, 0, 0, Some("root"))),
            vec![(FaultKind::Writable, 6.0)]
        );
        assert_eq!(
            classify(&ev(Kind::Sudoers, 0o442, 0, 0, Some("root"))),
            vec![(FaultKind::Writable, 8.0)]
        );
        assert_eq!(
            classify(&ev(Kind::Sudoers, 0o660, 0, 0, Some("root"))),
            vec![(FaultKind::Writable, 6.0)]
        );
        assert_eq!(
            classify(&ev(Kind::SudoersDir, 0o777, 0, 0, Some("root"))),
            vec![(FaultKind::Writable, 8.0)]
        );
        assert_eq!(
            classify(&ev(Kind::PublicList, 0o666, 0, 0, Some("root"))),
            vec![(FaultKind::Writable, 6.0)]
        );
        assert_eq!(
            classify(&ev(Kind::PublicList, 0o664, 0, 0, Some("root"))),
            vec![(FaultKind::Writable, 3.0)]
        );
        // Group write by the root group still scores.
        assert_eq!(
            classify(&ev(Kind::PublicList, 0o664, 0, 0, Some("root")))[0].1,
            3.0
        );
    }

    #[test]
    fn wrong_owner_scores_and_stays_report_only() {
        assert_eq!(
            classify(&ev(Kind::Secret, 0o600, 1000, 0, Some("root"))),
            vec![(FaultKind::WrongOwner, 5.0)]
        );
        assert_eq!(
            classify(&ev(Kind::Sudoers, 0o440, 1000, 0, Some("root"))),
            vec![(FaultKind::WrongOwner, 5.0)]
        );
        assert_eq!(
            classify(&ev(Kind::PublicList, 0o644, 1000, 0, Some("root"))),
            vec![(FaultKind::WrongOwner, 3.0)]
        );

        let tmp = tempfile::tempdir().unwrap();
        let evidence = vec![ev(Kind::Secret, 0o600, 1000, 0, Some("root"))];
        let findings = build_findings(&ctx_for(tmp.path()), &evidence);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "system-files-wrong-owner");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].deduction.as_ref().unwrap().points, 5.0);
        assert!(findings[0].fix.is_none(), "ownership stays a hand repair");
        assert!(findings[0]
            .explanation
            .contains("sudo chown root /etc/shadow"));
        assert!(findings[0]
            .deduction
            .as_ref()
            .unwrap()
            .reason
            .contains("/etc/shadow"));
    }

    #[test]
    fn one_file_with_three_faults_groups_into_three_findings() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence = vec![ev(Kind::Secret, 0o666, 1000, 100, Some("users"))];
        let findings = build_findings(&ctx_for(tmp.path()), &evidence);
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "system-files-secrets-readable",
                "system-files-writable",
                "system-files-wrong-owner"
            ]
        );
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].deduction.as_ref().unwrap().points, 8.0);
        assert_eq!(findings[1].severity, Severity::Critical);
        assert_eq!(findings[2].severity, Severity::High);
    }

    #[test]
    fn group_deduction_is_the_worst_file_and_names_it() {
        let tmp = tempfile::tempdir().unwrap();
        let mut shadow = ev(Kind::Secret, 0o640, 0, 100, Some("users"));
        shadow.path = PathBuf::from("/etc/shadow");
        let mut gshadow = ev(Kind::Secret, 0o644, 0, 0, Some("root"));
        gshadow.path = PathBuf::from("/etc/gshadow");
        let findings = build_findings(&ctx_for(tmp.path()), &[shadow, gshadow]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        let deduction = findings[0].deduction.as_ref().unwrap();
        assert_eq!(deduction.points, 8.0);
        assert!(
            deduction.reason.contains("/etc/gshadow"),
            "{}",
            deduction.reason
        );
        assert!(findings[0].explanation.contains("/etc/shadow"));
        assert!(findings[0].explanation.contains("/etc/gshadow"));
    }

    #[test]
    fn tightened_modes_only_remove_the_right_bits() {
        // Secrets: other bits and group write go; designed
        // group read stays, other group read goes.
        assert_eq!(
            tightened_mode(&ev(Kind::Secret, 0o666, 0, 100, Some("users"))),
            0o600
        );
        assert_eq!(
            tightened_mode(&ev(Kind::Secret, 0o644, 0, 42, Some("shadow"))),
            0o640
        );
        assert_eq!(
            tightened_mode(&ev(Kind::Secret, 0o644, 0, 0, Some("root"))),
            0o640
        );
        assert_eq!(
            tightened_mode(&ev(Kind::Secret, 0o660, 0, 100, Some("users"))),
            0o600
        );
        // Public lists: only the write bits go, world read
        // is by design.
        assert_eq!(
            tightened_mode(&ev(Kind::PublicList, 0o666, 0, 0, Some("root"))),
            0o644
        );
        // Sudoers: group read stays, group write and every
        // other bit go. The owner's own write bit is the
        // owner's business and masking leaves it alone.
        assert_eq!(
            tightened_mode(&ev(Kind::Sudoers, 0o667, 0, 0, Some("root"))),
            0o640
        );
        assert_eq!(
            tightened_mode(&ev(Kind::Sudoers, 0o467, 0, 0, Some("root"))),
            0o440
        );
        assert_eq!(
            tightened_mode(&ev(Kind::SudoersDir, 0o777, 0, 0, Some("root"))),
            0o755
        );
        // Masking never adds a bit, whatever the start.
        for mode in [0o000, 0o400, 0o777, 0o7777, 0o123] {
            for kind in [
                Kind::Secret,
                Kind::PublicList,
                Kind::Sudoers,
                Kind::SudoersDir,
            ] {
                let want = tightened_mode(&ev(kind, mode, 0, 100, Some("users")));
                assert_eq!(want & !mode, 0, "kind {:?} mode {:o}", kind, mode);
            }
        }
    }

    #[test]
    fn fix_steps_use_the_sudo_route_and_name_the_files() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence = vec![ev(Kind::Secret, 0o644, 0, 0, Some("root"))];
        let findings = build_findings(&ctx_for(tmp.path()), &evidence);
        assert_eq!(findings.len(), 1);
        let fix = findings[0].fix.as_ref().expect("fix offered");
        assert_eq!(fix.safety, Safety::Safe);
        assert_eq!(fix.steps.len(), 1);
        match &fix.steps[0] {
            FixStep::Chmod { mode, sudo, .. } => {
                assert_eq!(*mode, 0o640);
                assert!(sudo);
            }
            other => panic!("expected chmod step, got {:?}", other),
        }
        assert!(fix.steps[0].preview()[0].starts_with("sudo chmod 640"));
        assert!(fix.warning.as_ref().unwrap().contains("/etc/shadow"));
    }

    #[test]
    fn sudoers_dir_fault_is_report_only_with_the_exact_command() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence = vec![ev(Kind::SudoersDir, 0o777, 0, 0, Some("root"))];
        let findings = build_findings(&ctx_for(tmp.path()), &evidence);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "system-files-writable");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert!(findings[0].fix.is_none(), "folders stay a hand repair");
        assert!(findings[0]
            .explanation
            .contains("sudo chmod 755 /etc/sudoers.d"));
    }

    #[test]
    fn protected_files_are_listed_but_left_out_of_the_fix() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_for(tmp.path());
        ctx.config.protected_paths = vec![PathBuf::from("/etc")];
        let evidence = vec![ev(Kind::Secret, 0o644, 0, 0, Some("root"))];
        let findings = build_findings(&ctx, &evidence);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].fix.is_none());
        assert!(findings[0].explanation.contains("protected path"));
        assert!(findings[0].explanation.contains("/etc/shadow"));
    }

    // Fixture tests over a fake /etc in a tempdir.

    fn write_mode(path: &Path, mode: u32) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, b"fixture\n").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn fake_etc(root: &Path) -> PathBuf {
        let etc = root.join("etc");
        std::fs::create_dir_all(etc.join("sudoers.d")).unwrap();
        // The folder is judged too; start from its designed
        // mode, not the umask's.
        std::fs::set_permissions(
            etc.join("sudoers.d"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        // The test runner's group id is named root here so
        // group phrases and the designed-read rule read the
        // same as on a real machine.
        let gid = std::fs::metadata(&etc).unwrap().gid();
        std::fs::write(
            etc.join("group"),
            format!("root:x:0:\nrunner:x:{}:\nshadow:x:42:\nusers:x:100:\n", gid),
        )
        .unwrap();
        // /etc/group is itself a judged public list, so the
        // fixture carries its designed mode rather than
        // whatever the umask left behind.
        std::fs::set_permissions(etc.join("group"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        etc
    }

    #[test]
    fn clean_fake_etc_reports_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let etc = fake_etc(tmp.path());
        write_mode(&etc.join("shadow"), 0o640);
        write_mode(&etc.join("gshadow"), 0o640);
        write_mode(&etc.join("passwd"), 0o644);
        write_mode(&etc.join("sudoers"), 0o440);
        write_mode(&etc.join("sudoers.d/README"), 0o440);
        std::fs::set_permissions(
            etc.join("sudoers.d"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        // /etc/group itself is a judged public list; the
        // fixture file above starts life with the default
        // mode, so set the designed one.
        std::fs::set_permissions(etc.join("group"), std::fs::Permissions::from_mode(0o644))
            .unwrap();

        let check = SystemFilesCheck;
        let outcome = check.run_fixture(&ctx_for(tmp.path()), tmp.path());
        assert!(outcome.skipped.is_none(), "skip: {:?}", outcome.skipped);
        assert!(
            outcome.findings.is_empty(),
            "findings: {:?}",
            outcome.findings
        );
    }

    #[test]
    fn fake_etc_faults_report_and_fix() {
        let tmp = tempfile::tempdir().unwrap();
        let etc = fake_etc(tmp.path());
        write_mode(&etc.join("shadow"), 0o644);
        write_mode(&etc.join("passwd"), 0o666);
        write_mode(&etc.join("sudoers"), 0o660);
        std::fs::set_permissions(
            etc.join("sudoers.d"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();

        let check = SystemFilesCheck;
        let findings = findings_of(check.run_fixture(&ctx_for(tmp.path()), tmp.path()));
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["system-files-secrets-readable", "system-files-writable"]
        );
        assert_eq!(findings[0].severity, Severity::Critical);
        let writable = &findings[1];
        assert_eq!(writable.severity, Severity::Critical);
        // passwd (6), sudoers (6), and the folder (8): the
        // folder is the worst file and the reason names it.
        assert_eq!(writable.deduction.as_ref().unwrap().points, 8.0);
        assert!(writable
            .deduction
            .as_ref()
            .unwrap()
            .reason
            .contains("sudoers.d"));
        assert!(writable.explanation.contains("sudo chmod 755"));
        // The fix tightens the two files and leaves the
        // folder to the hand command.
        let fix = writable.fix.as_ref().expect("fix offered");
        assert_eq!(fix.steps.len(), 2);
        for step in &fix.steps {
            match step {
                FixStep::Chmod { sudo, .. } => assert!(sudo),
                other => panic!("expected chmod step, got {:?}", other),
            }
        }
    }

    #[test]
    fn sudoers_d_names_follow_sudos_own_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let etc = fake_etc(tmp.path());
        write_mode(&etc.join("sudoers"), 0o440);
        // Included by sudo: judged, and writable faults.
        write_mode(&etc.join("sudoers.d/README"), 0o666);
        // Ignored by sudo (a dot, a trailing tilde): never
        // judged, however loose.
        write_mode(&etc.join("sudoers.d/local.conf"), 0o666);
        write_mode(&etc.join("sudoers.d/backup~"), 0o666);

        let check = SystemFilesCheck;
        let findings = findings_of(check.run_fixture(&ctx_for(tmp.path()), tmp.path()));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "system-files-writable");
        assert!(findings[0].explanation.contains("README"));
        assert!(!findings[0].explanation.contains("local.conf"));
        assert!(!findings[0].explanation.contains("backup~"));
        let fix = findings[0].fix.as_ref().expect("fix offered");
        assert_eq!(fix.steps.len(), 1);
    }

    #[test]
    fn sudoers_d_scan_is_capped() {
        let tmp = tempfile::tempdir().unwrap();
        let etc = fake_etc(tmp.path());
        for i in 0..(MAX_SUDOERS_D_FILES + 8) {
            write_mode(&etc.join(format!("sudoers.d/rule{:02}", i)), 0o666);
        }
        let check = SystemFilesCheck;
        let findings = findings_of(check.run_fixture(&ctx_for(tmp.path()), tmp.path()));
        assert_eq!(findings.len(), 1);
        let fix = findings[0].fix.as_ref().expect("fix offered");
        assert_eq!(fix.steps.len(), MAX_SUDOERS_D_FILES);
    }

    #[test]
    fn symlinked_shadow_reports_without_a_fix() {
        let tmp = tempfile::tempdir().unwrap();
        let etc = fake_etc(tmp.path());
        let target = tmp.path().join("elsewhere-shadow");
        write_mode(&target, 0o644);
        std::os::unix::fs::symlink(&target, etc.join("shadow")).unwrap();

        let check = SystemFilesCheck;
        let findings = findings_of(check.run_fixture(&ctx_for(tmp.path()), tmp.path()));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "system-files-secrets-readable");
        assert!(findings[0].fix.is_none(), "never chmod through a link");
        assert!(findings[0]
            .explanation
            .contains("link target is managed elsewhere"));
    }

    #[test]
    fn missing_files_skip_and_containers_skip() {
        let tmp = tempfile::tempdir().unwrap();
        let check = SystemFilesCheck;
        let outcome = check.run_with_root(&ctx_for(tmp.path()), tmp.path(), false);
        assert!(outcome
            .skipped
            .unwrap()
            .contains("none of the account and sudo files"));

        let etc = fake_etc(tmp.path());
        write_mode(&etc.join("shadow"), 0o644);
        let outcome = check.run_with_root(&ctx_for(tmp.path()), tmp.path(), true);
        assert!(outcome.skipped.unwrap().contains("container"));
    }

    #[test]
    fn missing_sudoers_is_simply_not_judged() {
        let tmp = tempfile::tempdir().unwrap();
        let etc = fake_etc(tmp.path());
        write_mode(&etc.join("shadow"), 0o600);
        write_mode(&etc.join("passwd"), 0o644);
        std::fs::set_permissions(etc.join("group"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        // No sudoers and no sudoers.d contents: a machine
        // without sudo is not a fault.
        std::fs::remove_dir(etc.join("sudoers.d")).unwrap();
        let check = SystemFilesCheck;
        let outcome = check.run_fixture(&ctx_for(tmp.path()), tmp.path());
        assert!(outcome.skipped.is_none());
        assert!(
            outcome.findings.is_empty(),
            "findings: {:?}",
            outcome.findings
        );
    }

    /// A runner that performs chmod for real, so the sudo
    /// chmod route and its undo can be proven end to end
    /// without root.
    struct ChmodRunner;

    impl clinic_core::CommandRunner for ChmodRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            sudo: bool,
        ) -> Result<clinic_core::sys::CmdOutput, clinic_core::ExecError> {
            assert_eq!(program, "chmod");
            assert!(sudo);
            let mode = u32::from_str_radix(&args[0], 8).unwrap();
            std::fs::set_permissions(&args[1], std::fs::Permissions::from_mode(mode))?;
            Ok(clinic_core::sys::CmdOutput {
                stdout: String::new(),
                stderr: String::new(),
                success: true,
            })
        }
    }

    #[test]
    fn fix_tightens_and_undo_restores_the_old_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let etc = fake_etc(tmp.path());
        let shadow = etc.join("shadow");
        write_mode(&shadow, 0o646);
        let check = SystemFilesCheck;
        let findings = findings_of(check.run_fixture(&ctx_for(tmp.path()), tmp.path()));
        let secrets = findings
            .iter()
            .find(|f| f.id == "system-files-secrets-readable")
            .expect("secrets finding");
        let plan = secrets.fix.as_ref().expect("fix offered").clone();

        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let executor =
            clinic_core::Executor::for_home(home, vec![]).with_runner(Box::new(ChmodRunner));
        executor
            .apply(&plan, "system-files-secrets-readable", 1_700_000_000)
            .unwrap();
        let mode = std::fs::metadata(&shadow).unwrap().mode() & 0o7777;
        // 0646 masked: other bits and group write removed,
        // designed group read kept.
        assert_eq!(mode, 0o640);
        executor.undo_last().unwrap();
        let mode = std::fs::metadata(&shadow).unwrap().mode() & 0o7777;
        assert_eq!(mode, 0o646, "undo restores the old mode exactly");
    }
}
