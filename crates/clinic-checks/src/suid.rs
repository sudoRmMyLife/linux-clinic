//! Privileged binaries that the wrong people can replace or reach.
//!
//! A setuid or setgid program runs with its owner's or group's
//! rights instead of the caller's. That is how `sudo` and `passwd`
//! work, and it is safe only while the program file itself is
//! beyond other people's reach. Two shapes break that:
//!
//! - A privileged program writable by its group or by everyone:
//!   anyone who can write the file can replace the code that runs
//!   with the owner's rights.
//! - A privileged program in a folder its owner does not control
//!   as a system location (the home folder, the shared temp
//!   folders): the folder's owner can rename the file away and put
//!   a different program in its place, so the privilege bit is
//!   only as strong as the folder.
//!
//! Ordinary system binaries stay quiet: a root-owned setuid
//! program in a package-managed folder that only root can write
//! is the designed state, whatever its name. A setuid program
//! owned by the user running the clinic grants that user nothing
//! extra and also stays quiet. Only provable faults score.

use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Safety,
    ScoreCategory, Severity,
};

/// Most faulting files listed and fixed per finding. More faults
/// than this still report, with the full count stated, and a
/// rescan after the fix finds the rest.
const MAX_LISTED: usize = 32;

/// Entry budget for one scan root, so a huge home folder or a
/// deep /usr/lib tree cannot stall the checkup.
const MAX_ENTRIES_PER_ROOT: usize = 60_000;

pub struct SuidBinariesCheck;

/// Where a scanned file lives. The same mode means different
/// things in a package-managed folder and in a folder the user
/// can rearrange.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Location {
    /// Package-managed program folders (/usr/bin and friends).
    System,
    /// The user's own home folder.
    Home,
    /// Shared temp folders (/tmp, /var/tmp, /dev/shm).
    SharedTemp,
}

/// One privileged file with a provable fault.
struct Fault {
    path: PathBuf,
    mode: u32,
    uid: u32,
    gid: u32,
    location: Location,
    kind: FaultKind,
    /// Hygiene points this file alone would cost.
    points: f32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FaultKind {
    /// Group or others can write the file, so they can replace
    /// code that runs with the owner's or group's rights.
    Writable,
    /// The file grants someone else's rights from a folder that
    /// is not a system location.
    UserDir,
}

/// The identity the clinic runs as, for deciding whose privilege
/// a setuid bit grants. Either part may be unreadable on odd
/// systems; classification then falls back to what stays provable
/// without it (root-owned files, and writability).
struct Identity {
    uid: Option<u32>,
    gids: Option<HashSet<u32>>,
}

impl Check for SuidBinariesCheck {
    fn id(&self) -> &'static str {
        "suid-binaries"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let roots = default_roots(&ctx.home);
        self.run_with_roots(ctx, &roots, &read_identity())
    }
}

impl SuidBinariesCheck {
    fn run_with_roots(
        &self,
        ctx: &CheckContext,
        roots: &[(PathBuf, Location, usize)],
        identity: &Identity,
    ) -> CheckOutcome {
        let mut faults: Vec<Fault> = Vec::new();
        let mut seen_roots: HashSet<PathBuf> = HashSet::new();
        // Roots can overlap (a home folder under /tmp, a bind
        // mount): a faulting file found twice must still report
        // and fix once.
        let mut seen_files: HashSet<PathBuf> = HashSet::new();
        for (root, location, max_depth) in roots {
            // Merged-usr systems link /bin to /usr/bin and the
            // like; scanning both would count every file twice.
            let key = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
            if !seen_roots.insert(key) {
                continue;
            }
            let mut scan = Scan {
                location: *location,
                max_depth: *max_depth,
                budget: MAX_ENTRIES_PER_ROOT,
                identity,
                seen_files: &mut seen_files,
                faults: &mut faults,
            };
            scan_dir(root, 0, &mut scan);
        }
        if faults.is_empty() {
            return CheckOutcome::clean();
        }
        faults.sort_by(|a, b| a.path.cmp(&b.path));

        let mut findings = Vec::new();
        let writable: Vec<&Fault> = faults
            .iter()
            .filter(|f| f.kind == FaultKind::Writable)
            .collect();
        if !writable.is_empty() {
            findings.push(writable_finding(ctx, &writable, identity));
        }
        let user_dir: Vec<&Fault> = faults
            .iter()
            .filter(|f| f.kind == FaultKind::UserDir)
            .collect();
        if !user_dir.is_empty() {
            findings.push(user_dir_finding(ctx, &user_dir, identity));
        }
        CheckOutcome::findings(findings)
    }
}

fn default_roots(home: &Path) -> Vec<(PathBuf, Location, usize)> {
    let mut roots: Vec<(PathBuf, Location, usize)> = [
        ("/usr/bin", 2),
        ("/usr/sbin", 2),
        ("/bin", 2),
        ("/sbin", 2),
        ("/usr/local", 3),
        ("/usr/libexec", 3),
        ("/usr/lib", 3),
        ("/opt", 4),
    ]
    .into_iter()
    .map(|(p, d)| (PathBuf::from(p), Location::System, d))
    .collect();
    roots.push((home.to_path_buf(), Location::Home, 6));
    for temp in ["/tmp", "/var/tmp", "/dev/shm"] {
        roots.push((PathBuf::from(temp), Location::SharedTemp, 3));
    }
    roots
}

/// Mutable state for one root scan.
struct Scan<'a> {
    location: Location,
    max_depth: usize,
    budget: usize,
    identity: &'a Identity,
    seen_files: &'a mut HashSet<PathBuf>,
    faults: &'a mut Vec<Fault>,
}

fn scan_dir(dir: &Path, depth: usize, scan: &mut Scan) {
    if depth > scan.max_depth || scan.budget == 0 {
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        if scan.budget == 0 {
            return;
        }
        scan.budget -= 1;
        let path = entry.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            scan_dir(&path, depth + 1, scan);
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let mode = meta.mode() & 0o7777;
        if let Some((kind, points)) =
            classify(mode, meta.uid(), meta.gid(), scan.location, scan.identity)
        {
            let key = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if !scan.seen_files.insert(key) {
                continue;
            }
            scan.faults.push(Fault {
                path,
                mode,
                uid: meta.uid(),
                gid: meta.gid(),
                location: scan.location,
                kind,
                points,
            });
        }
    }
}

/// Decide whether one file's mode is a provable fault. Returns
/// the fault kind and the hygiene points the file alone costs.
fn classify(
    mode: u32,
    uid: u32,
    gid: u32,
    location: Location,
    identity: &Identity,
) -> Option<(FaultKind, f32)> {
    let setuid = mode & 0o4000 != 0;
    let setgid = mode & 0o2000 != 0;
    if !setuid && !setgid {
        return None;
    }
    // A privileged file nobody can execute grants nothing.
    if mode & 0o111 == 0 {
        return None;
    }
    let grants_foreign = (setuid && uid != 0 && identity.uid.is_some_and(|me| uid != me))
        || (setuid && uid == 0 && identity.uid != Some(0))
        || (setgid && gid == 0 && !identity.gids.as_ref().is_some_and(|g| g.contains(&0)))
        || (setgid && identity.gids.as_ref().is_some_and(|g| !g.contains(&gid)));
    if location != Location::System && grants_foreign {
        // Root-owned in a user-controlled folder is the sharpest
        // shape: the folder owner can swap the program and gain
        // root. Other foreign owners still grant their rights.
        let points = if setuid && uid == 0 { 5.0 } else { 3.0 };
        return Some((FaultKind::UserDir, points));
    }
    let other_writable = mode & 0o002 != 0;
    let group_writable = mode & 0o020 != 0;
    if !other_writable && !group_writable {
        return None;
    }
    let points = if setuid && uid == 0 {
        if other_writable {
            8.0
        } else {
            6.0
        }
    } else if setuid {
        if other_writable {
            5.0
        } else {
            4.0
        }
    } else if other_writable {
        5.0
    } else {
        3.0
    };
    Some((FaultKind::Writable, points))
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

fn describe(f: &Fault) -> String {
    let privilege = match (f.mode & 0o4000 != 0, f.mode & 0o2000 != 0) {
        (true, true) => "runs with its owner's and group's rights",
        (true, false) => "runs with its owner's rights",
        _ => "runs with its group's rights",
    };
    format!(
        "{} (mode {:o}, owner uid {}, group gid {}) {}",
        f.path.display(),
        f.mode,
        f.uid,
        f.gid,
        privilege
    )
}

fn writable_finding(ctx: &CheckContext, faults: &[&Fault], identity: &Identity) -> Finding {
    let listed: Vec<&&Fault> = faults.iter().take(MAX_LISTED).collect();
    let points = faults.iter().map(|f| f.points).fold(0.0_f32, f32::max);
    let mut lines: Vec<String> = listed.iter().map(|f| describe(f)).collect();
    if faults.len() > listed.len() {
        lines.push(format!(
            "and {} more beyond the first {} listed",
            faults.len() - listed.len(),
            listed.len()
        ));
    }
    let steps: Vec<FixStep> = listed
        .iter()
        .filter(|f| !ctx.config.is_protected(&f.path))
        .map(|f| {
            let want = f.mode & !0o022;
            FixStep::Chmod {
                path: f.path.clone(),
                mode: want,
                sudo: f.location != Location::Home || identity.uid != Some(f.uid),
                description: format!("chmod {:o} {}", want, f.path.display()),
            }
        })
        .collect();
    let any_protected = listed.iter().any(|f| ctx.config.is_protected(&f.path));
    let title = if faults.len() == 1 {
        "1 privileged program can be replaced by other users".to_string()
    } else {
        format!(
            "{} privileged programs can be replaced by other users",
            faults.len()
        )
    };
    let mut explanation = format!(
        "Some programs run with their owner's or group's rights instead of \
         the caller's; that is how sudo and passwd do their work. It stays \
         safe only while nobody else can change the program file. These \
         files are writable by their group or by everyone, so anyone who \
         can write one can replace the code that runs with those rights:\n{}",
        lines.join("\n")
    );
    if any_protected {
        explanation.push_str(
            "\nFiles under a protected path from your config are listed but \
             left out of the fix; tighten those by hand with the chmod \
             shown in the preview style above.",
        );
    }
    let finding = Finding::new(
        "suid-writable",
        "suid-binaries",
        Family::Hygiene,
        title,
        explanation,
        severity_for(points),
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        points,
        format!(
            "{} privileged program(s) writable by group or others",
            faults.len()
        ),
    ));
    if steps.is_empty() {
        finding
    } else {
        finding.with_fix(FixPlan::new(
            "Remove group and other write access from the privileged programs",
            Safety::Safe,
            steps,
        ))
    }
}

fn user_dir_finding(ctx: &CheckContext, faults: &[&Fault], identity: &Identity) -> Finding {
    let listed: Vec<&&Fault> = faults.iter().take(MAX_LISTED).collect();
    let points = faults.iter().map(|f| f.points).fold(0.0_f32, f32::max);
    let mut lines: Vec<String> = listed.iter().map(|f| describe(f)).collect();
    if faults.len() > listed.len() {
        lines.push(format!(
            "and {} more beyond the first {} listed",
            faults.len() - listed.len(),
            listed.len()
        ));
    }
    let steps: Vec<FixStep> = listed
        .iter()
        .filter(|f| !ctx.config.is_protected(&f.path))
        .map(|f| {
            let want = f.mode & !0o6000;
            FixStep::Chmod {
                path: f.path.clone(),
                mode: want,
                // A plain chmod can only change files the caller
                // owns inside the home folder; everything else
                // takes the tightening sudo route.
                sudo: f.location != Location::Home || identity.uid != Some(f.uid),
                description: format!("chmod {:o} {}", want, f.path.display()),
            }
        })
        .collect();
    let any_protected = listed.iter().any(|f| ctx.config.is_protected(&f.path));
    let title = if faults.len() == 1 {
        "1 privileged program sits in a folder you control".to_string()
    } else {
        format!(
            "{} privileged programs sit in folders you control",
            faults.len()
        )
    };
    let mut explanation = format!(
        "These programs run with another account's or group's rights, but \
         they live in your home folder or a shared temp folder instead of \
         a system program folder. Whoever controls the folder can rename \
         the file away and put a different program in its place, so the \
         extra rights end up attached to code the folder owner chose. A \
         root-owned program here is the sharpest case: swapping it is a \
         road to root. Programs your package manager installed do not \
         live in these folders:\n{}",
        lines.join("\n")
    );
    if any_protected {
        explanation.push_str(
            "\nFiles under a protected path from your config are listed but \
             left out of the fix.",
        );
    }
    let finding = Finding::new(
        "suid-user-dirs",
        "suid-binaries",
        Family::Hygiene,
        title,
        explanation,
        severity_for(points),
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        points,
        format!(
            "{} privileged program(s) in home or temp folders",
            faults.len()
        ),
    ));
    if steps.is_empty() {
        finding
    } else {
        finding.with_fix(
            FixPlan::new(
                "Remove the owner and group rights bits from these programs",
                Safety::Confirm,
                steps,
            )
            .with_warning(
                "After this fix each program runs with the caller's own \
                 rights instead of its owner's or group's. If something \
                 on this machine depends on the extra rights, it will \
                 stop working until the bits are restored; undo restores \
                 the old mode exactly.",
            ),
        )
    }
}

fn read_identity() -> Identity {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut uid = None;
    let mut gids = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        }
        if let Some(rest) = line.strip_prefix("Groups:") {
            gids = Some(
                rest.split_whitespace()
                    .filter_map(|v| v.parse().ok())
                    .collect::<HashSet<u32>>(),
            );
        }
    }
    Identity { uid, gids }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::{Config, DistroInfo};
    use std::os::unix::fs::PermissionsExt;

    fn identity(uid: u32, gids: &[u32]) -> Identity {
        Identity {
            uid: Some(uid),
            gids: Some(gids.iter().copied().collect()),
        }
    }

    #[test]
    fn ordinary_system_binaries_stay_quiet() {
        let me = identity(1000, &[1000]);
        // sudo and passwd as the package manager ships them.
        assert_eq!(classify(0o4755, 0, 0, Location::System, &me), None);
        // SGID tty helpers such as wall.
        assert_eq!(classify(0o2755, 0, 5, Location::System, &me), None);
        // No privilege bits at all.
        assert_eq!(classify(0o0755, 0, 0, Location::System, &me), None);
        // Privilege bits without any execute bit grant nothing.
        assert_eq!(classify(0o4644, 0, 0, Location::System, &me), None);
    }

    #[test]
    fn writable_privileged_binaries_score_by_who_can_replace_them() {
        let me = identity(1000, &[1000]);
        assert_eq!(
            classify(0o4757, 0, 0, Location::System, &me),
            Some((FaultKind::Writable, 8.0))
        );
        assert_eq!(
            classify(0o4775, 0, 0, Location::System, &me),
            Some((FaultKind::Writable, 6.0))
        );
        assert_eq!(
            classify(0o4757, 1001, 1001, Location::System, &me),
            Some((FaultKind::Writable, 5.0))
        );
        assert_eq!(
            classify(0o2757, 0, 5, Location::System, &me),
            Some((FaultKind::Writable, 5.0))
        );
        assert_eq!(
            classify(0o2775, 0, 5, Location::System, &me),
            Some((FaultKind::Writable, 3.0))
        );
    }

    #[test]
    fn foreign_privilege_in_user_folders_scores_and_own_privilege_does_not() {
        let me = identity(1000, &[1000, 27]);
        assert_eq!(
            classify(0o4755, 0, 0, Location::Home, &me),
            Some((FaultKind::UserDir, 5.0))
        );
        assert_eq!(
            classify(0o4755, 1001, 1001, Location::SharedTemp, &me),
            Some((FaultKind::UserDir, 3.0))
        );
        assert_eq!(
            classify(0o2755, 1000, 0, Location::Home, &me),
            Some((FaultKind::UserDir, 3.0))
        );
        // Setuid to myself grants me nothing extra.
        assert_eq!(classify(0o4755, 1000, 1000, Location::Home, &me), None);
        // Setgid to a group I already belong to grants nothing extra.
        assert_eq!(classify(0o2755, 1000, 27, Location::Home, &me), None);
        // The same root setuid file in a system folder is normal.
        assert_eq!(classify(0o4755, 0, 0, Location::System, &me), None);
    }

    #[test]
    fn user_dir_fault_wins_over_writable_so_one_fix_resolves_both() {
        let me = identity(1000, &[1000]);
        assert_eq!(
            classify(0o4757, 0, 0, Location::Home, &me),
            Some((FaultKind::UserDir, 5.0))
        );
    }

    #[test]
    fn unreadable_identity_still_proves_root_and_writability_faults() {
        let unknown = Identity {
            uid: None,
            gids: None,
        };
        assert_eq!(
            classify(0o4755, 0, 0, Location::Home, &unknown),
            Some((FaultKind::UserDir, 5.0))
        );
        assert_eq!(
            classify(0o4757, 0, 0, Location::System, &unknown),
            Some((FaultKind::Writable, 8.0))
        );
        // A non-root owner cannot be judged foreign without the
        // caller's uid, so it stays quiet rather than guessing.
        assert_eq!(classify(0o4755, 1001, 1001, Location::Home, &unknown), None);
    }

    fn ctx_for(home: &Path) -> CheckContext {
        CheckContext {
            home: home.to_path_buf(),
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: clinic_core::sys::now_unix(),
        }
    }

    fn write_mode(path: &Path, mode: u32) {
        std::fs::write(path, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn home_scan_flags_writable_own_setuid_and_skips_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_path_buf();
        let me = read_identity();
        let my_uid = me.uid.expect("test runner has a uid");
        // Setuid to myself but writable by everyone: others can
        // replace code that runs as me.
        write_mode(&home.join("helper"), 0o4757);
        // Setuid to myself, tight: quiet.
        write_mode(&home.join("tight"), 0o4755);
        // A symlink to the writable file is never followed.
        std::os::unix::fs::symlink(home.join("helper"), home.join("link")).unwrap();

        let check = SuidBinariesCheck;
        let roots = vec![(home.clone(), Location::Home, 6)];
        let outcome = check.run_with_roots(&ctx_for(&home), &roots, &me);
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.id, "suid-writable");
        // The same file is Critical when the test runner is
        // root (everyone can replace a root program) and High
        // otherwise (everyone can replace a program that runs
        // as the runner).
        let want_severity = if my_uid == 0 {
            Severity::Critical
        } else {
            Severity::High
        };
        assert_eq!(finding.severity, want_severity);
        let fix = finding.fix.as_ref().expect("fix offered");
        assert_eq!(fix.safety, Safety::Safe);
        assert_eq!(fix.steps.len(), 1);
        match &fix.steps[0] {
            FixStep::Chmod { mode, sudo, .. } => {
                // Write bits for group and others removed, the
                // setuid bit and owner rights kept.
                assert_eq!(*mode, 0o4755);
                assert!(!sudo);
            }
            other => panic!("expected chmod step, got {:?}", other),
        }
        let _ = my_uid;
    }

    #[test]
    fn overlapping_roots_report_a_file_once() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        write_mode(&home.join("helper"), 0o4757);
        let check = SuidBinariesCheck;
        // A home folder nested inside a temp root, the shape a
        // home under /tmp produces: two different roots reach
        // the same file.
        let roots = vec![
            (tmp.path().to_path_buf(), Location::SharedTemp, 3),
            (home.clone(), Location::Home, 6),
        ];
        let outcome = check.run_with_roots(&ctx_for(&home), &roots, &read_identity());
        assert_eq!(outcome.findings.len(), 1);
        let fix = outcome.findings[0].fix.as_ref().expect("fix offered");
        assert_eq!(fix.steps.len(), 1);
    }

    #[test]
    fn clean_home_reports_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_path_buf();
        write_mode(&home.join("plain"), 0o0755);
        let check = SuidBinariesCheck;
        let roots = vec![(home.clone(), Location::Home, 6)];
        let outcome = check.run_with_roots(&ctx_for(&home), &roots, &read_identity());
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.is_none());
    }

    #[test]
    fn system_scan_fix_uses_the_sudo_route() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        write_mode(&dir.join("tool"), 0o2777);
        let check = SuidBinariesCheck;
        let roots = vec![(dir.clone(), Location::System, 2)];
        let outcome = check.run_with_roots(&ctx_for(&dir), &roots, &read_identity());
        assert_eq!(outcome.findings.len(), 1);
        let fix = outcome.findings[0].fix.as_ref().expect("fix offered");
        match &fix.steps[0] {
            FixStep::Chmod { mode, sudo, .. } => {
                assert_eq!(*mode, 0o2755);
                assert!(sudo);
            }
            other => panic!("expected chmod step, got {:?}", other),
        }
    }
}
