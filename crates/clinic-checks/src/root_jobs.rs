//! The files root runs on its own: who can change them?
//!
//! A Linux machine runs work nobody typed: systemd starts
//! services from unit files, cron runs scheduled jobs from
//! its tables and script folders, and anacron runs the
//! missed ones. Most of that work runs as root. The timers
//! check scores schedules that will never fire and the jobs
//! tool explains what runs when, but nothing scored the
//! permissions on the definition files themselves. A system
//! unit file writable by everyone lets any local account
//! rewrite what root starts at boot, and a writable cron
//! script is root code on a timer, so a machine with either
//! fault scored clean until now.
//!
//! Only provable faults score, judged by stat alone with
//! contents never read. The judged files are the ones the
//! system itself loads: unit files and drop-in overrides in
//! the system unit folders, the system crontab, the cron.d
//! tables, executable scripts in the periodic cron folders,
//! and the anacron table. The folders holding them are
//! judged too, because a writable folder lets someone add a
//! new unit or script root will run. Designed states stay
//! quiet: unit files at 644 owned by root, folders at 755,
//! and cron scripts at 755 are the shapes the system ships.
//! Symbolic links are never followed: enablement links in
//! .wants folders and masked units (links to /dev/null)
//! carry no permissions of their own, and the real file is
//! judged where it lives. Names the loaders skip are not
//! judged: cron.d and periodic folders ignore names with a
//! dot or a trailing tilde, and a periodic script without
//! an execute bit never runs. Merged-usr aliases (a /lib
//! folder that is the /usr/lib folder) are scanned once.
//! User units and user crontabs are out of scope: they run
//! as their owner, not as root. In a container the image
//! owns these files, so the check skips there.
//!
//! Repairs are tightening sudo chmods computed by masking
//! the current mode so the group and other write bits are
//! removed and nothing else changes, with undo restoring
//! the old mode exactly. Two shapes stay report only: a
//! file or folder owned by someone other than root (the
//! owner can rewrite or refill it whatever the mode says,
//! and the clinic has no ownership-changing route), and
//! folders (the sudo chmod route covers regular files
//! only). Scans are bounded and findings list at most 32
//! files, with the full count stated.

use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use clinic_core::firewall::in_container;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Safety,
    ScoreCategory, Severity,
};

/// Most files one finding lists and fixes. A folder with
/// more faults than this is a configuration smell of its
/// own; the cap keeps the report readable and a rescan
/// after a fix finds the rest.
const MAX_LISTED: usize = 32;

/// Most files judged in one run across every folder. The
/// package unit folder alone carries a few hundred files;
/// the cap only bites on a machine with thousands of unit
/// or cron files, and keeps the checkup fast there.
const MAX_JUDGED: usize = 1024;

pub struct RootJobsCheck;

/// What a judged path is. The wording differs (a service
/// definition against a scheduled script), the fault math
/// does not.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// A systemd system unit file or drop-in override.
    UnitFile,
    /// A folder systemd loads system units or drop-ins from.
    UnitDir,
    /// A cron table the system cron reads (the system
    /// crontab, a cron.d file, the anacron table).
    CronTable,
    /// An executable script in a periodic cron folder.
    CronScript,
    /// A folder cron reads tables or scripts from.
    CronDir,
}

impl Kind {
    fn is_dir(self) -> bool {
        matches!(self, Kind::UnitDir | Kind::CronDir)
    }
}

/// Stat evidence for one judged path. Contents are never
/// read; /etc/group is read only to name a file's group.
#[derive(Clone, Debug)]
struct Evidence {
    path: PathBuf,
    kind: Kind,
    mode: u32,
    uid: u32,
    gid: u32,
    group_name: Option<String>,
}

struct Fault<'a> {
    evidence: &'a Evidence,
    kind: FaultKind,
    points: f32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FaultKind {
    /// A file or folder other accounts can write.
    Writable,
    /// A file or folder not owned by root.
    WrongOwner,
}

impl Check for RootJobsCheck {
    fn id(&self) -> &'static str {
        "root-jobs"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        self.run_with_root(ctx, Path::new("/"), in_container())
    }
}

impl RootJobsCheck {
    fn run_with_root(&self, ctx: &CheckContext, root: &Path, container: bool) -> CheckOutcome {
        if container {
            return CheckOutcome::skipped(
                "running in a container; the container image owns the service and schedule files",
            );
        }
        let evidence = collect(root);
        if evidence.is_empty() {
            return CheckOutcome::skipped(
                "no system service or schedule files found on this system",
            );
        }
        let findings = build_findings(ctx, &evidence);
        if findings.is_empty() {
            CheckOutcome::clean()
        } else {
            CheckOutcome::findings(findings)
        }
    }

    /// Fixture entry for tests over a fake root. Fixture
    /// files belong to whoever runs the test suite (root on
    /// a developer machine, an unprivileged runner in CI),
    /// so ownership is normalized to root-owned with the
    /// root group before judging: the fixture tests then
    /// exercise modes, names, and fixes the same way
    /// everywhere. The wrong-owner logic itself is covered
    /// by the pure classification tests.
    #[cfg(test)]
    fn run_fixture(&self, ctx: &CheckContext, root: &Path) -> CheckOutcome {
        let mut evidence = collect(root);
        if evidence.is_empty() {
            return CheckOutcome::skipped(
                "no system service or schedule files found on this system",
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

/// Unit file suffixes systemd loads from the system unit
/// folders. A file with any other name in those folders
/// (a README, a stray backup) starts nothing and is not
/// judged.
const UNIT_SUFFIXES: [&str; 13] = [
    ".service",
    ".socket",
    ".timer",
    ".mount",
    ".automount",
    ".swap",
    ".path",
    ".slice",
    ".scope",
    ".device",
    ".target",
    ".nspawn",
    ".dnssd",
];

fn is_unit_name(name: &str) -> bool {
    UNIT_SUFFIXES.iter().any(|s| name.ends_with(s))
}

/// Names cron skips in its table and script folders: the
/// run-parts convention ignores names containing a dot and
/// editor backups ending in a tilde, so those files run
/// nothing and are not judged.
fn cron_skips(name: &str) -> bool {
    name.contains('.') || name.ends_with('~')
}

/// Gather stat evidence for every judged path under `root`,
/// in stable path order, deduplicated by canonical path so
/// merged-usr aliases report each file once.
fn collect(root: &Path) -> Vec<Evidence> {
    let group_names = read_group_names(&root.join("etc/group"));
    let mut evidence: Vec<Evidence> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    let mut push = |evidence: &mut Vec<Evidence>, path: &Path, kind: Kind| {
        if evidence.len() >= MAX_JUDGED {
            return;
        }
        let Some(ev) = evidence_for(path, kind, &group_names) else {
            return;
        };
        let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if seen.insert(key) {
            evidence.push(ev);
        }
    };

    // Systemd system unit folders, admin first, then the
    // runtime folder, then the package folders.
    for rel in [
        "etc/systemd/system",
        "run/systemd/system",
        "usr/lib/systemd/system",
        "lib/systemd/system",
        "usr/local/lib/systemd/system",
    ] {
        let dir = root.join(rel);
        push(&mut evidence, &dir, Kind::UnitDir);
        for name in sorted_names(&dir) {
            let path = dir.join(&name);
            if is_unit_name(&name) {
                push(&mut evidence, &path, Kind::UnitFile);
            } else if name.ends_with(".d") {
                // Drop-in folders (<unit>.d) hold overrides
                // that change what the unit does.
                push(&mut evidence, &path, Kind::UnitDir);
                for conf in sorted_names(&path) {
                    if conf.ends_with(".conf") {
                        push(&mut evidence, &path.join(&conf), Kind::UnitFile);
                    }
                }
            }
        }
    }

    // Cron tables root reads directly.
    push(&mut evidence, &root.join("etc/crontab"), Kind::CronTable);
    push(&mut evidence, &root.join("etc/anacrontab"), Kind::CronTable);

    let cron_d = root.join("etc/cron.d");
    push(&mut evidence, &cron_d, Kind::CronDir);
    for name in sorted_names(&cron_d) {
        if !cron_skips(&name) {
            push(&mut evidence, &cron_d.join(&name), Kind::CronTable);
        }
    }

    // Periodic script folders: only executable scripts run.
    for rel in [
        "etc/cron.hourly",
        "etc/cron.daily",
        "etc/cron.weekly",
        "etc/cron.monthly",
    ] {
        let dir = root.join(rel);
        push(&mut evidence, &dir, Kind::CronDir);
        for name in sorted_names(&dir) {
            if cron_skips(&name) {
                continue;
            }
            let path = dir.join(&name);
            let executable = std::fs::metadata(&path)
                .map(|m| m.is_file() && m.mode() & 0o111 != 0)
                .unwrap_or(false);
            if executable {
                push(&mut evidence, &path, Kind::CronScript);
            }
        }
    }

    evidence.sort_by(|a, b| a.path.cmp(&b.path));
    evidence
}

/// Entry names of a folder in sorted order. A missing or
/// unreadable folder yields none.
fn sorted_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) {
                names.push(name);
            }
        }
    }
    names.sort();
    names
}

/// Stat one judged path. Returns None when the path is
/// missing, is a symbolic link (links carry no permissions
/// of their own and the real file is judged where it
/// lives), or is not the shape its kind expects.
fn evidence_for(
    path: &Path,
    kind: Kind,
    group_names: &std::collections::HashMap<u32, String>,
) -> Option<Evidence> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    if kind.is_dir() {
        if !meta.is_dir() {
            return None;
        }
    } else if !meta.is_file() {
        return None;
    }
    Some(Evidence {
        path: path.to_path_buf(),
        kind,
        mode: meta.mode() & 0o7777,
        uid: meta.uid(),
        gid: meta.gid(),
        group_name: group_names.get(&meta.gid()).cloned(),
    })
}

/// Map group ids to names from /etc/group. An unreadable
/// file yields an empty map; group phrases then fall back
/// to the numeric id.
fn read_group_names(path: &Path) -> std::collections::HashMap<u32, String> {
    let mut names = std::collections::HashMap::new();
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

/// Decide the provable faults on one path, as (kind,
/// points) pairs. Pure over the evidence so owner logic
/// is testable without changing real ownership.
fn classify(ev: &Evidence) -> Vec<(FaultKind, f32)> {
    let mut faults = Vec::new();
    let other_write = ev.mode & 0o002 != 0;
    let group_write = ev.mode & 0o020 != 0;

    if other_write || group_write {
        // Writable by everyone: any local account rewrites
        // work root runs, or adds new work to a folder.
        // Group write by the root group still scores:
        // root-group members are not root.
        let points = if other_write { 8.0 } else { 6.0 };
        faults.push((FaultKind::Writable, points));
    }

    if ev.uid != 0 {
        // The owner can rewrite a file, or refill a folder,
        // whatever the mode says.
        faults.push((FaultKind::WrongOwner, 5.0));
    }

    faults
}

/// The tightened mode a fix applies: the current mode with
/// the group and other write bits removed, never an
/// absolute mode that could add bits back.
fn tightened_mode(ev: &Evidence) -> u32 {
    ev.mode & !0o022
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
    for kind in [FaultKind::Writable, FaultKind::WrongOwner] {
        let group: Vec<&Fault> = faults.iter().filter(|f| f.kind == kind).collect();
        if group.is_empty() {
            continue;
        }
        findings.push(match kind {
            FaultKind::Writable => writable_finding(ctx, &group),
            FaultKind::WrongOwner => wrong_owner_finding(&group),
        });
    }
    findings
}

/// The worst path in a group: highest points, first in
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

fn kind_phrase(ev: &Evidence) -> &'static str {
    match ev.kind {
        Kind::UnitFile => "a service definition",
        Kind::UnitDir => "a service folder",
        Kind::CronTable => "a schedule table",
        Kind::CronScript => "a scheduled script",
        Kind::CronDir => "a schedule folder",
    }
}

fn describe_writable(f: &Fault) -> String {
    let ev = f.evidence;
    let reach = if ev.mode & 0o002 != 0 {
        "writable by everyone".to_string()
    } else {
        format!("writable by {}", group_phrase(ev))
    };
    format!(
        "{} (mode {:o}, {}, {})",
        ev.path.display(),
        ev.mode,
        kind_phrase(ev),
        reach
    )
}

fn describe_wrong_owner(f: &Fault) -> String {
    let ev = f.evidence;
    format!(
        "{} (mode {:o}, {}, owned by user id {} instead of root)",
        ev.path.display(),
        ev.mode,
        kind_phrase(ev),
        ev.uid
    )
}

const PROTECTED_SENTENCE: &str = "\nFiles under a protected path from your config are listed but left out of the fix; tighten those by hand with the sudo chmod shown in the preview style above.";

/// The listed slice of a group: worst first, then path
/// order, capped so the report stays readable. The fix
/// covers the same slice; a rescan after fixing finds the
/// rest.
fn listed<'a>(group: &[&'a Fault]) -> Vec<&'a Fault<'a>> {
    let mut sorted: Vec<&Fault> = group.to_vec();
    sorted.sort_by(|a, b| {
        b.points
            .partial_cmp(&a.points)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.evidence.path.cmp(&b.evidence.path))
    });
    sorted.truncate(MAX_LISTED);
    sorted
}

fn more_note(total: usize) -> String {
    if total > MAX_LISTED {
        format!(
            "\n{} more paths have the same fault; they are not listed or fixed here. Fix these, then run the checkup again and the next ones will be named.",
            total - MAX_LISTED
        )
    } else {
        String::new()
    }
}

/// Fix steps for the listed files the sudo chmod route may
/// tighten: regular files, not protected. Returns the
/// steps and whether any listed file was left out only
/// because of a protected path.
fn chmod_steps(ctx: &CheckContext, group: &[&Fault]) -> (Vec<FixStep>, bool) {
    let mut steps = Vec::new();
    let mut any_protected = false;
    for f in listed(group) {
        let ev = f.evidence;
        if ev.kind.is_dir() {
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

fn writable_finding(ctx: &CheckContext, group: &[&Fault]) -> Finding {
    let worst = worst(group);
    let points = worst.points;
    let lines: Vec<String> = listed(group).iter().map(|f| describe_writable(f)).collect();
    let title = if group.len() == 1 {
        "Work root runs on its own can be changed by other accounts".to_string()
    } else {
        format!(
            "{} service and schedule files root runs can be changed by other accounts",
            group.len()
        )
    };
    let mut explanation = format!(
        "Your machine runs work nobody typed: systemd starts services from unit files, and cron runs scheduled jobs from its tables and script folders. Most of that work runs as root, the account that can do anything. These definition files and folders can be written by other accounts, so someone without administrator rights can rewrite what root starts, or drop a new unit or script into a folder and have root run it:\n{}",
        lines.join("\n")
    );
    explanation.push_str(&more_note(group.len()));
    for f in listed(group).iter().filter(|f| f.evidence.kind.is_dir()) {
        explanation.push_str(&format!(
            "\nTighten the folder {} by hand with `sudo chmod {:o} {}`: the clinic's sudo chmod route covers regular files only, so it does not change folders.",
            f.evidence.path.display(),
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
        "root-jobs-writable",
        "root-jobs",
        Family::Hygiene,
        title,
        explanation,
        severity_for(points),
    )
    .with_deduction(Deduction::new(ScoreCategory::Hygiene, points, reason));
    if steps.is_empty() {
        finding
    } else {
        let names: Vec<String> = steps
            .iter()
            .map(|s| match s {
                FixStep::Chmod { path, .. } => path.display().to_string(),
                _ => String::new(),
            })
            .collect();
        finding.with_fix(
            FixPlan::new(
                "Tighten the service and schedule files so other accounts cannot change them",
                Safety::Safe,
                steps,
            )
            .with_warning(format!(
                "This runs sudo chmod on: {}. Root keeps reading and running these files exactly as before; only other accounts lose write access. Undo restores the old permissions exactly.",
                names.join(", ")
            )),
        )
    }
}

fn wrong_owner_finding(group: &[&Fault]) -> Finding {
    let worst = worst(group);
    let points = worst.points;
    let lines: Vec<String> = listed(group)
        .iter()
        .map(|f| describe_wrong_owner(f))
        .collect();
    let commands: Vec<String> = listed(group)
        .iter()
        .map(|f| format!("sudo chown root {}", f.evidence.path.display()))
        .collect();
    let title = if group.len() == 1 {
        "Work root runs on its own is not owned by root".to_string()
    } else {
        format!(
            "{} service and schedule files root runs are not owned by root",
            group.len()
        )
    };
    let mut explanation = format!(
        "A file's owner can rewrite it whatever the mode says, and a folder's owner decides what goes inside it. These service and schedule definitions belong to ordinary accounts, so those accounts control work the system runs as root. Hand each path back to root with {} (the group is left as it is). The clinic does not change file ownership itself, so this stays a hand repair:\n{}",
        commands.join(", "),
        lines.join("\n")
    );
    explanation.push_str(&more_note(group.len()));
    let reason = format!(
        "{} is owned by user id {} instead of root",
        worst.evidence.path.display(),
        worst.evidence.uid
    );
    Finding::new(
        "root-jobs-wrong-owner",
        "root-jobs",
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
                Kind::UnitFile => "/etc/systemd/system/example.service",
                Kind::UnitDir => "/etc/systemd/system",
                Kind::CronTable => "/etc/cron.d/example",
                Kind::CronScript => "/etc/cron.daily/example",
                Kind::CronDir => "/etc/cron.d",
            }),
            kind,
            mode,
            uid,
            gid,
            group_name: group_name.map(|s| s.to_string()),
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
        assert!(classify(&ev(Kind::UnitFile, 0o644, 0, 0, Some("root"))).is_empty());
        assert!(classify(&ev(Kind::UnitDir, 0o755, 0, 0, Some("root"))).is_empty());
        assert!(classify(&ev(Kind::CronTable, 0o644, 0, 0, Some("root"))).is_empty());
        assert!(classify(&ev(Kind::CronScript, 0o755, 0, 0, Some("root"))).is_empty());
        assert!(classify(&ev(Kind::CronDir, 0o755, 0, 0, Some("root"))).is_empty());
        // Readable by everyone is fine: these definitions
        // hold no secrets, only the right to change them
        // matters.
        assert!(classify(&ev(Kind::UnitFile, 0o444, 0, 0, Some("root"))).is_empty());
    }

    #[test]
    fn writable_scores_by_who_can_rewrite_root_work() {
        assert_eq!(
            classify(&ev(Kind::UnitFile, 0o666, 0, 0, Some("root"))),
            vec![(FaultKind::Writable, 8.0)]
        );
        assert_eq!(
            classify(&ev(Kind::CronScript, 0o777, 0, 0, Some("root"))),
            vec![(FaultKind::Writable, 8.0)]
        );
        assert_eq!(
            classify(&ev(Kind::UnitDir, 0o777, 0, 0, Some("root"))),
            vec![(FaultKind::Writable, 8.0)]
        );
        assert_eq!(
            classify(&ev(Kind::UnitFile, 0o664, 0, 0, Some("root"))),
            vec![(FaultKind::Writable, 6.0)]
        );
        assert_eq!(
            classify(&ev(Kind::CronTable, 0o620, 0, 100, Some("users"))),
            vec![(FaultKind::Writable, 6.0)]
        );
    }

    #[test]
    fn wrong_owner_scores_and_stays_report_only() {
        assert_eq!(
            classify(&ev(Kind::UnitFile, 0o644, 1000, 0, Some("root"))),
            vec![(FaultKind::WrongOwner, 5.0)]
        );
        assert_eq!(
            classify(&ev(Kind::CronDir, 0o755, 1000, 0, Some("root"))),
            vec![(FaultKind::WrongOwner, 5.0)]
        );

        let tmp = tempfile::tempdir().unwrap();
        let evidence = vec![ev(Kind::UnitFile, 0o644, 1000, 0, Some("root"))];
        let findings = build_findings(&ctx_for(tmp.path()), &evidence);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "root-jobs-wrong-owner");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].deduction.as_ref().unwrap().points, 5.0);
        assert!(findings[0].fix.is_none(), "ownership stays a hand repair");
        assert!(findings[0]
            .explanation
            .contains("sudo chown root /etc/systemd/system/example.service"));
    }

    #[test]
    fn one_file_with_two_faults_groups_into_two_findings() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence = vec![ev(Kind::CronScript, 0o777, 1000, 100, Some("users"))];
        let findings = build_findings(&ctx_for(tmp.path()), &evidence);
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, vec!["root-jobs-writable", "root-jobs-wrong-owner"]);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].deduction.as_ref().unwrap().points, 8.0);
        assert_eq!(findings[1].severity, Severity::High);
    }

    #[test]
    fn group_deduction_is_the_worst_file_and_names_it() {
        let tmp = tempfile::tempdir().unwrap();
        let mut unit = ev(Kind::UnitFile, 0o664, 0, 0, Some("root"));
        unit.path = PathBuf::from("/etc/systemd/system/a.service");
        let mut script = ev(Kind::CronScript, 0o777, 0, 0, Some("root"));
        script.path = PathBuf::from("/etc/cron.daily/b");
        let findings = build_findings(&ctx_for(tmp.path()), &[unit, script]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        let deduction = findings[0].deduction.as_ref().unwrap();
        assert_eq!(deduction.points, 8.0);
        assert!(
            deduction.reason.contains("/etc/cron.daily/b"),
            "{}",
            deduction.reason
        );
        assert!(findings[0].explanation.contains("a.service"));
        assert!(findings[0].explanation.contains("cron.daily/b"));
    }

    #[test]
    fn tightened_mode_only_removes_write_bits() {
        assert_eq!(
            tightened_mode(&ev(Kind::UnitFile, 0o666, 0, 0, Some("root"))),
            0o644
        );
        assert_eq!(
            tightened_mode(&ev(Kind::CronScript, 0o777, 0, 0, Some("root"))),
            0o755
        );
        assert_eq!(
            tightened_mode(&ev(Kind::UnitDir, 0o777, 0, 0, Some("root"))),
            0o755
        );
        // Masking never adds a bit, whatever the start.
        for mode in [0o000, 0o400, 0o777, 0o7777, 0o123] {
            let want = tightened_mode(&ev(Kind::UnitFile, mode, 0, 100, Some("users")));
            assert_eq!(want & !mode, 0, "mode {:o}", mode);
        }
    }

    #[test]
    fn fix_steps_use_the_sudo_route_and_name_the_files() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence = vec![ev(Kind::UnitFile, 0o666, 0, 0, Some("root"))];
        let findings = build_findings(&ctx_for(tmp.path()), &evidence);
        assert_eq!(findings.len(), 1);
        let fix = findings[0].fix.as_ref().expect("fix offered");
        assert_eq!(fix.safety, Safety::Safe);
        assert_eq!(fix.steps.len(), 1);
        match &fix.steps[0] {
            FixStep::Chmod { mode, sudo, .. } => {
                assert_eq!(*mode, 0o644);
                assert!(sudo);
            }
            other => panic!("expected chmod step, got {:?}", other),
        }
        assert!(fix.steps[0].preview()[0].starts_with("sudo chmod 644"));
        assert!(fix.warning.as_ref().unwrap().contains("example.service"));
    }

    #[test]
    fn writable_folder_is_report_only_with_the_exact_command() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence = vec![ev(Kind::UnitDir, 0o777, 0, 0, Some("root"))];
        let findings = build_findings(&ctx_for(tmp.path()), &evidence);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "root-jobs-writable");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert!(findings[0].fix.is_none(), "folders stay a hand repair");
        assert!(findings[0]
            .explanation
            .contains("sudo chmod 755 /etc/systemd/system"));
    }

    #[test]
    fn protected_files_are_listed_but_left_out_of_the_fix() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_for(tmp.path());
        ctx.config.protected_paths = vec![PathBuf::from("/etc")];
        let evidence = vec![ev(Kind::UnitFile, 0o666, 0, 0, Some("root"))];
        let findings = build_findings(&ctx, &evidence);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].fix.is_none());
        assert!(findings[0].explanation.contains("protected path"));
        assert!(findings[0].explanation.contains("example.service"));
    }

    #[test]
    fn listing_and_fix_are_capped_with_the_full_count_stated() {
        let tmp = tempfile::tempdir().unwrap();
        let mut evidence = Vec::new();
        for i in 0..(MAX_LISTED + 8) {
            let mut e = ev(Kind::UnitFile, 0o666, 0, 0, Some("root"));
            e.path = PathBuf::from(format!("/etc/systemd/system/unit{:02}.service", i));
            evidence.push(e);
        }
        let findings = build_findings(&ctx_for(tmp.path()), &evidence);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].title.contains("40 service"));
        assert!(findings[0].explanation.contains("8 more paths"));
        let fix = findings[0].fix.as_ref().expect("fix offered");
        assert_eq!(fix.steps.len(), MAX_LISTED);
    }

    // Fixture tests over a fake root in a tempdir.

    fn write_mode(path: &Path, mode: u32) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, b"fixture\n").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn dir_mode(path: &Path, mode: u32) {
        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn fake_root(root: &Path) {
        dir_mode(&root.join("etc/systemd/system"), 0o755);
        dir_mode(&root.join("etc/cron.d"), 0o755);
        dir_mode(&root.join("etc/cron.daily"), 0o755);
        let gid = std::fs::metadata(root.join("etc")).unwrap().gid();
        std::fs::write(
            root.join("etc/group"),
            format!("root:x:0:\nrunner:x:{}:\nusers:x:100:\n", gid),
        )
        .unwrap();
    }

    #[test]
    fn clean_fake_root_reports_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        fake_root(tmp.path());
        write_mode(&tmp.path().join("etc/systemd/system/sshd.service"), 0o644);
        write_mode(&tmp.path().join("etc/cron.d/backup"), 0o644);
        write_mode(&tmp.path().join("etc/cron.daily/logrotate"), 0o755);
        write_mode(&tmp.path().join("etc/crontab"), 0o644);

        let check = RootJobsCheck;
        let outcome = check.run_fixture(&ctx_for(tmp.path()), tmp.path());
        assert!(outcome.skipped.is_none(), "skip: {:?}", outcome.skipped);
        assert!(
            outcome.findings.is_empty(),
            "findings: {:?}",
            outcome.findings
        );
    }

    #[test]
    fn fake_root_faults_report_and_fix() {
        let tmp = tempfile::tempdir().unwrap();
        fake_root(tmp.path());
        write_mode(&tmp.path().join("etc/systemd/system/web.service"), 0o666);
        write_mode(&tmp.path().join("etc/cron.daily/cleanup"), 0o777);
        dir_mode(&tmp.path().join("etc/cron.d"), 0o777);

        let check = RootJobsCheck;
        let findings = findings_of(check.run_fixture(&ctx_for(tmp.path()), tmp.path()));
        assert_eq!(findings.len(), 1);
        let writable = &findings[0];
        assert_eq!(writable.id, "root-jobs-writable");
        assert_eq!(writable.severity, Severity::Critical);
        assert_eq!(writable.deduction.as_ref().unwrap().points, 8.0);
        assert!(writable.explanation.contains("web.service"));
        assert!(writable.explanation.contains("cleanup"));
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
    fn loader_skip_rules_are_honored() {
        let tmp = tempfile::tempdir().unwrap();
        fake_root(tmp.path());
        // Judged: a real unit, a drop-in override, a cron
        // table, an executable periodic script.
        write_mode(&tmp.path().join("etc/systemd/system/web.service"), 0o666);
        write_mode(
            &tmp.path()
                .join("etc/systemd/system/web.service.d/override.conf"),
            0o666,
        );
        dir_mode(&tmp.path().join("etc/systemd/system/web.service.d"), 0o755);
        write_mode(&tmp.path().join("etc/cron.d/backup"), 0o666);
        write_mode(&tmp.path().join("etc/cron.daily/cleanup"), 0o777);
        // Not judged, however loose: a non-unit file, a
        // non-conf drop-in file, cron names with a dot or
        // tilde, a periodic script nobody can execute.
        write_mode(&tmp.path().join("etc/systemd/system/README"), 0o666);
        write_mode(
            &tmp.path()
                .join("etc/systemd/system/web.service.d/notes.txt"),
            0o666,
        );
        write_mode(&tmp.path().join("etc/cron.d/local.conf"), 0o666);
        write_mode(&tmp.path().join("etc/cron.d/backup~"), 0o666);
        write_mode(&tmp.path().join("etc/cron.daily/dormant"), 0o666);
        // A masked unit is a symlink to /dev/null: never
        // followed, never judged.
        std::os::unix::fs::symlink(
            "/dev/null",
            tmp.path().join("etc/systemd/system/masked.service"),
        )
        .unwrap();

        let check = RootJobsCheck;
        let findings = findings_of(check.run_fixture(&ctx_for(tmp.path()), tmp.path()));
        assert_eq!(findings.len(), 1);
        let text = &findings[0].explanation;
        assert!(text.contains("web.service"), "{}", text);
        assert!(text.contains("override.conf"), "{}", text);
        assert!(text.contains("cron.d/backup"), "{}", text);
        assert!(text.contains("cleanup"), "{}", text);
        assert!(!text.contains("README"), "{}", text);
        assert!(!text.contains("notes.txt"), "{}", text);
        assert!(!text.contains("local.conf"), "{}", text);
        assert!(!text.contains("dormant"), "{}", text);
        assert!(!text.contains("masked.service"), "{}", text);
        let fix = findings[0].fix.as_ref().expect("fix offered");
        assert_eq!(fix.steps.len(), 4);
    }

    #[test]
    fn merged_usr_alias_is_scanned_once() {
        let tmp = tempfile::tempdir().unwrap();
        fake_root(tmp.path());
        dir_mode(&tmp.path().join("usr/lib/systemd/system"), 0o755);
        write_mode(
            &tmp.path().join("usr/lib/systemd/system/pkg.service"),
            0o666,
        );
        // /lib is the same folder as /usr/lib.
        std::os::unix::fs::symlink("usr/lib", tmp.path().join("lib")).unwrap();

        let check = RootJobsCheck;
        let findings = findings_of(check.run_fixture(&ctx_for(tmp.path()), tmp.path()));
        assert_eq!(findings.len(), 1);
        let fix = findings[0].fix.as_ref().expect("fix offered");
        assert_eq!(fix.steps.len(), 1, "the aliased file is fixed once");
    }

    #[test]
    fn missing_files_skip_and_containers_skip() {
        let tmp = tempfile::tempdir().unwrap();
        let check = RootJobsCheck;
        let outcome = check.run_with_root(&ctx_for(tmp.path()), tmp.path(), false);
        assert!(outcome
            .skipped
            .unwrap()
            .contains("no system service or schedule files"));

        fake_root(tmp.path());
        write_mode(&tmp.path().join("etc/systemd/system/web.service"), 0o666);
        let outcome = check.run_with_root(&ctx_for(tmp.path()), tmp.path(), true);
        assert!(outcome.skipped.unwrap().contains("container"));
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
        fake_root(tmp.path());
        let unit = tmp.path().join("etc/systemd/system/web.service");
        write_mode(&unit, 0o666);
        let check = RootJobsCheck;
        let findings = findings_of(check.run_fixture(&ctx_for(tmp.path()), tmp.path()));
        let plan = findings[0].fix.as_ref().expect("fix offered").clone();

        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let executor =
            clinic_core::Executor::for_home(home, vec![]).with_runner(Box::new(ChmodRunner));
        executor
            .apply(&plan, "root-jobs-writable", 1_700_000_000)
            .unwrap();
        let mode = std::fs::metadata(&unit).unwrap().mode() & 0o7777;
        assert_eq!(mode, 0o644);
        executor.undo_last().unwrap();
        let mode = std::fs::metadata(&unit).unwrap().mode() & 0o7777;
        assert_eq!(mode, 0o666, "undo restores the old mode exactly");
    }
}
