//! Deleted files that running programs still hold open.
//!
//! Deleting a file a program has open removes its name, but the disk
//! space stays taken until the program closes the file or exits. The
//! user meets this as a disk that reports full while folder sizes add
//! up to less: the missing space sits in files with no name left, so
//! no folder walk can find it. The usual story is a log file deleted
//! by hand, or rotated without telling the program to reopen it.
//!
//! Evidence comes from the process table: every open file link under
//! /proc/<pid>/fd whose target ends in " (deleted)". The rules stay
//! conservative:
//!
//! - Only proven holders count: a regular file with no remaining
//!   names (link count 0) and real blocks on disk. A file that still
//!   has another name is findable by folder walks and is not counted.
//!   Memory files (memfd, tmpfs) hold no disk blocks and never count.
//! - The same file opened through several links or by several
//!   programs is counted once; every holder is named.
//! - Sizes are allocated blocks, the space the filesystem actually
//!   holds, not the file length a sparse file merely claims.
//! - Report only. Restarting the holding program frees the space at
//!   once, and the finding names the exact restart command for
//!   services, but a restart can drop unsaved work and connections,
//!   so the moment belongs to the user. The clinic never closes
//!   another program's files.
//! - Programs belonging to other users cannot be inspected without
//!   administrator access. When nothing was found but some programs
//!   could not be inspected, the check skips with that reason instead
//!   of claiming clean; when something was found, the finding says
//!   the real total can be higher.

use std::collections::BTreeMap;
use std::path::Path;

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, Impact, ScoreCategory, Severity,
};

pub struct DeletedOpenCheck;

/// Below this total the held space is trivia, not a finding.
const REPORT_BYTES: u64 = 256 * 1024 * 1024;
const MEDIUM_BYTES: u64 = 1024 * 1024 * 1024;
const HIGH_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// File links examined at most across all programs. A machine with
/// very many open files stops here and the finding says "at least".
const MAX_FD_ENTRIES: usize = 250_000;
/// Holding programs named in the finding at most.
const MAX_HOLDERS: usize = 3;
/// Example deleted files named in the finding at most.
const MAX_EXAMPLES: usize = 3;

impl Check for DeletedOpenCheck {
    fn id(&self) -> &'static str {
        "deleted-open"
    }

    fn family(&self) -> Family {
        Family::Disk
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let scan = scan_proc(Path::new("/proc"));
        evaluate(&scan, &ctx.home)
    }
}

/// One open file link whose target is marked deleted, with the file
/// facts the kernel reports for it.
#[derive(Debug, Clone, PartialEq)]
struct RawFd {
    pid: u32,
    comm: String,
    /// systemd unit the program runs as, when its control group
    /// names one, plus whether it is a user unit.
    unit: Option<(String, bool)>,
    /// Link target without the " (deleted)" suffix.
    path: String,
    dev: u64,
    ino: u64,
    nlink: u64,
    /// Allocated bytes (blocks), the space actually held.
    bytes: u64,
    is_file: bool,
}

/// What one pass over the process table saw.
#[derive(Debug, Default)]
struct Scan {
    fds: Vec<RawFd>,
    readable_procs: usize,
    unreadable_procs: usize,
    truncated: bool,
    proc_ok: bool,
}

fn scan_proc(root: &Path) -> Scan {
    use std::os::unix::fs::MetadataExt;

    let mut scan = Scan::default();
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(_) => return scan,
    };
    scan.proc_ok = true;
    let mut examined = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let proc_dir = root.join(&name);
        let fd_dir = proc_dir.join("fd");
        let fds = match std::fs::read_dir(&fd_dir) {
            Ok(fds) => fds,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                scan.unreadable_procs += 1;
                continue;
            }
            // The program exited between listing and reading, or has
            // no file table (kernel threads): nothing to inspect.
            Err(_) => continue,
        };
        scan.readable_procs += 1;
        let mut comm: Option<String> = None;
        let mut unit: Option<Option<(String, bool)>> = None;
        for fd in fds.flatten() {
            examined += 1;
            if examined > MAX_FD_ENTRIES {
                scan.truncated = true;
                return scan;
            }
            let fd_path = fd.path();
            let Ok(target) = std::fs::read_link(&fd_path) else {
                continue;
            };
            let target = target.to_string_lossy().into_owned();
            let Some(path) = deleted_path(&target) else {
                continue;
            };
            let Ok(meta) = std::fs::metadata(&fd_path) else {
                continue;
            };
            let comm = comm.get_or_insert_with(|| read_comm(&proc_dir));
            let unit = unit.get_or_insert_with(|| read_unit(&proc_dir));
            scan.fds.push(RawFd {
                pid,
                comm: comm.clone(),
                unit: unit.clone(),
                path,
                dev: meta.dev(),
                ino: meta.ino(),
                nlink: meta.nlink(),
                bytes: meta.blocks().saturating_mul(512),
                is_file: meta.is_file(),
            });
        }
    }
    scan
}

/// The path a deleted-file link names, or None when the target is not
/// a deleted regular path. Memory files report as deleted too, but
/// they live in RAM, not on disk.
fn deleted_path(target: &str) -> Option<String> {
    if target.starts_with("/memfd:") {
        return None;
    }
    target.strip_suffix(" (deleted)").map(|p| p.to_string())
}

fn read_comm(proc_dir: &Path) -> String {
    sys::read_capped(&proc_dir.join("comm"), 1024)
        .map(|text| sanitize_name(text.trim()))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "unknown program".to_string())
}

fn read_unit(proc_dir: &Path) -> Option<(String, bool)> {
    let text = sys::read_capped(&proc_dir.join("cgroup"), 4096)?;
    parse_unit(&text)
}

/// The systemd unit a control-group path names. The last `.service`
/// component wins (nested slices put the unit last); the per-user
/// manager unit itself is not a restartable service name here.
fn parse_unit(cgroup: &str) -> Option<(String, bool)> {
    for line in cgroup.lines() {
        let path = line.rsplit(':').next().unwrap_or("");
        let user = path.contains("/user.slice/");
        let mut found: Option<String> = None;
        for component in path.split('/') {
            if component.ends_with(".service") && !component.starts_with("user@") {
                found = Some(component.to_string());
            }
        }
        if let Some(unit) = found {
            if crate::unit_arg_safe(&unit) {
                return Some((unit, user));
            }
            return None;
        }
    }
    None
}

fn sanitize_name(raw: &str) -> String {
    sys::sanitize_display(raw).trim().chars().take(40).collect()
}

/// One deleted file, deduplicated across every link and holder.
struct HeldFile {
    bytes: u64,
    path: String,
    holders: Vec<RawFd>,
}

fn evaluate(scan: &Scan, home: &Path) -> CheckOutcome {
    if !scan.proc_ok {
        return CheckOutcome::skipped("process table not readable (/proc unavailable)");
    }
    let mut files: BTreeMap<(u64, u64), HeldFile> = BTreeMap::new();
    for fd in &scan.fds {
        if !fd.is_file || fd.nlink > 0 || fd.bytes == 0 {
            continue;
        }
        let entry = files.entry((fd.dev, fd.ino)).or_insert_with(|| HeldFile {
            bytes: fd.bytes,
            path: fd.path.clone(),
            holders: Vec::new(),
        });
        if !entry.holders.iter().any(|h| h.pid == fd.pid) {
            entry.holders.push(fd.clone());
        }
    }
    let total: u64 = files.values().map(|f| f.bytes).sum();
    if total < REPORT_BYTES {
        if scan.unreadable_procs > 0 {
            return CheckOutcome::skipped(
                "deleted files held by other users' programs need administrator access to see",
            );
        }
        return CheckOutcome::clean();
    }

    let (severity, points) = if total >= HIGH_BYTES {
        (Severity::High, 6.0)
    } else if total >= MEDIUM_BYTES {
        (Severity::Medium, 4.0)
    } else {
        (Severity::Low, 2.0)
    };
    let at_least = if scan.truncated { "at least " } else { "" };
    let title = format!(
        "{}{} is held by deleted files that are still open",
        at_least,
        sys::human_bytes(total)
    );

    // Rank holding programs. A file held by several programs counts
    // toward its lowest-pid holder, so the shares add up to the total.
    let mut by_program: BTreeMap<String, (u64, usize)> = BTreeMap::new();
    for file in files.values() {
        if let Some(holder) = file.holders.iter().min_by_key(|h| h.pid) {
            let entry = by_program.entry(holder.comm.clone()).or_default();
            entry.0 += file.bytes;
            entry.1 += 1;
        }
    }
    let mut programs: Vec<(String, u64, usize)> = by_program
        .into_iter()
        .map(|(comm, (bytes, count))| (comm, bytes, count))
        .collect();
    programs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut sorted_files: Vec<&HeldFile> = files.values().collect();
    sorted_files.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));

    let mut explanation = String::from(
        "Deleting a file that a program still has open removes its name, but the disk \
         space stays taken until the program closes the file or exits. That is why a \
         disk can report full while folder sizes add up to less: the missing space \
         sits in files with no name left, where no folder walk can find it. The usual \
         story is a log file deleted by hand, or rotated without telling the program \
         to reopen it.\n\n",
    );
    let holder_lines: Vec<String> = programs
        .iter()
        .take(MAX_HOLDERS)
        .map(|(comm, bytes, count)| {
            format!(
                "{} holds {} in {} deleted {}",
                comm,
                sys::human_bytes(*bytes),
                count,
                if *count == 1 { "file" } else { "files" }
            )
        })
        .collect();
    explanation.push_str(&holder_lines.join("; "));
    explanation.push_str(".\n\nLargest deleted files: ");
    let examples: Vec<String> = sorted_files
        .iter()
        .take(MAX_EXAMPLES)
        .map(|file| {
            let holder = file
                .holders
                .iter()
                .min_by_key(|h| h.pid)
                .map(|h| h.comm.as_str())
                .unwrap_or("unknown program");
            format!(
                "{} ({}, held by {})",
                display_path(&file.path, home),
                sys::human_bytes(file.bytes),
                holder
            )
        })
        .collect();
    explanation.push_str(&examples.join("; "));
    explanation.push_str(
        ".\n\nRestarting the holding program frees the space at once. The clinic does \
         not restart programs itself: a restart can drop unsaved work and connections, \
         so the moment is yours to choose.",
    );
    let mut restart_lines: Vec<String> = Vec::new();
    let mut seen_units: Vec<String> = Vec::new();
    for file in &sorted_files {
        for holder in &file.holders {
            if let Some((unit, user)) = &holder.unit {
                if !seen_units.contains(unit) {
                    seen_units.push(unit.clone());
                    restart_lines.push(format!(
                        "{}: {}systemctl {}restart {}",
                        holder.comm,
                        if *user { "" } else { "sudo " },
                        if *user { "--user " } else { "" },
                        unit
                    ));
                }
            }
        }
        if restart_lines.len() >= MAX_HOLDERS {
            break;
        }
    }
    if !restart_lines.is_empty() {
        explanation.push_str(&format!(" Restart commands: {}.", restart_lines.join("; ")));
    }
    if scan.unreadable_procs > 0 {
        explanation.push_str(&format!(
            " {} {} belonging to other users could not be inspected, so the real \
             total can be higher; running the checkup with sudo gives the full picture.",
            scan.unreadable_procs,
            if scan.unreadable_procs == 1 {
                "program"
            } else {
                "programs"
            }
        ));
    }
    if scan.truncated {
        explanation.push_str(
            " The scan stopped at its file-link cap, so the total is a floor, not the \
             whole amount.",
        );
    }

    CheckOutcome::findings(vec![Finding::new(
        "deleted-open-files",
        "deleted-open",
        Family::Disk,
        title,
        explanation,
        severity,
    )
    .with_impact(Impact::bytes(total))
    .with_deduction(Deduction::new(
        ScoreCategory::DiskPressure,
        points,
        format!(
            "{}{} held by deleted files still open",
            at_least,
            sys::human_bytes(total)
        ),
    ))])
}

/// A deleted file's path for display: the home folder shortened to ~,
/// control characters removed, length capped.
fn display_path(path: &str, home: &Path) -> String {
    let home_str = home.to_string_lossy();
    let shortened = if !home_str.is_empty() && path == home_str.as_ref() {
        "~".to_string()
    } else if let Some(rest) = path.strip_prefix(&format!("{}/", home_str)) {
        format!("~/{}", rest)
    } else {
        path.to_string()
    };
    let cleaned = sys::sanitize_display(&shortened);
    let mut out: String = cleaned.chars().take(80).collect();
    if cleaned.chars().count() > 80 {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fd(pid: u32, comm: &str, path: &str, ino: u64, bytes: u64) -> RawFd {
        RawFd {
            pid,
            comm: comm.to_string(),
            unit: None,
            path: path.to_string(),
            dev: 7,
            ino,
            nlink: 0,
            bytes,
            is_file: true,
        }
    }

    fn scan_with(fds: Vec<RawFd>) -> Scan {
        Scan {
            fds,
            readable_procs: 10,
            unreadable_procs: 0,
            truncated: false,
            proc_ok: true,
        }
    }

    #[test]
    fn deleted_target_parsing() {
        assert_eq!(
            deleted_path("/var/log/syslog (deleted)").as_deref(),
            Some("/var/log/syslog")
        );
        assert_eq!(deleted_path("/var/log/syslog"), None);
        assert_eq!(deleted_path("/memfd:cache (deleted)"), None);
        assert_eq!(deleted_path("socket:[12345]"), None);
        assert_eq!(deleted_path("pipe:[12345]"), None);
    }

    #[test]
    fn same_file_through_many_links_counts_once() {
        let scan = scan_with(vec![
            fd(10, "firefox", "/home/me/.cache/x", 42, MEDIUM_BYTES),
            fd(10, "firefox", "/home/me/.cache/x", 42, MEDIUM_BYTES),
            fd(11, "firefox", "/home/me/.cache/x", 42, MEDIUM_BYTES),
        ]);
        let outcome = evaluate(&scan, Path::new("/home/me"));
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].impact.bytes, Some(MEDIUM_BYTES));
        assert!(outcome.findings[0]
            .explanation
            .contains("firefox holds 1.0 GB in 1 deleted file"));
    }

    #[test]
    fn linked_and_blockless_files_do_not_count() {
        let mut linked = fd(10, "app", "/data/still-there", 1, HIGH_BYTES);
        linked.nlink = 1;
        let blockless = fd(11, "app", "/dev/shm/tmp", 2, 0);
        let mut not_file = fd(12, "app", "/data/dir", 3, HIGH_BYTES);
        not_file.is_file = false;
        let outcome = evaluate(
            &scan_with(vec![linked, blockless, not_file]),
            Path::new("/home/me"),
        );
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.is_none());
    }

    #[test]
    fn severity_scales_with_total() {
        let low = evaluate(
            &scan_with(vec![fd(1, "a", "/x", 1, REPORT_BYTES)]),
            Path::new("/h"),
        );
        assert_eq!(low.findings[0].severity, Severity::Low);
        assert_eq!(low.findings[0].deduction.as_ref().unwrap().points, 2.0);
        let medium = evaluate(
            &scan_with(vec![fd(1, "a", "/x", 1, MEDIUM_BYTES)]),
            Path::new("/h"),
        );
        assert_eq!(medium.findings[0].severity, Severity::Medium);
        assert_eq!(medium.findings[0].deduction.as_ref().unwrap().points, 4.0);
        let high = evaluate(
            &scan_with(vec![fd(1, "a", "/x", 1, HIGH_BYTES)]),
            Path::new("/h"),
        );
        assert_eq!(high.findings[0].severity, Severity::High);
        assert_eq!(high.findings[0].deduction.as_ref().unwrap().points, 6.0);
        let under = evaluate(
            &scan_with(vec![fd(1, "a", "/x", 1, REPORT_BYTES - 1)]),
            Path::new("/h"),
        );
        assert!(under.findings.is_empty());
    }

    #[test]
    fn partial_coverage_skips_instead_of_claiming_clean() {
        let mut scan = scan_with(Vec::new());
        scan.unreadable_procs = 40;
        let outcome = evaluate(&scan, Path::new("/h"));
        assert!(outcome.findings.is_empty());
        assert!(outcome
            .skipped
            .as_deref()
            .unwrap()
            .contains("administrator access"));
    }

    #[test]
    fn partial_coverage_is_named_in_the_finding() {
        let mut scan = scan_with(vec![fd(1, "a", "/x", 1, MEDIUM_BYTES)]);
        scan.unreadable_procs = 12;
        let outcome = evaluate(&scan, Path::new("/h"));
        assert!(outcome.findings[0]
            .explanation
            .contains("12 programs belonging to other users could not be inspected"));
    }

    #[test]
    fn missing_proc_skips() {
        let outcome = evaluate(&Scan::default(), Path::new("/h"));
        assert!(outcome.skipped.unwrap().contains("/proc unavailable"));
    }

    #[test]
    fn unit_parsing() {
        assert_eq!(
            parse_unit("0::/system.slice/sshd.service"),
            Some(("sshd.service".to_string(), false))
        );
        assert_eq!(
            parse_unit("0::/system.slice/system-getty.slice/getty@tty1.service"),
            Some(("getty@tty1.service".to_string(), false))
        );
        assert_eq!(
            parse_unit("0::/user.slice/user-1000.slice/user@1000.service/app.slice/dbus.service"),
            Some(("dbus.service".to_string(), true))
        );
        assert_eq!(
            parse_unit("0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-firefox-123.scope"),
            None
        );
        assert_eq!(parse_unit("0::/init.scope"), None);
        assert_eq!(
            parse_unit("12:cpu,cpuacct:/system.slice/cron.service\n0::/system.slice/cron.service"),
            Some(("cron.service".to_string(), false))
        );
    }

    #[test]
    fn restart_command_names_the_service() {
        let mut holder = fd(5, "sshd", "/var/log/auth.log", 9, MEDIUM_BYTES);
        holder.unit = Some(("sshd.service".to_string(), false));
        let outcome = evaluate(&scan_with(vec![holder]), Path::new("/h"));
        assert!(outcome.findings[0]
            .explanation
            .contains("sudo systemctl restart sshd.service"));
    }

    #[test]
    fn home_paths_are_shortened_in_examples() {
        let outcome = evaluate(
            &scan_with(vec![fd(1, "a", "/home/me/big.log", 1, MEDIUM_BYTES)]),
            Path::new("/home/me"),
        );
        let text = &outcome.findings[0].explanation;
        assert!(text.contains("~/big.log"));
        assert!(!text.contains("/home/me/big.log"));
    }

    #[test]
    fn truncated_scan_says_at_least() {
        let mut scan = scan_with(vec![fd(1, "a", "/x", 1, MEDIUM_BYTES)]);
        scan.truncated = true;
        let outcome = evaluate(&scan, Path::new("/h"));
        assert!(outcome.findings[0].title.starts_with("at least "));
    }

    #[test]
    fn scan_reads_a_fake_proc_tree() {
        let base = std::env::temp_dir().join(format!("clinic-delopen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let proc_dir = base.join("proc/4242/fd");
        std::fs::create_dir_all(&proc_dir).unwrap();
        let gone = base.join("gone (deleted)");
        std::fs::write(&gone, b"12345678").unwrap();
        std::os::unix::fs::symlink(&gone, proc_dir.join("3")).unwrap();
        std::fs::write(base.join("proc/4242/comm"), "testapp\n").unwrap();
        std::fs::write(
            base.join("proc/4242/cgroup"),
            "0::/system.slice/testapp.service\n",
        )
        .unwrap();
        let scan = scan_proc(&base.join("proc"));
        assert!(scan.proc_ok);
        assert_eq!(scan.fds.len(), 1);
        assert_eq!(scan.fds[0].comm, "testapp");
        assert_eq!(
            scan.fds[0].unit,
            Some(("testapp.service".to_string(), false))
        );
        assert!(scan.fds[0].path.ends_with("/gone"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn scan_sees_a_real_deleted_open_file() {
        use std::io::Write;
        use std::os::unix::fs::MetadataExt;
        let base = std::env::temp_dir().join(format!("clinic-delopen-real-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let path = base.join("held.log");
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(&vec![7u8; 64 * 1024]).unwrap();
        file.sync_all().unwrap();
        let ino = file.metadata().unwrap().ino();
        std::fs::remove_file(&path).unwrap();
        let scan = scan_proc(Path::new("/proc"));
        if !scan.proc_ok {
            return;
        }
        let found = scan
            .fds
            .iter()
            .find(|f| f.ino == ino && f.pid == std::process::id());
        assert!(found.is_some(), "deleted open file not seen in /proc scan");
        let found = found.unwrap();
        assert_eq!(found.nlink, 0);
        assert!(found.bytes >= 64 * 1024);
        drop(file);
        let _ = std::fs::remove_dir_all(&base);
    }
}
