//! Package state: can the package manager still work?
//!
//! A package operation that dies halfway, a power cut during
//! an upgrade, a killed install, a crashed configuration
//! script, leaves the package database in a state where
//! every later update quietly fails or refuses to start.
//! The machine keeps running, the pending-update counts keep
//! reporting, and nothing says the update path itself is
//! broken until the owner runs an upgrade by hand and meets
//! the error. Security updates stop landing in the
//! meantime.
//!
//! This module reads only evidence the package manager
//! itself publishes about its own health:
//!
//! - Debian family: `dpkg --audit`, dpkg's own report of
//!   packages in a bad state (half configured, unpacked
//!   but never configured, half installed, triggers never
//!   processed). The audit is read-only and needs no
//!   administrator access.
//! - Arch family: the pacman database lock. The lock file
//!   exists only while pacman works; a lock with no pacman
//!   process running is a leftover from a pacman that died,
//!   and it blocks every package operation until removed.
//! - Fedora family: `dnf check`, dnf's own dependency
//!   audit over the installed set, read from local records.
//!
//! Only provable states count as broken. A lock beside a
//! running pacman is a package operation in progress and
//! stays quiet. A dnf run that cannot read its database,
//! including one stopped by another operation holding the
//! lock, reads as unknown instead of claiming a clean bill
//! it did not earn. Families without a read-only audit the
//! clinic can trust (zypper's verify changes the system;
//! apk's audit reports file changes, including deliberate
//! configuration edits) read as unknown with the reason
//! named.
//!
//! The package-state check scores this summary; `clinic
//! packages` carries the same summary next to the installed
//! packages, so the tool and the checkup never disagree.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::distro::{DistroFamily, PackageManager};
use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The packages
/// report treats this exact text as "not collected".
pub const NOT_COLLECTED: &str = "Package state was not collected for this report.";

/// Most issues listed in the summary; the rest are counted
/// in `hidden_issues`.
const MAX_ISSUES: usize = 10;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackageStateKind {
    /// The package manager's own audit reports no bad
    /// state.
    Healthy,
    /// The package manager reports a state that blocks or
    /// breaks package operations.
    Broken,
    /// The state could not be read, or the family has no
    /// read-only audit the clinic trusts.
    #[default]
    Unknown,
}

impl PackageStateKind {
    pub fn label(&self) -> &'static str {
        match self {
            PackageStateKind::Healthy => "healthy",
            PackageStateKind::Broken => "broken",
            PackageStateKind::Unknown => "could not be verified",
        }
    }
}

/// What kind of bad state one issue names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackageIssueKind {
    /// dpkg lists the package in a bad state.
    DpkgBadState,
    /// A pacman database lock with no pacman running.
    StaleLock,
    /// dnf check reports a dependency problem.
    DependencyProblem,
}

/// One proven bad state in the package database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageStateIssue {
    pub kind: PackageIssueKind,
    /// The package or file the issue is about.
    pub subject: String,
    /// The state in plain words, from the manager's own
    /// report.
    pub detail: String,
    /// The exact repair route, in plain words with the
    /// command.
    pub repair: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageStateSummary {
    pub state: PackageStateKind,
    /// Proven bad states, in the manager's report order,
    /// at most 10.
    pub issues: Vec<PackageStateIssue>,
    /// Bad states beyond the cap.
    pub hidden_issues: usize,
    pub detail: String,
}

impl Default for PackageStateSummary {
    fn default() -> Self {
        PackageStateSummary {
            state: PackageStateKind::Unknown,
            issues: Vec::new(),
            hidden_issues: 0,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

impl PackageStateSummary {
    /// Total proven bad states, listed plus hidden.
    pub fn issue_count(&self) -> usize {
        self.issues.len() + self.hidden_issues
    }

    fn healthy(detail: &str) -> Self {
        PackageStateSummary {
            state: PackageStateKind::Healthy,
            issues: Vec::new(),
            hidden_issues: 0,
            detail: detail.to_string(),
        }
    }

    fn unknown(detail: &str) -> Self {
        PackageStateSummary {
            state: PackageStateKind::Unknown,
            issues: Vec::new(),
            hidden_issues: 0,
            detail: detail.to_string(),
        }
    }

    fn broken(mut issues: Vec<PackageStateIssue>, detail: String) -> Self {
        let hidden_issues = issues.len().saturating_sub(MAX_ISSUES);
        issues.truncate(MAX_ISSUES);
        PackageStateSummary {
            state: PackageStateKind::Broken,
            issues,
            hidden_issues,
            detail,
        }
    }
}

/// Collect the package state summary for the real system.
pub fn collect_package_state(family: DistroFamily) -> PackageStateSummary {
    match family.package_manager() {
        PackageManager::Apt => collect_dpkg(),
        PackageManager::Pacman => collect_pacman(Path::new("/var/lib/pacman/db.lck")),
        PackageManager::Dnf => collect_dnf(),
        PackageManager::Zypper => PackageStateSummary::unknown(
            "zypper has no read-only audit the clinic can trust: its verify command changes the system, so the package state is not judged on this family.",
        ),
        PackageManager::Apk => PackageStateSummary::unknown(
            "apk has no read-only audit the clinic can trust: its audit reports file changes, including deliberate configuration edits, so the package state is not judged on this family.",
        ),
        PackageManager::Unknown => PackageStateSummary::unknown(
            "this distro's package manager is not one the clinic knows (pacman, apt, dnf, zypper, apk), so the package state is not judged.",
        ),
    }
}

fn collect_dpkg() -> PackageStateSummary {
    if !sys::which("dpkg") {
        return PackageStateSummary::unknown(
            "dpkg is not installed, so the package state could not be read.",
        );
    }
    match sys::run_capture("dpkg", &["--audit"]) {
        Some(out) => classify_dpkg_audit(&out.stdout),
        None => PackageStateSummary::unknown(
            "dpkg --audit could not be read (it did not finish in time), so the package state is not judged.",
        ),
    }
}

/// Classify `dpkg --audit` output. Empty output is dpkg's
/// clean bill. Otherwise the output groups packages under
/// section headers ("The following packages are only half
/// configured, ...") with one indented line per package.
pub fn classify_dpkg_audit(text: &str) -> PackageStateSummary {
    let issues = parse_dpkg_audit(text);
    if issues.is_empty() {
        if text.trim().is_empty() {
            return PackageStateSummary::healthy(
                "dpkg --audit reports no packages in a bad state, so package operations can run.",
            );
        }
        // dpkg printed something the parser did not
        // recognize as a package line. The output itself is
        // the evidence: report it rather than claiming
        // clean.
        let first = text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("dpkg reports a problem");
        return PackageStateSummary::broken(
            vec![PackageStateIssue {
                kind: PackageIssueKind::DpkgBadState,
                subject: "the package database".to_string(),
                detail: sys::sanitize_display(first),
                repair: "Run `dpkg --audit` to see the full report, then `sudo dpkg --configure -a` to finish the interrupted work, and `sudo apt-get check` to confirm the package state is clean again.".to_string(),
            }],
            "dpkg --audit reports a problem in the package database.".to_string(),
        );
    }
    let count = issues.len();
    PackageStateSummary::broken(
        issues,
        format!(
            "dpkg --audit lists {} {} in a bad state, so package operations can fail or refuse to start until the state is repaired.",
            count,
            if count == 1 { "package" } else { "packages" }
        ),
    )
}

/// Parse the package lines of `dpkg --audit` output into
/// one issue per package. Section headers name the state;
/// package lines are indented and start with the package
/// name. Header wrap lines are not indented, so they never
/// read as packages.
pub fn parse_dpkg_audit(text: &str) -> Vec<PackageStateIssue> {
    let mut issues = Vec::new();
    let mut state = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("The following packages ") {
            state = rest
                .split(['.', ','])
                .next()
                .unwrap_or(rest)
                .trim()
                .to_string();
            continue;
        }
        if !line.starts_with(char::is_whitespace) {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let name = sys::sanitize_display(name);
        if name.is_empty() {
            continue;
        }
        let state_text = if state.is_empty() {
            "in a bad state".to_string()
        } else {
            state.clone()
        };
        issues.push(PackageStateIssue {
            kind: PackageIssueKind::DpkgBadState,
            subject: name,
            detail: format!("dpkg lists this package in this state: {}.", state_text),
            repair: dpkg_repair(&state_text),
        });
    }
    issues
}

fn dpkg_repair(state: &str) -> String {
    if state.contains("trigger") {
        "Run `sudo dpkg --configure --pending` to process the waiting triggers, then `dpkg --audit` to confirm the list is empty.".to_string()
    } else if state.contains("half installed") {
        "Run `sudo dpkg --configure -a` first; if the package stays listed, reinstall it with `sudo apt-get install --reinstall <package>` or remove it with `sudo apt-get remove <package>`, then confirm with `dpkg --audit`.".to_string()
    } else {
        "Run `sudo dpkg --configure -a` to finish configuring the interrupted packages (it may ask which version of a configuration file to keep; the choice is yours), then `dpkg --audit` to confirm the list is empty and `sudo apt-get check` to confirm no dependency is broken.".to_string()
    }
}

fn collect_pacman(lock: &Path) -> PackageStateSummary {
    let lock_exists = std::fs::symlink_metadata(lock).is_ok();
    classify_pacman_lock(lock, lock_exists, pacman_running())
}

/// Classify the pacman lock state. A lock beside a running
/// pacman is work in progress; a lock with no pacman
/// running blocks every package operation. When the
/// process table cannot be read, the state is unknown
/// rather than guessed.
pub fn classify_pacman_lock(
    lock: &Path,
    lock_exists: bool,
    pacman_running: Option<bool>,
) -> PackageStateSummary {
    if !lock_exists {
        return PackageStateSummary::healthy(
            "No pacman database lock is present, so package operations can run.",
        );
    }
    match pacman_running {
        Some(true) => PackageStateSummary::healthy(
            "A pacman process is running and holds the database lock, which is a package operation in progress, not a fault.",
        ),
        Some(false) => PackageStateSummary::broken(
            vec![PackageStateIssue {
                kind: PackageIssueKind::StaleLock,
                subject: lock.display().to_string(),
                detail: "The pacman database lock exists but no pacman process is running, so a pacman that died left it behind and every package operation now refuses to start.".to_string(),
                repair: "Confirm nothing is running with `pgrep pacman` (no output means clear), then remove the leftover lock with `sudo rm /var/lib/pacman/db.lck` and run `sudo pacman -Syu` to bring the system current.".to_string(),
            }],
            "A leftover pacman database lock blocks every package operation.".to_string(),
        ),
        None => PackageStateSummary::unknown(
            "The pacman database lock exists, but the process table could not be read to tell whether a pacman is running, so the lock is not judged.",
        ),
    }
}

/// Whether a pacman process is running, from the process
/// table. None when the table cannot be read at all.
fn pacman_running() -> Option<bool> {
    let entries = std::fs::read_dir("/proc").ok()?;
    let mut read_any = false;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let comm = std::fs::read_to_string(entry.path().join("comm")).ok();
        if let Some(comm) = comm {
            read_any = true;
            if comm.trim() == "pacman" {
                return Some(true);
            }
        }
    }
    if read_any {
        Some(false)
    } else {
        None
    }
}

fn collect_dnf() -> PackageStateSummary {
    if !sys::which("dnf") {
        return PackageStateSummary::unknown(
            "dnf is not installed, so the package state could not be read.",
        );
    }
    match sys::run_capture_timeout("dnf", &["-q", "check"], std::time::Duration::from_secs(25)) {
        Some(out) => classify_dnf_check(out.success, &out.stdout, &out.stderr),
        None => PackageStateSummary::unknown(
            "dnf check could not be read (it did not finish in time), so the package state is not judged.",
        ),
    }
}

/// Classify `dnf -q check` output. Problem lines are the
/// evidence; a failure with no problem lines (another
/// operation holding the lock, an unreadable database)
/// reads as unknown rather than broken or clean.
pub fn classify_dnf_check(success: bool, stdout: &str, stderr: &str) -> PackageStateSummary {
    let problems: Vec<String> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("Error"))
        .map(sys::sanitize_display)
        .collect();
    if !problems.is_empty() {
        let count = problems.len();
        let issues = problems
            .into_iter()
            .map(|line| {
                let subject = line
                    .split_whitespace()
                    .next()
                    .unwrap_or("the package database")
                    .to_string();
                PackageStateIssue {
                    kind: PackageIssueKind::DependencyProblem,
                    subject,
                    detail: line,
                    repair: "Run `sudo dnf check` for the full list. Install the missing requirement it names (`sudo dnf install <requirement>`) or remove the broken package (`sudo dnf remove <package>`), then run `sudo dnf upgrade` and `sudo dnf check` again to confirm the list is empty.".to_string(),
                }
            })
            .collect();
        return PackageStateSummary::broken(
            issues,
            format!(
                "dnf check reports {} dependency {} in the installed set, so upgrades can fail until the set is consistent again.",
                count,
                if count == 1 { "problem" } else { "problems" }
            ),
        );
    }
    if success {
        return PackageStateSummary::healthy(
            "dnf check reports no dependency problems in the installed set.",
        );
    }
    if stderr.to_lowercase().contains("lock") {
        return PackageStateSummary::unknown(
            "Another package operation is holding the dnf lock, so dnf check could not read the package state this time.",
        );
    }
    PackageStateSummary::unknown("dnf check could not read the package state, so it is not judged.")
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUDIT_HALF_CONFIGURED: &str = "\
The following packages are only half configured, probably due to problems
configuring them the first time.  The configuration should be retried using
dpkg --configure <package> or the configure menu option in dselect:
 foo:amd64          A test package
 bar                Another package

The following packages have been triggered, but the trigger processing
has not yet been done.  Trigger processing can be requested using
dselect or dpkg --configure --pending (or dpkg --triggers-only):
 baz                Triggered package
";

    #[test]
    fn dpkg_audit_clean_output_is_healthy() {
        let summary = classify_dpkg_audit("");
        assert_eq!(summary.state, PackageStateKind::Healthy);
        assert_eq!(summary.issue_count(), 0);
    }

    #[test]
    fn dpkg_audit_parses_sections_and_packages() {
        let summary = classify_dpkg_audit(AUDIT_HALF_CONFIGURED);
        assert_eq!(summary.state, PackageStateKind::Broken);
        assert_eq!(summary.issue_count(), 3);
        assert_eq!(summary.issues[0].subject, "foo:amd64");
        assert!(summary.issues[0].detail.contains("only half configured"));
        assert!(summary.issues[0].repair.contains("dpkg --configure -a"));
        assert_eq!(summary.issues[2].subject, "baz");
        assert!(summary.issues[2].repair.contains("--configure --pending"));
    }

    #[test]
    fn dpkg_audit_unrecognized_output_still_reports() {
        let summary = classify_dpkg_audit("dpkg: error: something unexpected\n");
        assert_eq!(summary.state, PackageStateKind::Broken);
        assert_eq!(summary.issue_count(), 1);
        assert!(summary.issues[0].detail.contains("something unexpected"));
    }

    #[test]
    fn dpkg_audit_caps_listed_issues_and_counts_the_rest() {
        let mut text = String::from(
            "The following packages are only half configured, probably due to problems\n",
        );
        for i in 0..14 {
            text.push_str(&format!(" pkg{}   Description\n", i));
        }
        let summary = classify_dpkg_audit(&text);
        assert_eq!(summary.issues.len(), 10);
        assert_eq!(summary.hidden_issues, 4);
        assert_eq!(summary.issue_count(), 14);
    }

    #[test]
    fn pacman_lock_states() {
        let lock = Path::new("/var/lib/pacman/db.lck");
        assert_eq!(
            classify_pacman_lock(lock, false, Some(false)).state,
            PackageStateKind::Healthy
        );
        assert_eq!(
            classify_pacman_lock(lock, true, Some(true)).state,
            PackageStateKind::Healthy
        );
        let stale = classify_pacman_lock(lock, true, Some(false));
        assert_eq!(stale.state, PackageStateKind::Broken);
        assert_eq!(stale.issues[0].kind, PackageIssueKind::StaleLock);
        assert!(stale.issues[0]
            .repair
            .contains("sudo rm /var/lib/pacman/db.lck"));
        assert_eq!(
            classify_pacman_lock(lock, true, None).state,
            PackageStateKind::Unknown
        );
    }

    #[test]
    fn dnf_check_states() {
        let clean = classify_dnf_check(true, "", "");
        assert_eq!(clean.state, PackageStateKind::Healthy);

        let broken = classify_dnf_check(
            false,
            "foo-1.0-1.x86_64 has missing requires of libbar.so.1\nbaz-2.0-1.x86_64 has missing requires of qux\n",
            "",
        );
        assert_eq!(broken.state, PackageStateKind::Broken);
        assert_eq!(broken.issue_count(), 2);
        assert_eq!(broken.issues[0].subject, "foo-1.0-1.x86_64");
        assert_eq!(broken.issues[0].kind, PackageIssueKind::DependencyProblem);

        let locked = classify_dnf_check(
            false,
            "",
            "Error: Another app is currently holding the dnf lock",
        );
        assert_eq!(locked.state, PackageStateKind::Unknown);
        assert!(locked.detail.contains("holding the dnf lock"));

        let unreadable = classify_dnf_check(false, "", "Error: database error");
        assert_eq!(unreadable.state, PackageStateKind::Unknown);
    }

    #[test]
    fn families_without_a_trusted_audit_read_unknown() {
        let suse = collect_package_state(DistroFamily::Suse);
        assert_eq!(suse.state, PackageStateKind::Unknown);
        assert!(suse.detail.contains("zypper"));
        let alpine = collect_package_state(DistroFamily::Alpine);
        assert_eq!(alpine.state, PackageStateKind::Unknown);
        assert!(alpine.detail.contains("apk"));
    }
}
