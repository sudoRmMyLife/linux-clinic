//! `clinic bundle`: one paste-ready support report.
//!
//! The checkup diagnoses, and the tools around it each explain
//! one part of the machine. When something is wrong and a
//! person asks for help, the useful thing to paste into a
//! forum post, an issue, or a chat is all of it at once: the
//! health score with its reasons, the machine, the boot, the
//! failed services, the packages, the accounts in aggregate,
//! the scheduled jobs, the recent errors, and the trend. The
//! bundle assembles exactly that from the reports the clinic
//! already builds, and nothing else.
//!
//! A bundle is made to be shared, so it leaves private
//! details out by construction, not by asking the reader to
//! edit them away. Account names and full names never enter
//! it: accounts appear as counts. Process command lines never
//! enter it: processes appear by name. Log message text never
//! enters it: error groups carry the unit, the count, the
//! times, and the hint. Network addresses never enter it:
//! the bundle has no network section. Home paths are
//! shortened to `~` and user names in the remaining text are
//! replaced, because finding titles and reasons can name
//! files. The privacy section of the report lists what is
//! left out, so the person sharing it can see the edges
//! before posting. Everything is read-only and local; the
//! bundle records no checkup snapshot, like the card and the
//! flex line.

use serde::{Deserialize, Serialize};

use crate::boot::{BootPhaseKind, BootReport};
use crate::check::{Report, SkippedCheck};
use crate::distro::{DistroFamily, PackageManager};
use crate::finding::{Family, ScoreCategory, Severity};
use crate::hardware::{DiskKind, HardwareReport};
use crate::history::HistoryReport;
use crate::jobs::{AttentionKind, JobsReport};
use crate::logdigest::{LogDigest, LogSource};
use crate::packages::PackagesReport;
use crate::scoring::Mood;
use crate::services::ServicesReport;
use crate::sys;
use crate::users::UsersReport;
use crate::vitals::{Note, NoteLevel, VitalsReport};

/// Findings listed in the bundle at most. The `--top` option
/// can lower this; it cannot raise it past the cap.
const MAX_FINDINGS: usize = 50;
/// Skipped checks named in the bundle.
const MAX_SKIPPED: usize = 10;
/// Change lines carried into the bundle.
const MAX_CHANGES: usize = 10;
/// Storage devices listed in the bundle.
const MAX_DISKS: usize = 8;
/// Graphics devices listed in the bundle.
const MAX_GRAPHICS: usize = 4;
/// Processes listed per top list in the bundle.
const MAX_PROCESSES: usize = 3;
/// Slowest boot units listed in the bundle.
const MAX_SLOWEST: usize = 3;
/// Failed units and services named in the bundle.
const MAX_FAILED: usize = 10;
/// Biggest packages listed in the bundle.
const MAX_PACKAGES: usize = 3;
/// Scheduled-job attention items listed in the bundle.
const MAX_ATTENTION: usize = 10;
/// Error groups listed in the bundle.
const MAX_GROUPS: usize = 5;
/// Unavailable lines carried into the bundle.
const MAX_UNAVAILABLE: usize = 30;

#[derive(Debug, Clone, Copy)]
pub struct BundleOptions {
    /// How many top findings to list.
    pub top: usize,
}

impl Default for BundleOptions {
    fn default() -> Self {
        BundleOptions { top: 8 }
    }
}

/// The reports the bundle summarizes. Tests pass fixtures so
/// the bundle is deterministic on any machine.
pub struct BundleInput<'a> {
    pub report: &'a Report,
    pub vitals: &'a VitalsReport,
    pub hardware: &'a HardwareReport,
    pub boot: &'a BootReport,
    pub services: &'a ServicesReport,
    pub packages: &'a PackagesReport,
    pub users: &'a UsersReport,
    pub jobs: &'a JobsReport,
    pub logs: &'a LogDigest,
    pub history: &'a HistoryReport,
    pub now_unix: u64,
}

/// What the bundle hides in text it copies from other
/// reports: the home path and personal user names. Account
/// names, command lines, log text, and network addresses
/// never enter the bundle at all; redaction covers the
/// remaining prose (finding titles and reasons can name
/// files under a home folder).
#[derive(Debug, Clone, Default)]
pub struct Redaction {
    /// The current user's home path, for example
    /// "/home/mehdi". Occurrences become "~".
    pub home: Option<String>,
    /// Account names to replace with "user" wherever
    /// they stand as a word: personal accounts, plus the
    /// fault accounts the accounts check names in its
    /// findings. The name root itself is never in this
    /// list.
    pub usernames: Vec<String>,
}

impl Redaction {
    /// Redaction for the real system: the checked home path
    /// and the account names from the users report. The
    /// personal accounts are always covered; the names in
    /// the fault lists join them, because the accounts
    /// check names fault accounts (an extra root-power
    /// account, a system account that can sign in) in its
    /// finding titles, and no account name may ride into
    /// the bundle through a copied title.
    pub fn system(users: &UsersReport) -> Self {
        let home = sys::home_dir_checked().map(|p| p.to_string_lossy().into_owned());
        let mut usernames: Vec<String> = users
            .users
            .iter()
            .filter(|u| u.uid >= users.uid_min && u.uid <= users.uid_max)
            .map(|u| u.name.clone())
            .collect();
        usernames.extend(users.extra_root_accounts.iter().cloned());
        usernames.extend(users.empty_password_accounts.iter().cloned());
        usernames.extend(users.system_login_shells.iter().map(|s| s.name.clone()));
        usernames.extend(users.faults.iter().flat_map(|f| f.accounts.iter().cloned()));
        if let Some(h) = &home {
            if let Some(name) = home_basename(h) {
                if !usernames.iter().any(|u| u == name) {
                    usernames.push(name.to_string());
                }
            }
        }
        usernames.retain(|u| !u.is_empty() && u != "root");
        usernames.sort();
        usernames.dedup();
        usernames.sort_by_key(|u| std::cmp::Reverse(u.len()));
        Redaction { home, usernames }
    }

    /// Clean one copied string for sharing: control
    /// characters become spaces, the home path becomes "~",
    /// other home folders become "/home/user", and personal
    /// user names standing as words become "user".
    pub fn redact(&self, text: &str) -> String {
        let mut out = sys::sanitize_display(text);
        if let Some(home) = self.home.as_deref() {
            out = replace_home(&out, home.trim_end_matches('/'));
        }
        out = replace_other_homes(&out, self.current_name());
        for name in &self.usernames {
            out = replace_word(&out, name, "user");
        }
        out
    }

    /// Clean a finding id for sharing. Ids are lookup keys,
    /// so they pass through unchanged unless a personal
    /// user name stands in one as a word (a slug segment
    /// counts): that segment becomes "user", and the fix
    /// command's closest-id suggestion still finds the
    /// finding from the shared id.
    pub fn redact_id(&self, id: &str) -> String {
        let mut out = id.to_string();
        for name in &self.usernames {
            out = replace_word(&out, name, "user");
        }
        out
    }

    fn current_name(&self) -> Option<&str> {
        self.home.as_deref().and_then(home_basename)
    }
}

fn home_basename(home: &str) -> Option<&str> {
    let home = home.trim_end_matches('/');
    let (parent, name) = home.rsplit_once('/')?;
    // "/home" on most systems, "/var/home" on atomic
    // Fedora (Silverblue, Kinoite), where /home is a link.
    if (parent == "/home" || parent == "/var/home") && !name.is_empty() && name != "root" {
        Some(name)
    } else {
        None
    }
}

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-' || c == '.'
}

/// Replace the exact home path with "~" where it stands as
/// a path: followed by a slash, or by a character that
/// cannot continue a file name.
fn replace_home(text: &str, home: &str) -> String {
    if home.is_empty() || home == "/" {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(home) {
        let after = &rest[pos + home.len()..];
        let boundary = after
            .chars()
            .next()
            .map(|c| !is_name_char(c))
            .unwrap_or(true);
        out.push_str(&rest[..pos]);
        if boundary {
            out.push('~');
        } else {
            out.push_str(home);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Replace "/home/<name>" for names other than the current
/// user with "/home/user". The current user's folder was
/// already shortened by `replace_home`; a bare
/// "/home/<current>" that survived (a home path the
/// redaction does not know exactly) shortens here too.
/// "/var/home/<name>" (atomic Fedora) reads the same way:
/// the "/home/" inside it matches, so other users become
/// "/var/home/user" and the current user becomes "~".
fn replace_other_homes(text: &str, current: Option<&str>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find("/home/") {
        let after = &rest[pos + "/home/".len()..];
        let name_len = after
            .char_indices()
            .take_while(|(_, c)| is_name_char(*c))
            .last()
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        out.push_str(&rest[..pos]);
        if name_len == 0 {
            out.push_str("/home/");
            rest = after;
            continue;
        }
        let name = &after[..name_len];
        if Some(name) == current {
            out.push('~');
        } else {
            out.push_str("/home/user");
        }
        rest = &after[name_len..];
    }
    out.push_str(rest);
    out
}

/// Replace a word standing on its own boundaries. A letter,
/// digit, or underscore on either side means the name is
/// part of a longer word and stays.
fn replace_word(text: &str, word: &str, replacement: &str) -> String {
    if word.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(word) {
        let before_ok = rest[..pos]
            .chars()
            .next_back()
            .map(|c| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(true);
        let after = &rest[pos + word.len()..];
        let after_ok = after
            .chars()
            .next()
            .map(|c| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(true);
        out.push_str(&rest[..pos]);
        if before_ok && after_ok {
            out.push_str(replacement);
        } else {
            out.push_str(word);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleDistro {
    pub name: String,
    pub id: String,
    pub version_id: String,
    pub family: DistroFamily,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct BundleSeverityCounts {
    pub info: usize,
    pub low: usize,
    pub medium: usize,
    pub high: usize,
    pub critical: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleCategory {
    pub category: ScoreCategory,
    pub weight: f32,
    pub deducted: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleFinding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub family: Family,
    /// Points this finding deducted, after the category
    /// cap. Null when the finding deducts nothing.
    pub points: Option<f32>,
    /// Why the points were deducted. Null like `points`.
    pub reason: Option<String>,
    /// True when `clinic fix <id>` offers a treatment.
    pub fixable: bool,
    pub bytes: Option<u64>,
    pub seconds: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleHealth {
    pub score: u8,
    pub mood: Mood,
    pub findings_total: usize,
    pub findings_by_severity: BundleSeverityCounts,
    pub reclaimable_bytes: u64,
    pub flagged_bytes: u64,
    pub flagged_seconds: f64,
    /// The six score categories in fixed order.
    pub categories: Vec<BundleCategory>,
    /// Findings in checkup order (severity first), at most
    /// the `--top` count.
    pub top_findings: Vec<BundleFinding>,
    pub hidden_findings: usize,
    /// Checks that could not run, with the reason. At most
    /// 10 listed.
    pub skipped: Vec<SkippedCheck>,
    pub skipped_total: usize,
    pub hidden_skipped: usize,
    /// Change lines from the checkup, when it carried any.
    /// Bundle runs record no snapshot, so this is usually
    /// empty and the trend section carries the movement.
    pub changes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleSystem {
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub board: Option<String>,
    pub chassis: Option<String>,
    pub firmware_version: Option<String>,
    pub firmware_date: Option<String>,
    pub virtual_machine: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleDisk {
    pub name: String,
    pub model: Option<String>,
    pub size_bytes: u64,
    pub kind: DiskKind,
    pub holds_system: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleGpu {
    pub name: Option<String>,
    pub vendor: String,
    pub driver: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleMachine {
    pub system: Option<BundleSystem>,
    pub cpu_model: Option<String>,
    pub physical_cores: Option<usize>,
    pub threads: Option<usize>,
    pub max_mhz: Option<u64>,
    pub memory_total_bytes: Option<u64>,
    pub swap_total_bytes: Option<u64>,
    pub kernel_version: Option<String>,
    pub architecture: Option<String>,
    /// Storage devices, system disk first. At most 8.
    pub disks: Vec<BundleDisk>,
    pub disks_total: usize,
    pub hidden_disks: usize,
    pub graphics: Vec<BundleGpu>,
    pub hidden_graphics: usize,
    /// Drive health verdicts from the hardware report.
    /// Additive in schema version 1.
    #[serde(default)]
    pub drive_health: Vec<BundleDriveHealth>,
    /// Battery health summaries. Additive in schema
    /// version 1.
    #[serde(default)]
    pub battery_health: Vec<BundleBatteryHealth>,
    /// The hottest temperature sensor, when any read.
    #[serde(default)]
    pub hottest_sensor: Option<BundleTemp>,
    /// Memory error counters from the memory controller.
    /// Null when the machine exposes none.
    #[serde(default)]
    pub ecc_corrected: Option<u64>,
    #[serde(default)]
    pub ecc_uncorrected: Option<u64>,
    /// Secure Boot state in plain words ("on", "off",
    /// "setup mode (not enforcing)", "not a UEFI
    /// machine", "could not be verified"). Null when
    /// the state was not collected. Additive in schema
    /// version 1.
    #[serde(default)]
    pub secure_boot: Option<String>,
    /// Disk encryption state in plain words
    /// ("encrypted", "not encrypted", "partially
    /// encrypted", "could not be verified"). Null when
    /// the state was not collected. Additive in schema
    /// version 1.
    #[serde(default)]
    pub disk_encryption: Option<String>,
    /// Admin-written udev device rule faults,
    /// counted only: helper paths and rule file
    /// paths stay out of the bundle. Additive in
    /// schema version 1.
    #[serde(default)]
    pub udev_rules_problems: usize,
    /// True when admin-written device rules
    /// quietly never take effect.
    #[serde(default)]
    pub udev_rules_broken: bool,
}

/// One drive's health verdict for the bundle: the verdict
/// and the numbers behind it, no serial numbers (the clinic
/// never reads them).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleDriveHealth {
    pub name: String,
    /// "healthy", "watch", or "replace-soon".
    pub verdict: String,
    pub percentage_used: Option<u64>,
    pub wear_remaining_percent: Option<u64>,
    pub power_on_hours: Option<u64>,
    pub temperature_c: Option<i64>,
}

/// One battery's health summary for the bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleBatteryHealth {
    pub name: String,
    /// Full-charge capacity as a share of design, percent.
    pub health_percent: Option<f64>,
    pub cycles: Option<u64>,
    /// "healthy", "watch", or "replace-soon".
    pub verdict: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct BundleLoad {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
    pub running: u64,
    pub total_tasks: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct BundleMemory {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleTemp {
    pub label: String,
    pub celsius: f64,
}

/// One busy process, by name only. Command lines and
/// arguments never enter the bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleProcess {
    pub name: String,
    /// CPU use as a percentage of one core.
    pub cpu_percent: f64,
    /// CPU use as a share of the whole machine.
    pub cpu_share_percent: f64,
    pub rss_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleNow {
    pub verdict: String,
    pub cpu_busy_percent: Option<f64>,
    pub cpu_cores: Option<usize>,
    pub load: Option<BundleLoad>,
    pub memory: Option<BundleMemory>,
    pub uptime_seconds: Option<u64>,
    pub hottest_temperature: Option<BundleTemp>,
    pub top_cpu: Vec<BundleProcess>,
    pub top_memory: Vec<BundleProcess>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundlePhase {
    pub phase: BootPhaseKind,
    pub seconds: f64,
    pub percent_of_total: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleBootUnit {
    pub unit: String,
    pub seconds: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleBoot {
    pub verdict: String,
    pub total_seconds: Option<f64>,
    /// True when systemd reported phases but no total, as
    /// in containers and virtual machines: the phases are
    /// real, the full power-on time is not known.
    pub partial: bool,
    pub phases: Vec<BundlePhase>,
    pub slowest: Vec<BundleBootUnit>,
    pub failed_units: Vec<String>,
    pub failed_total: usize,
    pub system_state: Option<String>,
    /// Startup mount list problems, counted only: device
    /// identifiers and mount paths stay out of the bundle.
    /// Additive in schema version 1.
    #[serde(default)]
    pub mount_problems: usize,
    /// True when a drive the boot mounts is missing, so the
    /// next boot can stall or drop to emergency mode.
    #[serde(default)]
    pub mount_broken: bool,
    /// Firmware boot entry faults, counted only: entry
    /// labels and loader paths stay out of the bundle.
    /// Additive in schema version 1.
    #[serde(default)]
    pub boot_entry_problems: usize,
    /// True when no firmware boot entry points at a
    /// loader that exists, so the next power-on can
    /// land in the firmware setup.
    #[serde(default)]
    pub boot_entries_broken: bool,
    /// Early-boot image faults, counted only: kernel
    /// versions stay out of the bundle. Additive in
    /// schema version 1.
    #[serde(default)]
    pub initramfs_problems: usize,
    /// True when the running or newest kernel has no
    /// working early-boot image, so the next reboot
    /// can stop before the root disk is found.
    #[serde(default)]
    pub initramfs_broken: bool,
    /// Kernel setting faults, counted only: setting
    /// names and file paths stay out of the bundle.
    /// Additive in schema version 1.
    #[serde(default)]
    pub sysctl_problems: usize,
    /// True when kernel settings written for boot
    /// never take effect.
    #[serde(default)]
    pub sysctl_broken: bool,
    /// Boot module request faults, counted only:
    /// module names and file paths stay out of the
    /// bundle. Additive in schema version 1.
    #[serde(default)]
    pub modules_load_problems: usize,
    /// True when kernel modules requested at boot
    /// never load.
    #[serde(default)]
    pub modules_load_broken: bool,
    /// Encrypted-drive unlock faults, counted only:
    /// target names, device identifiers, and key
    /// paths stay out of the bundle. Additive in
    /// schema version 1.
    #[serde(default)]
    pub crypttab_problems: usize,
    /// True when an encrypted drive set to unlock
    /// at boot will not unlock as written.
    #[serde(default)]
    pub crypttab_broken: bool,
    /// Temporary file rule faults, counted only:
    /// paths, account names, and file paths stay
    /// out of the bundle. Additive in schema
    /// version 1.
    #[serde(default)]
    pub tmpfiles_problems: usize,
    /// True when temporary file rules systemd should
    /// apply at boot or on its cleanup timer never
    /// run.
    #[serde(default)]
    pub tmpfiles_broken: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleServices {
    pub verdict: String,
    pub installed: usize,
    pub running: usize,
    pub running_system: usize,
    pub running_user: usize,
    pub finished: usize,
    pub enabled_at_boot: usize,
    pub enabled_not_running: usize,
    /// Failed service unit names. At most 10.
    pub failed: Vec<String>,
    pub failed_total: usize,
    pub masked: usize,
    /// Whether the enabled services name programs that
    /// exist and can run (the unit-programs check scores
    /// it). Additive in schema version 1; older JSON
    /// loads as unknown.
    #[serde(default)]
    pub unit_programs_state: crate::unit_programs::UnitProgramsState,
    /// Proven enabled-service faults, listed plus
    /// hidden, counted only: unit names and program
    /// paths stay out of the bundle. Additive in schema
    /// version 1; older JSON loads as 0.
    #[serde(default)]
    pub unit_programs_faults: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundlePackage {
    pub name: String,
    pub version: Option<String>,
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundlePackages {
    pub verdict: String,
    pub package_manager: PackageManager,
    pub installed: usize,
    pub size_known: usize,
    pub total_size_bytes: Option<u64>,
    pub manual_count: Option<usize>,
    pub dependency_count: Option<usize>,
    pub foreign_count: Option<usize>,
    pub held_count: Option<usize>,
    pub orphan_count: Option<usize>,
    pub orphan_size_bytes: Option<u64>,
    pub pending_updates: Option<usize>,
    pub security_updates: Option<usize>,
    pub cache_bytes: Option<u64>,
    pub snap_packages: Option<usize>,
    pub flatpak_apps: Option<usize>,
    pub flatpak_runtimes: Option<usize>,
    /// Whether package sources still verify signatures.
    /// Additive in schema version 1; older JSON loads as
    /// unknown.
    #[serde(default)]
    pub trust_state: crate::package_trust::TrustState,
    /// Sources that accept unsigned packages. Additive in
    /// schema version 1; older JSON loads as 0.
    #[serde(default)]
    pub unsigned_sources: usize,
    /// Whether the package manager itself can still work.
    /// Additive in schema version 1; older JSON loads as
    /// unknown.
    #[serde(default)]
    pub package_state: crate::package_state::PackageStateKind,
    /// Bad states in the package database. Additive in
    /// schema version 1; older JSON loads as 0.
    #[serde(default)]
    pub package_state_issues: usize,
    /// The biggest packages, at most 3.
    pub biggest: Vec<BundlePackage>,
}

/// Accounts in aggregate only. No account name, full name,
/// home path, or login host enters the bundle; the counts
/// say what a helper needs to know.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleAccounts {
    pub verdict: String,
    pub accounts_total: usize,
    pub human_accounts: usize,
    pub system_accounts: usize,
    pub root_accounts: usize,
    /// Listed accounts with administrator rights. A floor
    /// when `hidden_users` is above zero.
    pub administrators: usize,
    /// Listed accounts whose shell allows a login. A floor
    /// like `administrators`.
    pub can_log_in: usize,
    pub hidden_users: usize,
    pub empty_passwords: usize,
    pub extra_root_accounts: usize,
    /// Provable account-file faults by kind (the accounts
    /// check scores them). Count only; kinds and names
    /// stay out of the bundle. Older reports without the
    /// field load with zero.
    #[serde(default)]
    pub account_faults: usize,
    /// Accounts sudo lets run any command as root without
    /// a password.
    pub passwordless_root: usize,
    /// Members of container-runtime groups (docker, lxd,
    /// incus-admin) that can control the machine.
    pub root_equivalent_members: usize,
    pub system_login_shells: usize,
    /// Failed logins in the recent records read. Null when
    /// the records could not be read.
    pub failed_logins_sampled: Option<usize>,
    pub shadow_readable: bool,
    pub sudoers_readable: bool,
    /// visudo's verdict on the sudo rules (the sudo-config
    /// check scores it). Additive in schema version 1;
    /// older JSON loads as unknown.
    #[serde(default)]
    pub sudo_config_state: crate::sudo_config::SudoConfigState,
    /// Proven sudo rule faults, listed plus hidden.
    /// Additive in schema version 1; older JSON loads
    /// as 0.
    #[serde(default)]
    pub sudo_config_errors: usize,
    /// Whether the PAM sign-in stacks name modules and
    /// included files that exist (the pam-config check
    /// scores it). Additive in schema version 1; older
    /// JSON loads as unknown.
    #[serde(default)]
    pub pam_config_state: crate::pam_config::PamConfigState,
    /// Proven PAM faults, listed plus hidden. Additive
    /// in schema version 1; older JSON loads as 0.
    #[serde(default)]
    pub pam_config_faults: usize,
    /// System account rule faults, counted only:
    /// account names and file paths stay out of the
    /// bundle. Additive in schema version 1; older
    /// JSON loads as 0.
    #[serde(default)]
    pub sysusers_problems: usize,
    /// True when system account rules systemd should
    /// apply at boot never create what they promise.
    /// Additive in schema version 1; older JSON
    /// loads as false.
    #[serde(default)]
    pub sysusers_broken: bool,
    /// Account setting faults, counted only: source
    /// names, keys, and file paths stay out of the
    /// bundle. Additive in schema version 1; older
    /// JSON loads as 0.
    #[serde(default)]
    pub login_config_problems: usize,
    /// True when an account lookup source or a
    /// new-account default does not work as written.
    /// Additive in schema version 1; older JSON
    /// loads as false.
    #[serde(default)]
    pub login_config_broken: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleAttention {
    pub kind: AttentionKind,
    pub subject: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleNextJob {
    pub unit: String,
    pub schedule_words: Option<String>,
    pub next_run_unix: u64,
    pub next_run_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleScheduled {
    pub verdict: String,
    pub timers: usize,
    pub timers_waiting: usize,
    pub cron_entries: usize,
    pub anacron_entries: usize,
    pub problems: usize,
    /// Cron and anacron jobs that will never run. Additive
    /// in schema version 1; older JSON loads as 0.
    #[serde(default)]
    pub dead_jobs: usize,
    pub attention: Vec<BundleAttention>,
    pub attention_total: usize,
    pub hidden_attention: usize,
    /// The soonest timer run. Null when no timer has a
    /// next run scheduled.
    pub next_job: Option<BundleNextJob>,
    /// One-off `at` jobs waiting. Null when `atq` is not
    /// installed or could not be read.
    pub at_queued: Option<usize>,
}

/// One error group without its message text: unit, count,
/// times, and the clinic's hint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleLogGroup {
    pub unit: String,
    pub count: usize,
    pub worst_priority: u8,
    pub first_seen_unix: Option<u64>,
    pub last_seen_unix: Option<u64>,
    pub hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleBusiest {
    pub unit: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleErrors {
    pub source: LogSource,
    pub window: String,
    pub scanned: usize,
    pub total_errors: usize,
    pub groups: Vec<BundleLogGroup>,
    pub hidden_groups: usize,
    pub busiest: Option<BundleBusiest>,
    /// Log rotation faults: rules naming log paths,
    /// includes, or script programs that do not
    /// exist. Counts only; paths stay out.
    #[serde(default)]
    pub logrotate_problems: usize,
    /// Whether log rotation is broken as written.
    #[serde(default)]
    pub logrotate_broken: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleTrend {
    pub verdict: String,
    pub checkups: usize,
    pub first_score: u8,
    pub latest_score: u8,
    pub score_change: i32,
    pub best_score: u8,
    pub worst_score: u8,
    pub average_score: f64,
    pub span_days: f64,
    pub sparkline: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundlePrivacy {
    /// What never enters the bundle, in plain words.
    pub excluded: Vec<String>,
    /// What is rewritten in the text that remains.
    pub redactions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleReport {
    /// JSON schema version for scripts and CI. Bumped only
    /// when a change breaks existing consumers; see
    /// docs/JSON.md.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub generated_at: String,
    pub clinic_version: String,
    /// One-line summary: "Ready to share". Display text;
    /// use `health.score` and `notes[].level` for logic.
    pub verdict: String,
    pub notes: Vec<Note>,
    pub distro: BundleDistro,
    pub health: BundleHealth,
    pub machine: BundleMachine,
    pub now: BundleNow,
    pub boot: BundleBoot,
    pub services: BundleServices,
    pub packages: BundlePackages,
    pub accounts: BundleAccounts,
    pub scheduled: BundleScheduled,
    pub errors: BundleErrors,
    /// The score trend across recorded checkups. Null with
    /// fewer than two recorded checkups.
    pub trend: Option<BundleTrend>,
    pub privacy: BundlePrivacy,
    /// Parts of the source reports that could not be read,
    /// each prefixed with its section. At most 30 listed.
    pub unavailable: Vec<String>,
    pub unavailable_total: usize,
}

fn default_schema_version() -> u32 {
    1
}

fn finite(x: f64) -> f64 {
    if x.is_finite() {
        x
    } else {
        0.0
    }
}

fn finite_opt(x: Option<f64>) -> Option<f64> {
    x.filter(|v| v.is_finite())
}

fn finite_f32(x: f32) -> f32 {
    if x.is_finite() {
        x
    } else {
        0.0
    }
}

fn count_phrase(n: usize, singular: &str, plural: &str) -> String {
    if n == 1 {
        format!("1 {}", singular)
    } else {
        format!("{} {}", n, plural)
    }
}

/// Collect a bundle for the real system from a checkup
/// report the caller ran. The checkup is the caller's
/// because it needs the check registry and the config;
/// every other section is collected here. Read-only: no
/// snapshot is recorded.
pub fn collect_bundle(report: &Report, options: &BundleOptions) -> BundleReport {
    let vitals = crate::vitals::collect_vitals(&crate::vitals::VitalsOptions {
        top: MAX_PROCESSES,
        sample_ms: 250,
    });
    let hardware = crate::hardware::collect_hardware();
    let boot = crate::boot::collect_boot(&crate::boot::BootOptions { top: MAX_SLOWEST });
    let services = crate::services::collect_services(&crate::services::ServicesOptions::default());
    let packages =
        crate::packages::collect_packages(&crate::packages::PackagesOptions { top: MAX_PACKAGES });
    let users = crate::users::collect_users();
    let jobs = crate::jobs::collect_jobs(&crate::jobs::JobsOptions);
    let logs = crate::logdigest::collect_logs(&crate::logdigest::LogOptions {
        limit: MAX_GROUPS,
        ..crate::logdigest::LogOptions::default()
    });
    let history = crate::history::collect_history(&crate::history::HistoryOptions::default());
    let redaction = Redaction::system(&users);
    build_bundle(
        &BundleInput {
            report,
            vitals: &vitals,
            hardware: &hardware,
            boot: &boot,
            services: &services,
            packages: &packages,
            users: &users,
            jobs: &jobs,
            logs: &logs,
            history: &history,
            now_unix: sys::now_unix(),
        },
        &redaction,
        options,
    )
}

/// Assemble the bundle from its source reports. Pure: the
/// same inputs always give the same bundle.
pub fn build_bundle(
    input: &BundleInput,
    redaction: &Redaction,
    options: &BundleOptions,
) -> BundleReport {
    let r = |text: &str| redaction.redact(text);
    let ro = |text: &Option<String>| text.as_deref().map(&r);
    let report = input.report;

    // Health.
    let mut counts = BundleSeverityCounts::default();
    for f in &report.findings {
        match f.severity {
            Severity::Info => counts.info += 1,
            Severity::Low => counts.low += 1,
            Severity::Medium => counts.medium += 1,
            Severity::High => counts.high += 1,
            Severity::Critical => counts.critical += 1,
        }
    }
    let top = options.top.clamp(1, MAX_FINDINGS);
    let top_findings: Vec<BundleFinding> = report
        .findings
        .iter()
        .take(top)
        .map(|f| BundleFinding {
            id: redaction.redact_id(&f.id),
            title: r(&f.title),
            severity: f.severity,
            family: f.family,
            points: f.deduction.as_ref().map(|d| finite_f32(d.points)),
            reason: f.deduction.as_ref().map(|d| r(&d.reason)),
            fixable: f.fix.is_some(),
            bytes: f.impact.bytes,
            seconds: finite_opt(f.impact.seconds),
        })
        .collect();
    let health = BundleHealth {
        score: report.score.total,
        mood: report.score.mood,
        findings_total: report.findings.len(),
        findings_by_severity: counts,
        reclaimable_bytes: report.reclaimable_bytes(),
        flagged_bytes: report.flagged_bytes(),
        flagged_seconds: finite(report.flagged_seconds()),
        categories: report
            .score
            .categories
            .iter()
            .map(|c| BundleCategory {
                category: c.category,
                weight: finite_f32(c.weight),
                deducted: finite_f32(c.deducted),
            })
            .collect(),
        hidden_findings: report.findings.len() - top_findings.len(),
        top_findings,
        skipped: report
            .skipped
            .iter()
            .take(MAX_SKIPPED)
            .map(|s| SkippedCheck {
                check_id: s.check_id.clone(),
                reason: r(&s.reason),
            })
            .collect(),
        skipped_total: report.skipped.len(),
        hidden_skipped: report.skipped.len().saturating_sub(MAX_SKIPPED),
        changes: report
            .changes
            .iter()
            .take(MAX_CHANGES)
            .map(|c| r(c))
            .collect(),
    };

    // Machine.
    let hw = input.hardware;
    let machine = BundleMachine {
        system: hw.system.as_ref().map(|s| BundleSystem {
            vendor: ro(&s.vendor),
            product: ro(&s.product),
            board: ro(&s.board),
            chassis: ro(&s.chassis),
            firmware_version: ro(&s.firmware_version),
            firmware_date: ro(&s.firmware_date),
            virtual_machine: ro(&s.virtual_machine),
        }),
        cpu_model: hw.cpu.as_ref().and_then(|c| ro(&c.model)),
        physical_cores: hw.cpu.as_ref().and_then(|c| c.physical_cores),
        threads: hw.cpu.as_ref().map(|c| c.threads),
        max_mhz: hw.cpu.as_ref().and_then(|c| c.max_mhz),
        memory_total_bytes: hw.memory.as_ref().map(|m| m.total_bytes),
        swap_total_bytes: hw.memory.as_ref().map(|m| m.swap_total_bytes),
        kernel_version: hw.kernel.as_ref().map(|k| r(&k.version)),
        architecture: hw.kernel.as_ref().and_then(|k| ro(&k.architecture)),
        disks: hw
            .disks
            .iter()
            .take(MAX_DISKS)
            .map(|d| BundleDisk {
                name: r(&d.name),
                model: ro(&d.model),
                size_bytes: d.size_bytes,
                kind: d.kind,
                holds_system: d.holds_system,
            })
            .collect(),
        disks_total: hw.disks.len() + hw.hidden_disks,
        hidden_disks: hw.hidden_disks + hw.disks.len().saturating_sub(MAX_DISKS),
        graphics: hw
            .graphics
            .iter()
            .take(MAX_GRAPHICS)
            .map(|g| BundleGpu {
                name: ro(&g.name),
                vendor: r(&g.vendor),
                driver: ro(&g.driver),
            })
            .collect(),
        hidden_graphics: hw.hidden_graphics + hw.graphics.len().saturating_sub(MAX_GRAPHICS),
        drive_health: hw
            .health
            .drives
            .iter()
            .take(MAX_DISKS)
            .map(|d| BundleDriveHealth {
                name: r(&d.name),
                verdict: d.verdict.as_str().to_string(),
                percentage_used: d.percentage_used,
                wear_remaining_percent: d.wear_remaining_percent,
                power_on_hours: d.power_on_hours,
                temperature_c: d.temperature_c,
            })
            .collect(),
        battery_health: hw
            .health
            .batteries
            .iter()
            .map(|b| BundleBatteryHealth {
                name: r(&b.name),
                health_percent: b.health_percent.map(finite),
                cycles: b.cycles,
                verdict: b.verdict.as_str().to_string(),
            })
            .collect(),
        hottest_sensor: hw.health.thermals.hottest().map(|t| BundleTemp {
            label: r(&t.label),
            celsius: finite(t.celsius),
        }),
        ecc_corrected: hw.health.memory.as_ref().and_then(|m| m.ecc_corrected),
        ecc_uncorrected: hw.health.memory.as_ref().and_then(|m| m.ecc_uncorrected),
        secure_boot: if hw.secure_boot.detail == crate::secure_boot::NOT_COLLECTED {
            None
        } else {
            Some(hw.secure_boot.state.label().to_string())
        },
        disk_encryption: if hw.disk_encryption.detail == crate::disk_encryption::NOT_COLLECTED {
            None
        } else {
            Some(hw.disk_encryption.state.label().to_string())
        },
        udev_rules_problems: hw.udev_rules.fault_count(),
        udev_rules_broken: hw.udev_rules.state == crate::udev_rules::UdevRulesState::Broken,
    };

    // Right now.
    let v = input.vitals;
    let process = |p: &crate::vitals::ProcessInfo| BundleProcess {
        name: r(&p.name),
        cpu_percent: finite(p.cpu_percent),
        cpu_share_percent: finite(p.cpu_share_percent),
        rss_bytes: p.rss_bytes,
    };
    let now = BundleNow {
        verdict: r(&v.verdict),
        cpu_busy_percent: v.cpu.as_ref().map(|c| finite(c.busy_percent)),
        cpu_cores: v.cpu.as_ref().map(|c| c.cores),
        load: v.load.map(|l| BundleLoad {
            one: finite(l.one),
            five: finite(l.five),
            fifteen: finite(l.fifteen),
            running: l.running,
            total_tasks: l.total_tasks,
        }),
        memory: v.memory.as_ref().map(|m| BundleMemory {
            total_bytes: m.total_bytes,
            available_bytes: m.available_bytes,
            used_bytes: m.used_bytes,
            swap_total_bytes: m.swap_total_bytes,
            swap_used_bytes: m.swap_used_bytes,
        }),
        uptime_seconds: v.uptime_seconds,
        hottest_temperature: v
            .temperatures
            .iter()
            .filter(|t| t.celsius.is_finite())
            .max_by(|a, b| {
                a.celsius
                    .partial_cmp(&b.celsius)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|t| BundleTemp {
                label: r(&t.label),
                celsius: t.celsius,
            }),
        top_cpu: v.top_cpu.iter().take(MAX_PROCESSES).map(process).collect(),
        top_memory: v
            .top_memory
            .iter()
            .take(MAX_PROCESSES)
            .map(process)
            .collect(),
    };

    // Boot.
    let b = input.boot;
    let boot = BundleBoot {
        verdict: r(&b.verdict),
        total_seconds: finite_opt(b.total_seconds),
        partial: b.total_seconds.is_none() && !b.phases.is_empty(),
        phases: b
            .phases
            .iter()
            .map(|p| BundlePhase {
                phase: p.phase,
                seconds: finite(p.seconds),
                percent_of_total: finite(p.percent_of_total),
            })
            .collect(),
        slowest: b
            .slowest
            .iter()
            .take(MAX_SLOWEST)
            .map(|u| BundleBootUnit {
                unit: r(&u.unit),
                seconds: finite(u.seconds),
            })
            .collect(),
        failed_units: b
            .failed_units
            .iter()
            .take(MAX_FAILED)
            .map(|u| r(u))
            .collect(),
        failed_total: b.failed_units.len(),
        system_state: ro(&b.system_state),
        mount_problems: b.mount_table.problems.len() + b.mount_table.problems_hidden,
        mount_broken: b.mount_table.state == crate::mount_table::MountTableState::Broken,
        boot_entry_problems: b
            .boot_entries
            .entries
            .iter()
            .filter(|e| {
                matches!(
                    e.status,
                    crate::boot_entries::BootEntryStatus::Missing
                        | crate::boot_entries::BootEntryStatus::Dangling
                )
            })
            .count(),
        boot_entries_broken: b.boot_entries.state == crate::boot_entries::BootEntriesState::Broken,
        initramfs_problems: b.initramfs.fault_count(),
        initramfs_broken: b.initramfs.state == crate::initramfs::InitramfsState::Broken,
        sysctl_problems: b.sysctl_config.fault_count(),
        sysctl_broken: b.sysctl_config.state == crate::sysctl_config::SysctlConfigState::Broken,
        modules_load_problems: b.modules_load.fault_count(),
        modules_load_broken: b.modules_load.state == crate::modules_load::ModulesLoadState::Broken,
        crypttab_problems: b.crypttab.fault_count(),
        crypttab_broken: b.crypttab.state == crate::crypttab::CrypttabState::Broken,
        tmpfiles_problems: b.tmpfiles.fault_count(),
        tmpfiles_broken: b.tmpfiles.state == crate::tmpfiles::TmpfilesState::Broken,
    };

    // Services.
    let s = input.services;
    let services = BundleServices {
        verdict: r(&s.verdict),
        installed: s.summary.installed,
        running: s.summary.running,
        running_system: s.summary.running_system,
        running_user: s.summary.running_user,
        finished: s.summary.finished,
        enabled_at_boot: s.summary.enabled_at_boot,
        enabled_not_running: s.summary.enabled_not_running,
        failed: s
            .failed
            .iter()
            .take(MAX_FAILED)
            .map(|e| r(&e.unit))
            .collect(),
        failed_total: s.summary.failed,
        masked: s.summary.masked,
        unit_programs_state: s.unit_programs.state,
        unit_programs_faults: s.unit_programs.fault_count(),
    };

    // Packages.
    let p = input.packages;
    let packages = BundlePackages {
        verdict: r(&p.verdict),
        package_manager: p.package_manager,
        installed: p.summary.installed,
        size_known: p.summary.size_known,
        total_size_bytes: p.summary.total_size_bytes,
        manual_count: p.summary.manual_count,
        dependency_count: p.summary.dependency_count,
        foreign_count: p.summary.foreign_count,
        held_count: p.summary.held_count,
        orphan_count: p.summary.orphan_count,
        orphan_size_bytes: p.summary.orphan_size_bytes,
        pending_updates: p.summary.pending_updates,
        security_updates: p.summary.security_updates,
        cache_bytes: p.summary.cache_bytes,
        snap_packages: p.summary.snap_packages,
        flatpak_apps: p.summary.flatpak_apps,
        flatpak_runtimes: p.summary.flatpak_runtimes,
        trust_state: p.trust.state,
        unsigned_sources: p.trust.offense_count(),
        package_state: p.state.state,
        package_state_issues: p.state.issue_count(),
        biggest: p
            .biggest
            .iter()
            .take(MAX_PACKAGES)
            .map(|e| BundlePackage {
                name: r(&e.name),
                version: ro(&e.version),
                size_bytes: e.size_bytes,
            })
            .collect(),
    };

    // Accounts, in aggregate only.
    let u = input.users;
    let accounts = BundleAccounts {
        verdict: r(&u.verdict),
        accounts_total: u.accounts_total,
        human_accounts: u.human_accounts,
        system_accounts: u.system_accounts,
        root_accounts: u.root_accounts,
        administrators: u.users.iter().filter(|e| e.is_administrator).count(),
        can_log_in: u.users.iter().filter(|e| e.can_log_in).count(),
        hidden_users: u.hidden_users,
        empty_passwords: u.empty_password_accounts.len(),
        extra_root_accounts: u.extra_root_accounts.len(),
        account_faults: u.faults.len(),
        passwordless_root: u
            .users
            .iter()
            .filter(|e| e.passwordless_root == Some(true))
            .count(),
        root_equivalent_members: u.root_equivalent_group_members.len(),
        system_login_shells: u.system_login_shells.len() + u.hidden_system_login_shells,
        failed_logins_sampled: u.failed_logins.as_ref().map(|f| f.sampled),
        shadow_readable: u.shadow_readable,
        sudoers_readable: u.sudoers_readable,
        sudo_config_state: u.sudo_config.state,
        sudo_config_errors: u.sudo_config.error_count(),
        pam_config_state: u.pam_config.state,
        pam_config_faults: u.pam_config.fault_count(),
        sysusers_problems: u.sysusers.fault_count(),
        sysusers_broken: u.sysusers.state == crate::sysusers::SysusersState::Broken,
        login_config_problems: u.login_config.fault_count(),
        login_config_broken: u.login_config.state == crate::login_config::LoginConfigState::Broken,
    };

    // Scheduled jobs.
    let j = input.jobs;
    let next_job = j
        .timers
        .iter()
        .filter_map(|t| t.next_run_unix.map(|unix| (unix, t)))
        .min_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.unit.cmp(&b.1.unit)))
        .map(|(unix, t)| BundleNextJob {
            unit: r(&t.unit),
            schedule_words: ro(&t.schedule_words),
            next_run_unix: unix,
            next_run_at: t
                .next_run_at
                .clone()
                .unwrap_or_else(|| sys::format_datetime_z(unix)),
        });
    let scheduled = BundleScheduled {
        verdict: r(&j.verdict),
        timers: j.summary.timers,
        timers_waiting: j.summary.timers_waiting,
        cron_entries: j.summary.cron_entries,
        anacron_entries: j.summary.anacron_entries,
        problems: j.summary.problems,
        dead_jobs: j.summary.dead_jobs,
        attention: j
            .attention
            .iter()
            .take(MAX_ATTENTION)
            .map(|a| BundleAttention {
                kind: a.kind,
                subject: r(&a.subject),
            })
            .collect(),
        attention_total: j.summary.attention,
        hidden_attention: j.hidden_attention + j.attention.len().saturating_sub(MAX_ATTENTION),
        next_job,
        at_queued: j.at_queue.as_ref().map(|q| q.queued),
    };

    // Recent errors, without message text.
    let l = input.logs;
    let errors = BundleErrors {
        source: l.source,
        window: r(&l.window),
        scanned: l.scanned,
        total_errors: l.total_errors,
        groups: l
            .groups
            .iter()
            .take(MAX_GROUPS)
            .map(|g| BundleLogGroup {
                unit: r(&g.unit),
                count: g.count,
                worst_priority: g.worst_priority,
                first_seen_unix: g.first_seen_unix,
                last_seen_unix: g.last_seen_unix,
                hint: r(&g.hint),
            })
            .collect(),
        hidden_groups: l.hidden_groups + l.groups.len().saturating_sub(MAX_GROUPS),
        busiest: l.busiest_unit.as_ref().map(|b| BundleBusiest {
            unit: r(&b.unit),
            count: b.count,
        }),
        logrotate_problems: l.logrotate.fault_count(),
        logrotate_broken: l.logrotate.state == crate::logrotate::LogrotateState::Broken,
    };

    // Trend.
    let trend = input.history.summary.as_ref().map(|s| BundleTrend {
        verdict: r(&input.history.verdict),
        checkups: input.history.checkups_count,
        first_score: s.first_score,
        latest_score: s.latest_score,
        score_change: s.score_change,
        best_score: s.best_score,
        worst_score: s.worst_score,
        average_score: finite(s.average_score),
        span_days: finite(s.span_days),
        sparkline: input.history.sparkline.clone(),
    });

    // Notes: the bundle's own read, look items first.
    let mut notes: Vec<Note> = Vec::new();
    let serious = counts.high + counts.critical;
    if serious > 0 {
        notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "{} high or critical. They lead the health section.",
                count_phrase(serious, "finding is", "findings are")
            ),
        });
    }
    if services.failed_total > 0 {
        notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "{} failed. The services section names them.",
                count_phrase(services.failed_total, "service is", "services are")
            ),
        });
    }
    if let Some(t) = &trend {
        if t.score_change <= -5 {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "The score trend is declining: {} to {} across {} recorded checkups.",
                    t.first_score, t.latest_score, t.checkups
                ),
            });
        }
    }
    if let Some(security) = packages.security_updates {
        if security > 0 {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "{} waiting in the local package lists.",
                    count_phrase(security, "security update is", "security updates are")
                ),
            });
        }
    }
    if packages.unsigned_sources > 0 {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "{} unsigned packages, so updates from {} install without proof of where they came from. `clinic packages` names each source.",
                count_phrase(
                    packages.unsigned_sources,
                    "package source accepts",
                    "package sources accept"
                ),
                if packages.unsigned_sources == 1 {
                    "it"
                } else {
                    "them"
                }
            ),
        });
    }
    if scheduled.dead_jobs > 0 {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "{} to run a program that does not exist or sit on a line cron skips, so {} never happens. `clinic jobs` names each one.",
                count_phrase(
                    scheduled.dead_jobs,
                    "scheduled job is set",
                    "scheduled jobs are set"
                ),
                if scheduled.dead_jobs == 1 {
                    "its work"
                } else {
                    "their work"
                }
            ),
        });
    }
    notes.push(Note {
        level: NoteLevel::Good,
        text: "Assembled locally from the checkup and the read-only tools. Nothing was sent anywhere; the privacy section lists what is left out.".to_string(),
    });

    // Unavailable, prefixed by section.
    let mut unavailable_all: Vec<String> = Vec::new();
    let sections: [(&str, &Vec<String>); 9] = [
        ("vitals", &v.unavailable),
        ("hardware", &hw.unavailable),
        ("boot", &b.unavailable),
        ("services", &s.unavailable),
        ("packages", &p.unavailable),
        ("users", &u.unavailable),
        ("jobs", &j.unavailable),
        ("logs", &l.unavailable),
        ("history", &input.history.unavailable),
    ];
    for (section, reasons) in sections {
        for reason in reasons {
            unavailable_all.push(format!("{}: {}", section, r(reason)));
        }
    }
    let unavailable_total = unavailable_all.len();
    unavailable_all.truncate(MAX_UNAVAILABLE);

    BundleReport {
        schema_version: default_schema_version(),
        generated_at_unix: input.now_unix,
        generated_at: sys::format_datetime_z(input.now_unix),
        clinic_version: env!("CARGO_PKG_VERSION").to_string(),
        verdict: "Ready to share".to_string(),
        notes,
        distro: BundleDistro {
            name: r(&report.distro.name),
            id: report.distro.id.clone(),
            version_id: report.distro.version_id.clone(),
            family: report.distro.family,
        },
        health,
        machine,
        now,
        boot,
        services,
        packages,
        accounts,
        scheduled,
        errors,
        trend,
        privacy: BundlePrivacy {
            excluded: vec![
                "Hardware serial numbers and UUIDs (the clinic never reads them)".to_string(),
                "Password hashes and password contents (accounts appear as counts only)"
                    .to_string(),
                "Account names, full names, home paths, and login hosts".to_string(),
                "Process command lines and arguments (processes appear by name only)".to_string(),
                "Log message text (error groups carry unit, count, times, and hint only)"
                    .to_string(),
                "Network addresses and connections (the bundle has no network section)".to_string(),
                "Contents of your files".to_string(),
            ],
            redactions: vec![
                "Home paths shortened to ~".to_string(),
                "Other home folders shown as /home/user".to_string(),
                "Account names in the remaining text replaced with user".to_string(),
                "Account names inside finding ids replaced the same way".to_string(),
            ],
        },
        unavailable: unavailable_all,
        unavailable_total,
    }
}

/// A rich deterministic fixture for the bundle tests and
/// the JSON contract tests: every section populated, with
/// private strings planted where redaction must catch them.
#[cfg(test)]
pub(crate) fn fixture_health() -> crate::hwhealth::HardwareHealth {
    use crate::hwhealth::{
        BatteryHealth, DriveHealthReport, HealthVerdict, MemoryHealth, TempSensor, ThermalHealth,
    };
    crate::hwhealth::HardwareHealth {
        drives: vec![DriveHealthReport {
            name: "nvme0n1".to_string(),
            model: Some("Fixture NVMe".to_string()),
            verdict: HealthVerdict::Watch,
            reasons: vec!["the drive has used 85% of its rated write life".to_string()],
            percentage_used: Some(85),
            tbw_written: Some("120 TB".to_string()),
            power_on_hours: Some(9000),
            temperature_c: Some(44),
            reallocated: None,
            pending: None,
            wear_remaining_percent: None,
            media_errors: Some(0),
            available_spare: Some(100),
            power_cycles: Some(300),
            unsafe_shutdowns: Some(2),
        }],
        batteries: vec![BatteryHealth {
            name: "BAT0".to_string(),
            model: Some("FixtureCell".to_string()),
            health_percent: Some(75.0),
            full_display: Some("42.0 Wh".to_string()),
            design_display: Some("56.0 Wh".to_string()),
            cycles: Some(812),
            charge_percent: Some(64),
            status: Some("Discharging".to_string()),
            failure: None,
            verdict: HealthVerdict::Watch,
            reasons: vec!["holds 75.0% of its design capacity".to_string()],
        }],
        thermals: ThermalHealth {
            sensors: vec![TempSensor {
                label: "coretemp Core 0".to_string(),
                celsius: 62.0,
                crit_celsius: Some(100.0),
                kind: crate::hwhealth::SensorKind::Cpu,
                state: crate::hwhealth::TempState::Normal,
            }],
            fans: vec![],
            verdict: crate::hwhealth::TempState::Normal,
            reasons: vec![],
        },
        memory: Some(MemoryHealth {
            total_bytes: 16_000_000_000,
            available_bytes: 8_000_000_000,
            swap_total_bytes: 4_000_000_000,
            swap_used_bytes: 0,
            ecc_corrected: Some(3),
            ecc_uncorrected: Some(0),
            verdict: HealthVerdict::Watch,
            reasons: vec!["the memory controller has corrected 3 memory errors".to_string()],
        }),
        gpus: vec![],
        unavailable: vec![],
    }
}

#[cfg(test)]
pub(crate) fn fixture_bundle() -> BundleReport {
    let f = fixture_reports();
    build_bundle(
        &BundleInput {
            report: &f.report,
            vitals: &f.vitals,
            hardware: &f.hardware,
            boot: &f.boot,
            services: &f.services,
            packages: &f.packages,
            users: &f.users,
            jobs: &f.jobs,
            logs: &f.logs,
            history: &f.history,
            now_unix: 1_796_601_600,
        },
        &fixture_redaction(),
        &BundleOptions::default(),
    )
}

#[cfg(test)]
pub(crate) fn fixture_redaction() -> Redaction {
    Redaction {
        home: Some("/home/mehdi".to_string()),
        usernames: vec!["alice".to_string(), "mehdi".to_string()],
    }
}

#[cfg(test)]
pub(crate) struct FixtureReports {
    pub report: Report,
    pub vitals: VitalsReport,
    pub hardware: HardwareReport,
    pub boot: BootReport,
    pub services: ServicesReport,
    pub packages: PackagesReport,
    pub users: UsersReport,
    pub jobs: JobsReport,
    pub logs: LogDigest,
    pub history: HistoryReport,
}

#[cfg(test)]
pub(crate) fn fixture_reports() -> FixtureReports {
    use crate::boot::{BootPhase, BootUnit};
    use crate::distro::DistroInfo;
    use crate::finding::{Deduction, Finding, Impact};
    use crate::fix::{FixPlan, Safety};
    use crate::hardware::{CpuHw, DiskInfo, GpuInfo, KernelInfo, MemoryHw, SystemInfo};
    use crate::history::{CheckupPoint, HistorySummary};
    use crate::jobs::{AtQueue, AttentionItem, JobsSummary, TimerJob};
    use crate::logdigest::{BusiestUnit, LogGroup};
    use crate::packages::{PackageEntry, PackagesSummary};
    use crate::scoring::ScoreReport;
    use crate::services::{ServiceEntry, ServiceScope, ServiceState, ServicesSummary};
    use crate::users::{
        FailedLogins, PasswordStatus, RootEquivalentMember, SystemShellEntry, UserEntry,
    };
    use crate::vitals::{CpuInfo, LoadInfo, MemoryInfo, ProcessInfo, TempReading};

    let mut findings = vec![
        Finding::new(
            "smart-fail",
            "smart-health",
            Family::Disk,
            "Drive reports failing health",
            "The drive says it is failing.",
            Severity::Critical,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::DiskPressure,
            8.0,
            "Drive verdict FAILED on the root filesystem",
        )),
        Finding::new(
            "artifact-home-mehdi-videos-1a2b3c4d",
            "giant-files",
            Family::Disk,
            "Giant file at /home/mehdi/Videos/old.mkv",
            "A large file has sat untouched.",
            Severity::High,
        )
        .with_impact(Impact::bytes(5_000_000_000))
        .with_deduction(Deduction::new(
            ScoreCategory::ReclaimableJunk,
            3.0,
            "5.0 GB untouched in /home/mehdi/Videos",
        ))
        .with_fix(FixPlan::new("Move to trash", Safety::Safe, vec![])),
        Finding::new(
            "journal-size",
            "journal",
            Family::Disk,
            "System journal is 4.2 GB",
            "The journal is over its cap.",
            Severity::Medium,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::DiskPressure,
            2.0,
            "Journal over cap",
        ))
        .with_fix(FixPlan::new("Vacuum journal", Safety::Confirm, vec![])),
    ];
    for n in 4..=10 {
        findings.push(Finding::new(
            format!("filler-{}", n),
            "filler",
            Family::Hygiene,
            format!("Filler finding {}", n),
            "A small observation.",
            Severity::Low,
        ));
    }
    let score = ScoreReport::compute(&findings);
    let report = Report {
        schema_version: 1,
        generated_at_unix: 1_796_601_600,
        generated_at: sys::format_datetime_z(1_796_601_600),
        distro: DistroInfo {
            id: "ubuntu".to_string(),
            name: "Ubuntu".to_string(),
            version_id: "24.04".to_string(),
            family: DistroFamily::Debian,
            support_end: None,
        },
        score,
        findings,
        skipped: (1..=12)
            .map(|n| SkippedCheck {
                check_id: format!("check-{}", n),
                reason: "tool missing in /home/mehdi/bin".to_string(),
            })
            .collect(),
        changes: vec![
            "Score 80 -> 84 since last checkup".to_string(),
            "Folder /home/mehdi/workspace grew by 1.0 GB".to_string(),
        ],
    };

    let vitals = VitalsReport {
        schema_version: 1,
        generated_at_unix: 1_796_601_600,
        generated_at: sys::format_datetime_z(1_796_601_600),
        verdict: "Worth a look".to_string(),
        notes: vec![],
        cpu: Some(CpuInfo {
            model: Some("Fixture CPU".to_string()),
            cores: 4,
            busy_percent: 42.0,
            user_percent: 30.0,
            system_percent: 10.0,
            iowait_percent: 2.0,
            sample_ms: 250,
        }),
        memory: Some(MemoryInfo {
            total_bytes: 16_000_000_000,
            available_bytes: 8_000_000_000,
            used_bytes: 7_000_000_000,
            cached_bytes: 1_000_000_000,
            swap_total_bytes: 2_000_000_000,
            swap_used_bytes: 100_000_000,
        }),
        load: Some(LoadInfo {
            one: 1.5,
            five: 1.0,
            fifteen: 0.5,
            running: 2,
            total_tasks: 300,
        }),
        uptime_seconds: Some(7200),
        pressure: None,
        temperatures: vec![
            TempReading {
                label: "Core 0".to_string(),
                celsius: 71.0,
            },
            TempReading {
                label: "Core 1".to_string(),
                celsius: 65.0,
            },
        ],
        top_cpu: vec![ProcessInfo {
            pid: 42,
            name: "fixture".to_string(),
            command: "fixture --token secret123".to_string(),
            cpu_percent: 80.0,
            cpu_share_percent: 20.0,
            rss_bytes: 1000,
            threads: 2,
            state: "running".to_string(),
        }],
        top_memory: vec![ProcessInfo {
            pid: 43,
            name: "bigapp".to_string(),
            command: "/home/mehdi/bin/bigapp --flag".to_string(),
            cpu_percent: 5.0,
            cpu_share_percent: 1.0,
            rss_bytes: 2_000_000_000,
            threads: 4,
            state: "running".to_string(),
        }],
        unavailable: vec!["pressure: not reported by this kernel".to_string()],
    };

    let mut disks = vec![
        DiskInfo {
            name: "nvme0n1".to_string(),
            model: Some("Fixture NVMe".to_string()),
            size_bytes: 512_000_000_000,
            kind: DiskKind::Nvme,
            removable: false,
            holds_system: true,
        },
        DiskInfo {
            name: "sda".to_string(),
            model: Some("Fixture HDD".to_string()),
            size_bytes: 1_000_000_000_000,
            kind: DiskKind::Hdd,
            removable: false,
            holds_system: false,
        },
    ];
    for n in 0..8 {
        disks.push(DiskInfo {
            name: format!("vd{}", n),
            model: None,
            size_bytes: 10_000_000_000,
            kind: DiskKind::Virtual,
            removable: false,
            holds_system: false,
        });
    }
    let hardware = HardwareReport {
        schema_version: 1,
        generated_at_unix: 1_796_601_600,
        generated_at: sys::format_datetime_z(1_796_601_600),
        verdict: "Worth a look".to_string(),
        notes: vec![],
        system: Some(SystemInfo {
            vendor: Some("Fixture Inc".to_string()),
            product: Some("FixtureBox 15".to_string()),
            board: Some("FixtureBoard".to_string()),
            chassis: Some("Laptop".to_string()),
            firmware_version: Some("1.2.3".to_string()),
            firmware_date: Some("2019-05-01".to_string()),
            virtual_machine: None,
        }),
        cpu: Some(CpuHw {
            model: Some("Fixture i5".to_string()),
            physical_cores: Some(4),
            threads: 8,
            max_mhz: Some(4200),
        }),
        memory: Some(MemoryHw {
            total_bytes: 16_000_000_000,
            swap_total_bytes: 2_000_000_000,
        }),
        kernel: Some(KernelInfo {
            version: "6.8.0-45-generic".to_string(),
            architecture: Some("x86_64".to_string()),
        }),
        disks,
        hidden_disks: 2,
        graphics: (0..5)
            .map(|n| GpuInfo {
                name: Some(format!("Fixture GPU {}", n)),
                vendor: "NVIDIA".to_string(),
                vendor_id: "0x10de".to_string(),
                device_id: "0x2206".to_string(),
                driver: Some("nvidia".to_string()),
                note: None,
            })
            .collect(),
        hidden_graphics: 1,
        unavailable: vec!["memory slots: needs administrator access".to_string()],
        health: fixture_health(),
        secure_boot: crate::secure_boot::SecureBootSummary {
            state: crate::secure_boot::SecureBootState::Enforcing,
            secure_boot_enabled: Some(true),
            setup_mode: Some(false),
            container: false,
            detail: "Secure Boot is on".to_string(),
        },
        disk_encryption: crate::disk_encryption::DiskEncryptionSummary {
            state: crate::disk_encryption::EncryptionVerdict::Encrypted,
            system: crate::disk_encryption::EncryptionVerdict::Encrypted,
            home: None,
            swap: crate::disk_encryption::SwapEncryption::Encrypted,
            virtual_machine: false,
            container: false,
            detail: "the system filesystem is encrypted".to_string(),
        },
        udev_rules: crate::udev_rules::UdevRulesSummary {
            state: crate::udev_rules::UdevRulesState::Broken,
            faults: vec![
                crate::udev_rules::UdevRulesFault {
                    kind: crate::udev_rules::UdevRulesFaultKind::ProgramMissing,
                    file: "/etc/udev/rules.d/99-device.rules".to_string(),
                    line: Some(2),
                    subject: Some("/usr/local/bin/gone-helper".to_string()),
                    detail: "runs a helper program that does not exist.".to_string(),
                },
                crate::udev_rules::UdevRulesFault {
                    kind: crate::udev_rules::UdevRulesFaultKind::IgnoredFile,
                    file: "/etc/udev/rules.d/98-device".to_string(),
                    line: Some(1),
                    subject: Some("SUBSYSTEM".to_string()),
                    detail: "the loader never reads this file.".to_string(),
                },
            ],
            hidden_faults: 0,
            helpers_checked: 3,
            files_checked: 2,
            unjudgeable: 0,
            detail: "broken".to_string(),
        },
    };

    let boot = BootReport {
        schema_version: 1,
        generated_at_unix: 1_796_601_600,
        generated_at: sys::format_datetime_z(1_796_601_600),
        verdict: "Slow boot".to_string(),
        notes: vec![],
        total_seconds: None,
        phases: vec![
            BootPhase {
                phase: BootPhaseKind::Kernel,
                seconds: 2.0,
                percent_of_total: 20.0,
                explanation: "kernel".to_string(),
            },
            BootPhase {
                phase: BootPhaseKind::Userspace,
                seconds: 8.0,
                percent_of_total: 80.0,
                explanation: "services".to_string(),
            },
        ],
        target: Some("graphical.target".to_string()),
        target_reached_seconds: Some(8.0),
        system_state: Some("degraded".to_string()),
        slowest: vec![
            BootUnit {
                unit: "NetworkManager-wait-online.service".to_string(),
                seconds: 9.0,
                percent_of_userspace: 90.0,
                note: None,
            },
            BootUnit {
                unit: "cups.service".to_string(),
                seconds: 2.0,
                percent_of_userspace: 20.0,
                note: None,
            },
            BootUnit {
                unit: "sshd.service".to_string(),
                seconds: 1.0,
                percent_of_userspace: 10.0,
                note: None,
            },
            BootUnit {
                unit: "extra.service".to_string(),
                seconds: 0.5,
                percent_of_userspace: 5.0,
                note: None,
            },
        ],
        hidden_units: 0,
        units_measured: 4,
        critical_chain: vec![],
        failed_units: vec!["sshd.service".to_string(), "broken.service".to_string()],
        mount_table: crate::mount_table::MountTableSummary::default(),
        boot_entries: crate::boot_entries::BootEntriesSummary::default(),
        initramfs: crate::initramfs::InitramfsSummary {
            state: crate::initramfs::InitramfsState::Broken,
            kernels_total: 2,
            kernels_paired: 1,
            faults: vec![crate::initramfs::InitramfsFault {
                kind: crate::initramfs::InitramfsFaultKind::MissingImage,
                kernel_file: "vmlinuz-6.8.0-45-generic".to_string(),
                kernel: "6.8.0-45-generic".to_string(),
                image_file: Some("initrd.img-6.8.0-45-generic".to_string()),
                running: false,
                newest: true,
                detail: "missing".to_string(),
            }],
            hidden_faults: 0,
            container: false,
            detail: "broken".to_string(),
        },
        sysctl_config: crate::sysctl_config::SysctlConfigSummary {
            state: crate::sysctl_config::SysctlConfigState::Broken,
            faults: vec![
                crate::sysctl_config::SysctlFault {
                    kind: crate::sysctl_config::SysctlFaultKind::UnknownKey,
                    file: "/etc/sysctl.d/10-tuning.conf".to_string(),
                    line: Some(3),
                    subject: Some("kernel.hostnme".to_string()),
                    detail: "names a setting this kernel does not have.".to_string(),
                },
                crate::sysctl_config::SysctlFault {
                    kind: crate::sysctl_config::SysctlFaultKind::IgnoredFile,
                    file: "/etc/sysctl.d/20-tuning".to_string(),
                    line: Some(1),
                    subject: Some("kernel.hostname".to_string()),
                    detail: "the loader never reads this file.".to_string(),
                },
            ],
            hidden_faults: 0,
            settings_checked: 4,
            files_checked: 2,
            unjudgeable: 0,
            detail: "broken".to_string(),
        },
        modules_load: crate::modules_load::ModulesLoadSummary {
            state: crate::modules_load::ModulesLoadState::Broken,
            faults: vec![
                crate::modules_load::ModulesLoadFault {
                    kind: crate::modules_load::ModulesLoadFaultKind::UnknownModule,
                    file: "/etc/modules-load.d/10-net.conf".to_string(),
                    line: Some(2),
                    subject: Some("wiregaurd".to_string()),
                    detail: "requests a module this kernel does not have.".to_string(),
                },
                crate::modules_load::ModulesLoadFault {
                    kind: crate::modules_load::ModulesLoadFaultKind::IgnoredFile,
                    file: "/etc/modules-load.d/20-net".to_string(),
                    line: Some(1),
                    subject: Some("wireguard".to_string()),
                    detail: "the loader never reads this file.".to_string(),
                },
            ],
            hidden_faults: 0,
            modules_checked: 3,
            files_checked: 2,
            unjudgeable: 0,
            kernel_release: Some("6.8.0-45-generic".to_string()),
            detail: "broken".to_string(),
        },
        crypttab: crate::crypttab::CrypttabSummary {
            state: crate::crypttab::CrypttabState::Broken,
            faults: vec![
                crate::crypttab::CrypttabFault {
                    kind: crate::crypttab::CrypttabFaultKind::MissingDevice,
                    line: 1,
                    target: Some("data".to_string()),
                    subject: Some("UUID=9999-zzzz".to_string()),
                    mode: None,
                    exposure: None,
                    detail: "names a device that is not present.".to_string(),
                },
                crate::crypttab::CrypttabFault {
                    kind: crate::crypttab::CrypttabFaultKind::MissingKeyFile,
                    line: 2,
                    target: Some("vault".to_string()),
                    subject: Some("/etc/luks/vault.key".to_string()),
                    mode: None,
                    exposure: None,
                    detail: "names a key file that does not exist.".to_string(),
                },
            ],
            hidden_faults: 0,
            entries_total: 2,
            entries_checked: 2,
            entries_may_be_absent: 0,
            unjudgeable: 0,
            detail: "broken".to_string(),
        },
        tmpfiles: crate::tmpfiles::TmpfilesSummary {
            state: crate::tmpfiles::TmpfilesState::Broken,
            faults: vec![
                crate::tmpfiles::TmpfilesFault {
                    kind: crate::tmpfiles::TmpfilesFaultKind::MissingUser,
                    file: "/etc/tmpfiles.d/app.conf".to_string(),
                    line: Some(1),
                    subject: Some("goneuser".to_string()),
                    detail: "gives /run/app to a user that does not exist.".to_string(),
                },
                crate::tmpfiles::TmpfilesFault {
                    kind: crate::tmpfiles::TmpfilesFaultKind::IgnoredFile,
                    file: "/etc/tmpfiles.d/app".to_string(),
                    line: Some(1),
                    subject: Some("/run/app".to_string()),
                    detail: "systemd never reads this file.".to_string(),
                },
            ],
            hidden_faults: 0,
            entries_checked: 3,
            files_checked: 2,
            unjudgeable: 0,
            detail: "broken".to_string(),
        },
        unavailable: vec!["firmware phase: not reported".to_string()],
    };

    let failed_entry = |unit: &str| ServiceEntry {
        unit: unit.to_string(),
        scope: ServiceScope::System,
        state: ServiceState::Failed,
        description: None,
        note: None,
        starts_at_boot: true,
        main_pid: None,
        memory_bytes: None,
        cpu_seconds: None,
    };
    let services = ServicesReport {
        schema_version: 1,
        generated_at_unix: 1_796_601_600,
        generated_at: sys::format_datetime_z(1_796_601_600),
        verdict: "Worth a look".to_string(),
        notes: vec![],
        summary: ServicesSummary {
            installed: 100,
            running: 20,
            running_system: 15,
            running_user: 5,
            finished: 3,
            enabled_at_boot: 25,
            enabled_not_running: 5,
            failed: 2,
            masked: 1,
            memory_known: 0,
            memory_total_bytes: None,
            total_memory_bytes: Some(16_000_000_000),
        },
        running: vec![],
        hidden_running: 0,
        enabled_not_running: vec![],
        hidden_enabled_not_running: 0,
        failed: vec![failed_entry("sshd.service"), failed_entry("broken.service")],
        hidden_failed: 0,
        unit_programs: crate::unit_programs::UnitProgramsSummary {
            state: crate::unit_programs::UnitProgramsState::Broken,
            faults: vec![crate::unit_programs::UnitProgramFault {
                unit: "backup.service".to_string(),
                scope: crate::unit_programs::UnitProgramScope::System,
                kind: crate::unit_programs::UnitProgramFaultKind::ProgramMissing,
                program: Some("/opt/backup/run".to_string()),
                unit_file: Some("/etc/systemd/system/backup.service".to_string()),
                detail: "the program it runs, /opt/backup/run, does not exist.".to_string(),
            }],
            hidden_faults: 0,
            container: false,
            detail: "1 enabled service cannot start as it stands.".to_string(),
        },
        unavailable: vec!["user session: no bus".to_string()],
    };

    let pkg = |name: &str, size: u64| PackageEntry {
        name: name.to_string(),
        version: Some("1.0".to_string()),
        arch: Some("amd64".to_string()),
        size_bytes: Some(size),
        manual: Some(true),
        note: None,
    };
    let packages = PackagesReport {
        schema_version: 1,
        generated_at_unix: 1_796_601_600,
        generated_at: sys::format_datetime_z(1_796_601_600),
        verdict: "Worth a look".to_string(),
        notes: vec![],
        distro_name: "Ubuntu".to_string(),
        distro_id: "ubuntu".to_string(),
        package_manager: PackageManager::Apt,
        summary: PackagesSummary {
            installed: 784,
            size_known: 780,
            total_size_bytes: Some(2_600_000_000),
            manual_count: Some(158),
            dependency_count: Some(626),
            foreign_count: None,
            held_count: Some(1),
            orphan_count: Some(3),
            orphan_size_bytes: Some(50_000_000),
            pending_updates: Some(4),
            security_updates: Some(2),
            cache_bytes: Some(600_000_000),
            snap_packages: Some(5),
            flatpak_apps: Some(2),
            flatpak_runtimes: Some(3),
        },
        trust: crate::package_trust::PackageTrustSummary {
            state: crate::package_trust::TrustState::UnsignedAccepted,
            offenses: vec![crate::package_trust::TrustOffense {
                source: "the apt source for https://example.com/repo".to_string(),
                file: "/etc/apt/sources.list.d/example.list".to_string(),
                setting: "trusted=yes".to_string(),
                repair: "remove `trusted=yes` and reference the signing key".to_string(),
                global: false,
            }],
            hidden_offenses: 0,
            global_offense: false,
            detail: "the apt source for https://example.com/repo accepts unsigned packages"
                .to_string(),
        },
        state: crate::package_state::PackageStateSummary {
            state: crate::package_state::PackageStateKind::Broken,
            issues: vec![crate::package_state::PackageStateIssue {
                kind: crate::package_state::PackageIssueKind::DpkgBadState,
                subject: "foo:amd64".to_string(),
                detail: "dpkg lists this package as only half configured.".to_string(),
                repair: "Run `sudo dpkg --configure -a`.".to_string(),
            }],
            hidden_issues: 0,
            detail: "dpkg --audit lists 1 package in a bad state.".to_string(),
        },
        biggest: vec![
            pkg("fonts-noto", 326_000_000),
            pkg("libreoffice", 300_000_000),
            pkg("linux-image", 200_000_000),
            pkg("extra-pkg", 100_000_000),
        ],
        hidden_biggest: 780,
        orphans: vec![],
        hidden_orphans: 0,
        updates: vec![],
        hidden_updates: 0,
        unavailable: vec![],
    };

    let user = |name: &str, uid: u32| UserEntry {
        name: name.to_string(),
        uid,
        primary_group: Some(name.to_string()),
        full_name: None,
        shell: "/bin/bash".to_string(),
        can_log_in: true,
        password_status: PasswordStatus::Set,
        password_last_change_unix: None,
        password_expired: false,
        account_expires_unix: None,
        is_administrator: false,
        admin_via: vec![],
        passwordless_sudo: None,
        passwordless_root: None,
        limited_sudo: false,
        last_login_unix: None,
        last_login_from: None,
        logged_in_now: false,
        sessions_now: 0,
        home: format!("/home/{}", name),
        home_exists: true,
        home_owned_by_user: Some(true),
    };
    let mut root = user("root", 0);
    root.is_administrator = true;
    root.admin_via = vec!["root account".to_string()];
    root.home = "/root".to_string();
    let mut mehdi = user("mehdi", 1000);
    mehdi.full_name = Some("Mehdi Rajabi".to_string());
    mehdi.is_administrator = true;
    mehdi.admin_via = vec!["sudo group".to_string()];
    mehdi.passwordless_sudo = Some(true);
    mehdi.passwordless_root = Some(true);
    mehdi.last_login_from = Some("192.168.1.5".to_string());
    mehdi.logged_in_now = true;
    mehdi.sessions_now = 1;
    let mut alice = user("alice", 1001);
    alice.full_name = Some("Alice Example".to_string());
    alice.password_status = PasswordStatus::Empty;
    let users = UsersReport {
        schema_version: 1,
        generated_at_unix: 1_796_601_600,
        generated_at: sys::format_datetime_z(1_796_601_600),
        verdict: "Worth a look".to_string(),
        notes: vec![],
        uid_min: 1000,
        uid_max: 60000,
        accounts_total: 25,
        human_accounts: 2,
        system_accounts: 22,
        root_accounts: 1,
        users: vec![root, mehdi, alice],
        hidden_users: 0,
        system_login_shells: vec![SystemShellEntry {
            name: "svc".to_string(),
            uid: 999,
            shell: "/bin/bash".to_string(),
            password_status: PasswordStatus::Locked,
        }],
        hidden_system_login_shells: 0,
        extra_root_accounts: vec!["backuproot".to_string()],
        empty_password_accounts: vec!["alice".to_string()],
        faults: vec![
            crate::users::AccountFault {
                kind: crate::users::AccountFaultKind::ExtraRoot,
                accounts: vec!["backuproot".to_string()],
                detail: "backuproot has user id 0 under another name.".to_string(),
            },
            crate::users::AccountFault {
                kind: crate::users::AccountFaultKind::EmptyPasswordLogin,
                accounts: vec!["alice".to_string()],
                detail: "alice has an empty password.".to_string(),
            },
        ],
        root_equivalent_group_members: vec![RootEquivalentMember {
            user: "mehdi".to_string(),
            group: "docker".to_string(),
        }],
        failed_logins: Some(FailedLogins {
            sampled: 73,
            sample_limit: 200,
            top_user: Some("mehdi".to_string()),
            top_user_count: 40,
        }),
        shadow_readable: true,
        sudoers_readable: true,
        sudo_config: crate::sudo_config::SudoConfigSummary {
            state: crate::sudo_config::SudoConfigState::Broken,
            errors: vec![crate::sudo_config::SudoConfigError {
                kind: crate::sudo_config::SudoErrorKind::Syntax,
                file: "/etc/sudoers".to_string(),
                line: Some(7),
                detail: "visudo reports a syntax error at line 7: syntax error.".to_string(),
            }],
            hidden_errors: 0,
            detail: "visudo reports 1 syntax error in the sudo rules.".to_string(),
        },
        pam_config: crate::pam_config::PamConfigSummary {
            state: crate::pam_config::PamConfigState::Broken,
            faults: vec![crate::pam_config::PamFault {
                kind: crate::pam_config::PamFaultKind::MissingModule,
                file: "/etc/pam.d/sshd".to_string(),
                line: Some(3),
                subject: "pam_missing.so".to_string(),
                detail: "the auth step names pam_missing.so as required, but the module file does not exist.".to_string(),
            }],
            hidden_faults: 0,
            detail: "the sign-in stacks name 1 piece that does not exist.".to_string(),
        },
        sysusers: crate::sysusers::SysusersSummary {
            state: crate::sysusers::SysusersState::Broken,
            faults: vec![crate::sysusers::SysusersFault {
                kind: crate::sysusers::SysusersFaultKind::MissingUser,
                file: "/etc/sysusers.d/app.conf".to_string(),
                line: Some(2),
                subject: Some("goneuser".to_string()),
                detail: "adds the user goneuser to the group adm, but no such user exists on this machine.".to_string(),
            }],
            hidden_faults: 1,
            entries_checked: 4,
            files_checked: 2,
            unjudgeable: 0,
            detail: "the sysusers configuration has 2 faults.".to_string(),
        },
        login_config: crate::login_config::LoginConfigSummary {
            state: crate::login_config::LoginConfigState::Broken,
            faults: vec![crate::login_config::LoginConfigFault {
                kind: crate::login_config::LoginConfigFaultKind::MissingModule,
                file: "/etc/nsswitch.conf".to_string(),
                line: Some(1),
                subject: Some("sss".to_string()),
                detail: "the passwd line names the sss source, but its module file is gone.".to_string(),
            }],
            hidden_faults: 1,
            entries_checked: 6,
            files_checked: 2,
            unjudgeable: 0,
            detail: "the account settings have 2 faults.".to_string(),
        },
        unavailable: vec![],
    };

    let timer = |unit: &str, next: Option<u64>| TimerJob {
        unit: unit.to_string(),
        scope: ServiceScope::System,
        description: None,
        triggers: Some(unit.replace(".timer", ".service")),
        trigger_load_state: Some("loaded".to_string()),
        load_state: Some("loaded".to_string()),
        active_state: Some("active".to_string()),
        sub_state: Some("waiting".to_string()),
        unit_file_state: Some("enabled".to_string()),
        enabled: true,
        schedule_words: Some("every day at 03:30".to_string()),
        next_run_unix: next,
        next_run_at: next.map(sys::format_datetime_z),
        last_run_unix: None,
        last_run_at: None,
    };
    let jobs = JobsReport {
        schema_version: 1,
        generated_at_unix: 1_796_601_600,
        generated_at: sys::format_datetime_z(1_796_601_600),
        verdict: "Worth a look".to_string(),
        notes: vec![],
        summary: JobsSummary {
            timers: 3,
            timers_system: 2,
            timers_user: 1,
            timers_waiting: 2,
            cron_entries: 6,
            anacron_entries: 1,
            problems: 1,
            dead_jobs: 2,
            attention: 2,
            skipped_files: 0,
        },
        timers: vec![
            timer("later.timer", Some(1_796_700_000)),
            timer("backup.timer", Some(1_796_650_000)),
            timer("idle.timer", None),
        ],
        hidden_timers: 0,
        cron: vec![],
        hidden_cron: 0,
        anacron: vec![],
        hidden_anacron: 0,
        problems: vec![],
        hidden_problems: 0,
        dead_jobs: vec![],
        hidden_dead_jobs: 0,
        at_queue: Some(AtQueue {
            queued: 1,
            earliest_unix: Some(1_796_660_000),
            earliest_at: Some(sys::format_datetime_z(1_796_660_000)),
        }),
        attention: vec![
            AttentionItem {
                kind: AttentionKind::TimerEnabledNotRunning,
                subject: "idle.timer".to_string(),
                text: "Enabled but not running.".to_string(),
            },
            AttentionItem {
                kind: AttentionKind::MissingProgram,
                subject: "/home/mehdi/bin/gone".to_string(),
                text: "The program does not exist.".to_string(),
            },
        ],
        hidden_attention: 0,
        unavailable: vec![],
    };

    let group = |unit: &str, count: usize, sample: &str, hint: &str| LogGroup {
        unit: unit.to_string(),
        signature: sample.to_string(),
        count,
        worst_priority: 3,
        first_seen: "t1".to_string(),
        last_seen: "t2".to_string(),
        first_seen_unix: Some(1000),
        last_seen_unix: Some(2000),
        sample: sample.to_string(),
        hint: hint.to_string(),
        suggested_command: Some("journalctl -u sshd".to_string()),
    };
    let mut groups = vec![
        group(
            "sshd.service",
            7,
            "Failed password for mehdi from 10.0.0.9 port 22",
            "Check /home/mehdi/.ssh keys and recent logins.",
        ),
        group(
            "app.service",
            3,
            "write failed at /home/mehdi/data.db",
            "Check disk space with clinic check.",
        ),
    ];
    for n in 0..4 {
        groups.push(group(
            &format!("filler{}.service", n),
            1,
            "filler error",
            "Filler hint.",
        ));
    }
    let logs = LogDigest {
        schema_version: 1,
        generated_at_unix: 1_796_601_600,
        generated_at: sys::format_datetime_z(1_796_601_600),
        source: LogSource::Journal,
        source_detail: "journalctl".to_string(),
        window: "since 24 hours ago".to_string(),
        scanned: 100,
        total_errors: 12,
        groups,
        hidden_groups: 2,
        busiest_unit: Some(BusiestUnit {
            unit: "sshd.service".to_string(),
            count: 7,
        }),
        logrotate: crate::logrotate::LogrotateSummary {
            state: crate::logrotate::LogrotateState::Broken,
            faults: vec![crate::logrotate::LogrotateFault {
                kind: crate::logrotate::LogrotateFaultKind::MissingLogPath,
                file: "/etc/logrotate.d/app".to_string(),
                line: Some(1),
                subject: Some("/var/log/gone.log".to_string()),
                detail: "missing".to_string(),
            }],
            files_total: 2,
            blocks_total: 1,
            paths_total: 1,
            paths_checked: 1,
            detail: "broken".to_string(),
            ..crate::logrotate::LogrotateSummary::default()
        },
        notes: vec![],
        unavailable: vec![],
    };

    let point = |at: u64, score: u8, delta: Option<i32>| CheckupPoint {
        taken_at: sys::format_datetime_z(at),
        taken_at_unix: at,
        score_total: score,
        mood: Mood::from_score(score),
        findings_count: 5,
        score_delta: delta,
    };
    let history = HistoryReport {
        schema_version: 1,
        generated_at_unix: 1_796_601_600,
        generated_at: sys::format_datetime_z(1_796_601_600),
        verdict: "Declining".to_string(),
        notes: vec![],
        checkups: vec![
            point(1_796_342_400, 97, None),
            point(1_796_601_600, 87, Some(-10)),
        ],
        checkups_count: 2,
        summary: Some(HistorySummary {
            first_score: 97,
            latest_score: 87,
            score_change: -10,
            best_score: 97,
            best_at_unix: 1_796_342_400,
            worst_score: 87,
            worst_at_unix: 1_796_601_600,
            average_score: 92.0,
            findings_change: 2,
            span_seconds: 259_200,
            span_days: 3.0,
        }),
        sparkline: "█▅".to_string(),
        categories: vec![],
        category_trend_available: false,
        home_movers: vec![],
        hidden_movers: 0,
        home_entered: vec![],
        home_left: vec![],
        services_added: vec![],
        services_removed: vec![],
        ports_added: vec![],
        ports_removed: vec![],
        snapshots_kept: 20,
        unavailable: vec![],
    };

    FixtureReports {
        report,
        vitals,
        hardware,
        boot,
        services,
        packages,
        users,
        jobs,
        logs,
        history,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle_json(b: &BundleReport) -> String {
        serde_json::to_string(b).expect("bundle must serialize")
    }

    fn build(f: &FixtureReports, top: usize) -> BundleReport {
        build_bundle(
            &BundleInput {
                report: &f.report,
                vitals: &f.vitals,
                hardware: &f.hardware,
                boot: &f.boot,
                services: &f.services,
                packages: &f.packages,
                users: &f.users,
                jobs: &f.jobs,
                logs: &f.logs,
                history: &f.history,
                now_unix: 1_796_601_600,
            },
            &fixture_redaction(),
            &BundleOptions { top },
        )
    }

    #[test]
    fn health_summary_caps_and_counts() {
        let b = fixture_bundle();
        assert_eq!(b.health.findings_total, 10);
        assert_eq!(b.health.top_findings.len(), 8);
        assert_eq!(b.health.hidden_findings, 2);
        assert_eq!(b.health.findings_by_severity.critical, 1);
        assert_eq!(b.health.findings_by_severity.high, 1);
        assert_eq!(b.health.findings_by_severity.medium, 1);
        assert_eq!(b.health.findings_by_severity.low, 7);
        assert_eq!(b.health.categories.len(), 6);
        let first = &b.health.top_findings[0];
        assert_eq!(first.id, "smart-fail");
        assert_eq!(first.points, Some(8.0));
        assert!(!first.fixable);
        let giant = &b.health.top_findings[1];
        assert!(giant.fixable);
        assert_eq!(giant.bytes, Some(5_000_000_000));
        assert_eq!(b.health.skipped.len(), 10);
        assert_eq!(b.health.skipped_total, 12);
        assert_eq!(b.health.hidden_skipped, 2);
        assert_eq!(b.health.reclaimable_bytes, 5_000_000_000);
    }

    #[test]
    fn top_clamps_to_the_cap() {
        let f = fixture_reports();
        assert_eq!(build(&f, 0).health.top_findings.len(), 1);
        let wide = build(&f, 999);
        assert_eq!(wide.health.top_findings.len(), 10);
        assert_eq!(wide.health.hidden_findings, 0);
    }

    #[test]
    fn private_strings_never_reach_the_bundle() {
        let text = bundle_json(&fixture_bundle());
        for secret in [
            "mehdi",
            "alice",
            "Mehdi Rajabi",
            "Alice Example",
            "192.168.1.5",
            "10.0.0.9",
            "secret123",
            "--token",
            "Failed password",
            "backuproot",
            "/home/mehdi",
            "/home/alice",
        ] {
            assert!(!text.contains(secret), "bundle leaked {}: {}", secret, text);
        }
        // The redacted forms are present instead.
        assert!(text.contains("~/Videos/old.mkv"), "{}", text);
        assert!(text.contains("~/workspace"), "{}", text);
        assert!(text.contains("~/.ssh"), "{}", text);
        // System words are not personal data and stay.
        assert!(text.contains("root filesystem"), "{}", text);
    }

    #[test]
    fn redaction_respects_word_boundaries() {
        let r = Redaction {
            home: Some("/home/ali".to_string()),
            usernames: vec!["ali".to_string()],
        };
        assert_eq!(r.redact("valid"), "valid");
        assert_eq!(r.redact("ali said hi"), "user said hi");
        assert_eq!(r.redact("ali-pc is the host"), "user-pc is the host");
        assert_eq!(r.redact("/home/ali/x"), "~/x");
        assert_eq!(r.redact("/home/alice/x"), "/home/user/x");
        assert_eq!(r.redact("/home/ali2/x"), "/home/user/x");
        assert_eq!(r.redact("the root filesystem"), "the root filesystem");
        assert_eq!(r.redact("home folder"), "home folder");
    }

    #[test]
    fn redaction_covers_var_home_and_ids() {
        // Atomic Fedora puts homes under /var/home, with
        // /home as a link to it. Both spellings redact.
        let r = Redaction {
            home: Some("/var/home/mehdi".to_string()),
            usernames: vec!["alice".to_string(), "mehdi".to_string()],
        };
        assert_eq!(r.redact("/var/home/mehdi/x"), "~/x");
        assert_eq!(r.redact("/home/mehdi/x"), "~/x");
        assert_eq!(r.redact("/var/home/alice/x"), "/var/home/user/x");
        assert_eq!(r.redact("/home/alice/x"), "/home/user/x");
        // Ids keep their shape unless a user name stands
        // in one as a slug segment.
        assert_eq!(r.redact_id("journal-size"), "journal-size");
        assert_eq!(
            r.redact_id("artifact-home-mehdi-videos-1a2b3c4d"),
            "artifact-home-user-videos-1a2b3c4d"
        );
        assert_eq!(
            r.redact_id("cache-hog-mehdi-00052d"),
            "cache-hog-user-00052d"
        );
        assert_eq!(
            r.redact_id("failed-mehdi-backup.service"),
            "failed-user-backup.service"
        );
    }

    #[test]
    fn fault_account_names_are_redacted() {
        // The accounts check names fault accounts in its
        // finding titles, and the bundle copies titles.
        // The system redaction must cover those names,
        // including an extra root-power account and a
        // system account, not only personal accounts.
        let f = fixture_reports();
        let r = Redaction::system(&f.users);
        assert_eq!(
            r.redact("Another account holds full root power: backuproot"),
            "Another account holds full root power: user"
        );
        assert_eq!(
            r.redact("system account with login shell and password: svc"),
            "system account with login shell and password: user"
        );
        assert_eq!(r.redact("the root filesystem"), "the root filesystem");
    }

    #[test]
    fn accounts_are_counts_only() {
        let b = fixture_bundle();
        assert_eq!(b.accounts.human_accounts, 2);
        assert_eq!(b.accounts.administrators, 2);
        assert_eq!(b.accounts.can_log_in, 3);
        assert_eq!(b.accounts.empty_passwords, 1);
        assert_eq!(b.accounts.extra_root_accounts, 1);
        assert_eq!(b.accounts.account_faults, 2);
        assert_eq!(b.accounts.passwordless_root, 1);
        assert_eq!(b.accounts.root_equivalent_members, 1);
        assert_eq!(b.accounts.system_login_shells, 1);
        assert_eq!(b.accounts.failed_logins_sampled, Some(73));
    }

    #[test]
    fn processes_and_logs_carry_no_private_text() {
        let b = fixture_bundle();
        assert_eq!(b.now.top_cpu[0].name, "fixture");
        assert_eq!(b.now.top_memory[0].name, "bigapp");
        assert_eq!(b.errors.groups.len(), 5);
        assert_eq!(b.errors.hidden_groups, 3);
        assert_eq!(b.errors.groups[0].unit, "sshd.service");
        assert_eq!(b.errors.groups[0].count, 7);
        assert!(b.errors.groups[0].hint.contains("~/.ssh"));
        assert_eq!(b.errors.busiest.as_ref().unwrap().unit, "sshd.service");
    }

    #[test]
    fn trend_and_next_job() {
        let b = fixture_bundle();
        let trend = b.trend.as_ref().expect("trend present");
        assert_eq!(trend.first_score, 97);
        assert_eq!(trend.latest_score, 87);
        assert_eq!(trend.score_change, -10);
        assert_eq!(trend.checkups, 2);
        let next = b.scheduled.next_job.as_ref().expect("next job present");
        assert_eq!(next.unit, "backup.timer");
        assert_eq!(next.next_run_unix, 1_796_650_000);
        assert_eq!(b.scheduled.at_queued, Some(1));
        assert_eq!(b.scheduled.attention.len(), 2);
        assert_eq!(b.scheduled.attention[1].subject, "~/bin/gone");
        assert_eq!(b.scheduled.dead_jobs, 2);
    }

    #[test]
    fn trend_absent_without_a_summary() {
        let mut f = fixture_reports();
        f.history.summary = None;
        f.history.verdict = "One checkup recorded".to_string();
        let b = build(&f, 8);
        assert!(b.trend.is_none());
    }

    #[test]
    fn boot_partial_and_caps() {
        let b = fixture_bundle();
        assert!(b.boot.partial);
        assert_eq!(b.boot.slowest.len(), 3);
        assert_eq!(b.boot.slowest[0].unit, "NetworkManager-wait-online.service");
        assert_eq!(b.boot.failed_total, 2);
        assert_eq!(b.boot.crypttab_problems, 2);
        assert!(b.boot.crypttab_broken);
        assert_eq!(b.errors.logrotate_problems, 1);
        assert!(b.errors.logrotate_broken);
        assert_eq!(b.services.failed_total, 2);
        assert_eq!(b.services.failed[0], "sshd.service");
    }

    #[test]
    fn machine_caps_and_system_disk() {
        let b = fixture_bundle();
        assert_eq!(b.machine.disks.len(), 8);
        assert_eq!(b.machine.disks_total, 12);
        assert_eq!(b.machine.hidden_disks, 4);
        assert!(b.machine.disks[0].holds_system);
        assert_eq!(b.machine.secure_boot.as_deref(), Some("on"));
        assert_eq!(b.machine.disk_encryption.as_deref(), Some("encrypted"));
        assert_eq!(b.machine.udev_rules_problems, 2);
        assert!(b.machine.udev_rules_broken);
        assert_eq!(b.machine.graphics.len(), 4);
        assert_eq!(b.machine.hidden_graphics, 2);
        assert_eq!(b.machine.threads, Some(8));
        assert_eq!(b.now.hottest_temperature.as_ref().unwrap().celsius, 71.0);
        assert_eq!(b.packages.biggest.len(), 3);
        assert_eq!(b.packages.biggest[0].name, "fonts-noto");
    }

    #[test]
    fn notes_name_look_and_watch_items() {
        let b = fixture_bundle();
        assert_eq!(b.notes[0].level, NoteLevel::Look);
        assert!(b.notes[0].text.contains("2 findings are high or critical"));
        assert_eq!(b.notes[1].level, NoteLevel::Look);
        assert!(b.notes[1].text.contains("2 services are failed"));
        assert!(b
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Watch && n.text.contains("declining")));
        assert!(b
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Watch && n.text.contains("security updates")));
        assert!(b.notes.iter().any(|n| {
            n.level == NoteLevel::Watch
                && n.text.contains("2 scheduled jobs are set")
                && n.text.contains("clinic jobs")
        }));
        assert_eq!(b.notes.last().unwrap().level, NoteLevel::Good);
        assert_eq!(b.verdict, "Ready to share");
    }

    #[test]
    fn unavailable_prefixed_and_capped() {
        let mut f = fixture_reports();
        f.vitals.unavailable = (0..40).map(|n| format!("gap {}", n)).collect();
        let b = build(&f, 8);
        assert_eq!(b.unavailable.len(), 30);
        assert!(b.unavailable_total >= 40);
        assert!(b.unavailable[0].starts_with("vitals: gap 0"));
        // Prefixes name the section each gap came from.
        let plain = fixture_bundle();
        assert!(plain
            .unavailable
            .iter()
            .any(|u| u.starts_with("hardware: memory slots")));
        assert!(plain
            .unavailable
            .iter()
            .any(|u| u.starts_with("boot: firmware phase")));
    }

    #[test]
    fn non_finite_numbers_are_sanitized() {
        let mut f = fixture_reports();
        f.vitals.cpu.as_mut().unwrap().busy_percent = f64::NAN;
        f.report.findings[0].impact.seconds = Some(f64::NAN);
        let b = build(&f, 8);
        assert_eq!(b.now.cpu_busy_percent, Some(0.0));
        assert_eq!(b.health.top_findings[0].seconds, None);
        assert_eq!(b.health.flagged_seconds, 0.0);
        let text = bundle_json(&b);
        assert!(!text.contains("NaN"), "{}", text);
    }

    #[test]
    fn privacy_lists_are_stated() {
        let b = fixture_bundle();
        assert!(b
            .privacy
            .excluded
            .iter()
            .any(|e| e.contains("serial numbers")));
        assert!(b
            .privacy
            .excluded
            .iter()
            .any(|e| e.contains("Log message text")));
        assert!(b
            .privacy
            .redactions
            .iter()
            .any(|e| e.contains("Home paths")));
        assert_eq!(b.schema_version, 1);
        assert_eq!(b.generated_at, sys::format_datetime_z(1_796_601_600));
        assert!(!b.clinic_version.is_empty());
    }
}
