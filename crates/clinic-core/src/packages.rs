//! `clinic packages`: what is installed, explained in plain language.
//!
//! The checkup already judges packages: the packages check reports
//! cache size, orphan packages, and pending updates, with a cleanup
//! fix for the cache. This tool answers the wider question that
//! comes first: what is installed on this machine, how much space
//! does it take, which packages are the big ones, and which ones
//! did the user actually choose. It reads the package manager's
//! local records only (dpkg, rpm, pacman, apk), changes nothing,
//! and makes no network calls. It also carries the package
//! trust summary: whether the package sources still verify
//! signatures, read from their configuration files, the same
//! summary the package-trust check scores. It also carries
//! the package state summary: whether the package manager
//! itself can still work, read from its own audit, the same
//! summary the package-state check scores. Update and orphan
//! counts come from the local package lists, so they are as
//! fresh as the last list refresh, and the report says so.
//!
//! Sizes are the package manager's own installed-size figures.
//! Where a manager reports no size for a package, the report says
//! so instead of guessing: the total covers the packages with a
//! known size, and the coverage count rides along.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::distro::{DistroInfo, PackageManager};
use crate::package_state::{PackageStateKind, PackageStateSummary};
use crate::package_trust::{PackageTrustSummary, TrustState};
use crate::sys;
use crate::vitals::{Note, NoteLevel};

/// Biggest packages kept in the report at most. The `--top`
/// option can lower this; it cannot raise it past the cap.
const MAX_BIGGEST: usize = 200;
/// Orphan packages named in the report.
const MAX_ORPHANS: usize = 50;
/// Pending update names in the report.
const MAX_UPDATES: usize = 50;
/// A single package at or above this size and share of the
/// installed total is worth naming on its own.
const BIG_PACKAGE_BYTES: u64 = 1024 * 1024 * 1024;
const BIG_PACKAGE_SHARE: f64 = 10.0;
/// Package cache size worth a note. Matches the packages check,
/// which offers the cleanup fix at the same line.
const CACHE_NOTE_BYTES: u64 = 500 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct PackagesOptions {
    /// How many of the biggest packages to list.
    pub top: usize,
}

impl Default for PackagesOptions {
    fn default() -> Self {
        PackagesOptions { top: 15 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageEntry {
    pub name: String,
    /// Installed version. Null when the manager listing carries
    /// none.
    pub version: Option<String>,
    /// Package architecture, for example amd64 or x86_64. Null
    /// when the manager listing carries none.
    pub arch: Option<String>,
    /// Installed size from the package manager's own figures.
    /// Null when the manager reports no size for this package.
    pub size_bytes: Option<u64>,
    /// True when the user chose this package directly, false
    /// when it came in as a dependency. Null when the manager
    /// does not mark packages that way, or the list could not
    /// be read.
    pub manual: Option<bool>,
    /// Plain-language note on what kind of package this is,
    /// when the clinic recognizes the name. Null otherwise.
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackagesSummary {
    /// Packages installed, per the package manager's records.
    pub installed: usize,
    /// Installed packages with a known size.
    pub size_known: usize,
    /// Sum of the known installed sizes. Null when no package
    /// reports a size.
    pub total_size_bytes: Option<u64>,
    /// Packages the user chose directly. Null when the manager
    /// does not mark packages that way.
    pub manual_count: Option<usize>,
    /// Packages that came in as dependencies. Null when the
    /// manual count is unknown.
    pub dependency_count: Option<usize>,
    /// Packages installed from outside the official
    /// repositories (Arch foreign packages). Null on managers
    /// without that distinction.
    pub foreign_count: Option<usize>,
    /// Packages held back from updates (apt holds). Null on
    /// managers without holds.
    pub held_count: Option<usize>,
    /// Dependency packages nothing needs anymore. Null when
    /// the manager keeps no orphan list (apk) or the list
    /// could not be read.
    pub orphan_count: Option<usize>,
    /// Combined size of the orphan packages with a known
    /// size. Null when the orphan count is unknown or no
    /// orphan reports a size.
    pub orphan_size_bytes: Option<u64>,
    /// Updates waiting in the local package lists. Null when
    /// the update list could not be read.
    pub pending_updates: Option<usize>,
    /// Security updates among the pending ones. Only apt
    /// marks them in its list output, so this is null on the
    /// other managers.
    pub security_updates: Option<usize>,
    /// Size of the downloaded package cache. Null when the
    /// cache directory does not exist.
    pub cache_bytes: Option<u64>,
    /// Snap packages installed. Null when snap is not
    /// installed.
    pub snap_packages: Option<usize>,
    /// Flatpak applications installed. Null when flatpak is
    /// not installed.
    pub flatpak_apps: Option<usize>,
    /// Flatpak runtimes installed. Null when flatpak is not
    /// installed.
    pub flatpak_runtimes: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackagesReport {
    /// JSON schema version for scripts and CI. Bumped only when a
    /// change breaks existing consumers; see docs/JSON.md.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub generated_at: String,
    /// One-line summary: "All quiet", "Worth a look", or
    /// "No package data".
    pub verdict: String,
    pub notes: Vec<Note>,
    /// Distro display name from os-release.
    pub distro_name: String,
    /// Distro id from os-release.
    pub distro_id: String,
    /// Package manager the records were read from.
    pub package_manager: PackageManager,
    pub summary: PackagesSummary,
    /// Whether package sources still verify signatures.
    /// Added after the first contract release; older JSON
    /// loads with the unknown default.
    #[serde(default)]
    pub trust: PackageTrustSummary,
    /// Whether the package manager itself can still work.
    /// Added after the first contract release; older JSON
    /// loads with the unknown default.
    #[serde(default)]
    pub state: PackageStateSummary,
    /// Biggest packages first, packages without a size last,
    /// ties by name. At most the `--top` count.
    pub biggest: Vec<PackageEntry>,
    /// Installed packages beyond the `--top` cap.
    pub hidden_biggest: usize,
    /// Orphan packages, biggest first where sizes are known,
    /// ties by name.
    pub orphans: Vec<PackageEntry>,
    /// Orphan packages beyond the cap.
    pub hidden_orphans: usize,
    /// Names of packages with an update waiting, by name.
    pub updates: Vec<String>,
    /// Pending updates beyond the cap.
    pub hidden_updates: usize,
    /// Parts that could not be read on this system, with the
    /// reason.
    pub unavailable: Vec<String>,
}

fn default_schema_version() -> u32 {
    1
}

/// Raw package-manager output. Tests pass fixture text so the
/// report is deterministic on any machine.
#[derive(Default)]
pub struct PackagesInput<'a> {
    /// The installed-package listing for the manager.
    pub inventory: Option<&'a str>,
    /// Names of packages the user chose directly.
    pub manual: Option<&'a str>,
    /// Names of foreign packages (pacman -Qm).
    pub foreign: Option<&'a str>,
    /// Names of held packages (apt-mark showhold).
    pub held: Option<&'a str>,
    /// The orphan listing for the manager.
    pub orphans: Option<&'a str>,
    /// The pending-update listing for the manager.
    pub updates: Option<&'a str>,
    /// Package cache size in bytes.
    pub cache_bytes: Option<u64>,
    /// `snap list` output.
    pub snap: Option<&'a str>,
    /// `flatpak list --app` output, one application per line.
    pub flatpak_apps: Option<&'a str>,
    /// `flatpak list --runtime` output, one runtime per line.
    pub flatpak_runtimes: Option<&'a str>,
    /// The package trust summary. None keeps the
    /// not-collected default, so fixture reports do not
    /// depend on the machine running the test.
    pub trust: Option<PackageTrustSummary>,
    /// The package state summary. None keeps the
    /// not-collected default, so fixture reports do not
    /// depend on the machine running the test.
    pub state: Option<PackageStateSummary>,
}

/// One installed package as the manager listing describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RawPackage {
    name: String,
    version: Option<String>,
    arch: Option<String>,
    size_bytes: Option<u64>,
}

/// Collect a packages report for the real system.
pub fn collect_packages(options: &PackagesOptions) -> PackagesReport {
    let distro = DistroInfo::detect();
    let pm = distro.family.package_manager();
    let inventory = inventory_text(pm);
    let manual = manual_text(pm);
    let foreign = if pm == PackageManager::Pacman {
        run_ok("pacman", &["-Qm"])
    } else {
        None
    };
    let held = if pm == PackageManager::Apt {
        run_ok("apt-mark", &["showhold"])
    } else {
        None
    };
    let orphans = orphans_text(pm);
    let updates = updates_text(pm);
    let cache_bytes = cache_dir(pm).filter(|d| d.is_dir()).map(sys::dir_size);
    let snap = if sys::which("snap") {
        run_ok("snap", &["list"])
    } else {
        None
    };
    let (flatpak_apps, flatpak_runtimes) = if sys::which("flatpak") {
        (
            run_ok("flatpak", &["list", "--app", "--columns=application"]),
            run_ok("flatpak", &["list", "--runtime", "--columns=application"]),
        )
    } else {
        (None, None)
    };
    collect_from(
        &distro,
        PackagesInput {
            inventory: inventory.as_deref(),
            manual: manual.as_deref(),
            foreign: foreign.as_deref(),
            held: held.as_deref(),
            orphans: orphans.as_deref(),
            updates: updates.as_deref(),
            cache_bytes,
            snap: snap.as_deref(),
            flatpak_apps: flatpak_apps.as_deref(),
            flatpak_runtimes: flatpak_runtimes.as_deref(),
            trust: Some(crate::package_trust::collect_package_trust(distro.family)),
            state: Some(crate::package_state::collect_package_state(distro.family)),
        },
        options,
    )
}

fn run_ok(program: &str, args: &[&str]) -> Option<String> {
    match sys::run_capture(program, args) {
        Some(out) if out.success => Some(out.stdout),
        _ => None,
    }
}

/// The installed-package listing per manager. Every command
/// reads local records only.
fn inventory_text(pm: PackageManager) -> Option<String> {
    match pm {
        PackageManager::Apt => run_ok(
            "dpkg-query",
            &[
                "-W",
                "-f=${db:Status-Abbrev}\t${Package}\t${Installed-Size}\t${Version}\t${Architecture}\n",
            ],
        ),
        PackageManager::Dnf | PackageManager::Zypper => run_ok(
            "rpm",
            &["-qa", "--qf", "%{NAME}\t%{SIZE}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"],
        ),
        PackageManager::Pacman => run_ok("pacman", &["-Qi"]),
        PackageManager::Apk => run_ok("apk", &["info", "-s"]),
        PackageManager::Unknown => None,
    }
}

/// Names of packages the user chose directly, per manager.
/// zypper keeps no such marking, so SUSE reports none.
fn manual_text(pm: PackageManager) -> Option<String> {
    match pm {
        PackageManager::Apt => run_ok("apt-mark", &["showmanual"]),
        PackageManager::Pacman => run_ok("pacman", &["-Qe"]),
        PackageManager::Dnf => run_ok(
            "dnf",
            &[
                "repoquery",
                "--userinstalled",
                "--cacheonly",
                "-q",
                "--qf",
                "%{name}\n",
            ],
        ),
        PackageManager::Apk => {
            sys::read_capped(std::path::Path::new("/etc/apk/world"), 1024 * 1024)
        }
        PackageManager::Zypper | PackageManager::Unknown => None,
    }
}

/// The orphan listing per manager. apk removes unneeded
/// dependencies itself and keeps no orphan list.
fn orphans_text(pm: PackageManager) -> Option<String> {
    match pm {
        PackageManager::Apt => run_ok("apt-get", &["-s", "autoremove"]),
        PackageManager::Pacman => run_ok("pacman", &["-Qdtq"]),
        PackageManager::Dnf => run_ok("dnf", &["repoquery", "--unneeded", "--cacheonly", "-q"]),
        PackageManager::Zypper => run_ok("zypper", &["--no-refresh", "packages", "--unneeded"]),
        PackageManager::Apk | PackageManager::Unknown => None,
    }
}

/// The pending-update listing per manager. All of these read
/// the local lists; none of them refreshes anything.
fn updates_text(pm: PackageManager) -> Option<String> {
    match pm {
        PackageManager::Apt => run_ok("apt", &["list", "--upgradable"]),
        PackageManager::Pacman => run_ok("pacman", &["-Qu"]),
        PackageManager::Dnf => {
            match sys::run_capture("dnf", &["check-update", "--cacheonly", "-q"]) {
                // dnf exits 100 when updates exist. That is a
                // successful read, not a failure.
                Some(out) if out.success || !out.stdout.trim().is_empty() => Some(out.stdout),
                _ => None,
            }
        }
        PackageManager::Zypper => run_ok("zypper", &["--no-refresh", "list-updates"]),
        PackageManager::Apk => run_ok("apk", &["version", "-l", "<"]),
        PackageManager::Unknown => None,
    }
}

fn cache_dir(pm: PackageManager) -> Option<&'static std::path::Path> {
    match pm {
        PackageManager::Pacman => Some(std::path::Path::new("/var/cache/pacman/pkg")),
        PackageManager::Apt => Some(std::path::Path::new("/var/cache/apt/archives")),
        PackageManager::Dnf => Some(std::path::Path::new("/var/cache/dnf")),
        PackageManager::Zypper => Some(std::path::Path::new("/var/cache/zypp/packages")),
        PackageManager::Apk => Some(std::path::Path::new("/var/cache/apk")),
        PackageManager::Unknown => None,
    }
}

/// Build a report from raw manager output.
pub fn collect_from(
    distro: &DistroInfo,
    input: PackagesInput,
    options: &PackagesOptions,
) -> PackagesReport {
    let pm = distro.family.package_manager();
    let top = options.top.clamp(1, MAX_BIGGEST);
    let mut unavailable: Vec<String> = Vec::new();

    let packages: Vec<RawPackage> = match (pm, input.inventory) {
        (PackageManager::Apt, Some(text)) => parse_dpkg(text),
        (PackageManager::Dnf | PackageManager::Zypper, Some(text)) => parse_rpm(text),
        (PackageManager::Pacman, Some(text)) => parse_pacman_qi(text),
        (PackageManager::Apk, Some(text)) => parse_apk_info(text),
        _ => Vec::new(),
    };
    let inventory_read = !packages.is_empty();
    if !inventory_read {
        unavailable.push(match pm {
            PackageManager::Unknown => {
                "The package list could not be read: this distro's package manager is not one the clinic knows (pacman, apt, dnf, zypper, apk).".to_string()
            }
            _ => "The installed package list could not be read from the package manager's local records.".to_string(),
        });
    }

    // Manual marks: a name set. Multi-arch installs share one
    // name, so matching is by name.
    let manual_names: Option<HashSet<String>> = match pm {
        PackageManager::Zypper => {
            if inventory_read {
                unavailable.push(
                    "Which packages you chose directly is not reported: zypper does not mark packages that way.".to_string(),
                );
            }
            None
        }
        PackageManager::Unknown => None,
        _ => match input.manual {
            Some(text) => Some(parse_name_list(text, pm)),
            None => {
                if inventory_read {
                    unavailable.push(
                        "The list of packages you chose directly could not be read.".to_string(),
                    );
                }
                None
            }
        },
    };

    let foreign_names: Option<HashSet<String>> = match pm {
        PackageManager::Pacman => input.foreign.map(|t| parse_name_list(t, pm)),
        _ => None,
    };
    let held_names: Option<HashSet<String>> = match pm {
        PackageManager::Apt => input.held.map(|t| parse_name_list(t, pm)),
        _ => None,
    };

    let entry_of = |raw: &RawPackage| -> PackageEntry {
        PackageEntry {
            name: raw.name.clone(),
            version: raw.version.clone(),
            arch: raw.arch.clone(),
            size_bytes: raw.size_bytes,
            manual: manual_names.as_ref().map(|set| set.contains(&raw.name)),
            note: package_note(&raw.name).map(|n| n.to_string()),
        }
    };

    let mut summary = PackagesSummary {
        installed: packages.len(),
        size_known: 0,
        total_size_bytes: None,
        manual_count: None,
        dependency_count: None,
        foreign_count: None,
        held_count: None,
        orphan_count: None,
        orphan_size_bytes: None,
        pending_updates: None,
        security_updates: None,
        cache_bytes: input.cache_bytes,
        snap_packages: input.snap.map(count_snap_list),
        flatpak_apps: input.flatpak_apps.map(count_lines),
        flatpak_runtimes: input.flatpak_runtimes.map(count_lines),
    };

    let mut total: u64 = 0;
    for raw in &packages {
        if let Some(bytes) = raw.size_bytes {
            summary.size_known += 1;
            total = total.saturating_add(bytes);
        }
    }
    if summary.size_known > 0 {
        summary.total_size_bytes = Some(total);
    }
    if let Some(set) = &manual_names {
        let manual = packages.iter().filter(|p| set.contains(&p.name)).count();
        summary.manual_count = Some(manual);
        summary.dependency_count = Some(packages.len().saturating_sub(manual));
    }
    if let Some(set) = &foreign_names {
        summary.foreign_count = Some(packages.iter().filter(|p| set.contains(&p.name)).count());
    }
    if let Some(set) = &held_names {
        summary.held_count = Some(packages.iter().filter(|p| set.contains(&p.name)).count());
    }

    // Orphans: names from the manager listing, sized from the
    // inventory. A name the inventory does not carry still
    // counts, with no size.
    let mut orphans: Vec<PackageEntry> = Vec::new();
    match pm {
        PackageManager::Apk => {
            if inventory_read {
                unavailable.push(
                    "Orphan packages are not listed: apk removes unneeded dependencies itself."
                        .to_string(),
                );
            }
        }
        PackageManager::Unknown => {}
        _ => match input.orphans {
            Some(text) => {
                let names = orphan_names(pm, text);
                let mut sized_total: u64 = 0;
                let mut any_sized = false;
                for name in &names {
                    let raw = find_package(&packages, name);
                    let entry = match raw {
                        Some(raw) => entry_of(raw),
                        None => PackageEntry {
                            name: name.clone(),
                            version: None,
                            arch: None,
                            size_bytes: None,
                            manual: Some(false),
                            note: package_note(name).map(|n| n.to_string()),
                        },
                    };
                    if let Some(bytes) = entry.size_bytes {
                        sized_total = sized_total.saturating_add(bytes);
                        any_sized = true;
                    }
                    orphans.push(entry);
                }
                summary.orphan_count = Some(names.len());
                if any_sized {
                    summary.orphan_size_bytes = Some(sized_total);
                }
            }
            None => {
                if inventory_read {
                    unavailable.push("The orphan package list could not be read.".to_string());
                }
            }
        },
    }
    sort_by_size(&mut orphans);
    let hidden_orphans = orphans.len().saturating_sub(MAX_ORPHANS);
    orphans.truncate(MAX_ORPHANS);

    // Pending updates: names plus the security count where the
    // manager marks it.
    let mut updates: Vec<String> = Vec::new();
    match pm {
        PackageManager::Unknown => {}
        _ => match input.updates {
            Some(text) => {
                let (names, security) = update_names(pm, text);
                summary.pending_updates = Some(names.len());
                summary.security_updates = security;
                updates = names;
            }
            None => {
                if inventory_read {
                    unavailable.push("The pending update list could not be read.".to_string());
                }
            }
        },
    }
    updates.sort();
    updates.dedup();
    // The count keeps duplicates out too: two arches of one
    // package are one update to plan for. Recompute from the
    // deduped list so the count and the list agree.
    if summary.pending_updates.is_some() {
        summary.pending_updates = Some(updates.len());
    }
    let hidden_updates = updates.len().saturating_sub(MAX_UPDATES);
    updates.truncate(MAX_UPDATES);

    let mut biggest: Vec<PackageEntry> = packages.iter().map(&entry_of).collect();
    sort_by_size(&mut biggest);
    let hidden_biggest = biggest.len().saturating_sub(top);
    biggest.truncate(top);

    let trust = input.trust.unwrap_or_default();
    if trust.state == TrustState::Unknown && trust.detail != crate::package_trust::NOT_COLLECTED {
        unavailable.push(format!("Package trust: {}", trust.detail));
    }

    let state = input.state.unwrap_or_default();
    if state.state == PackageStateKind::Unknown
        && state.detail != crate::package_state::NOT_COLLECTED
    {
        unavailable.push(format!("Package state: {}", state.detail));
    }

    let (verdict, notes) = assess(
        inventory_read,
        pm,
        &summary,
        &biggest,
        &orphans,
        &trust,
        &state,
    );

    let now = sys::now_unix();
    PackagesReport {
        schema_version: default_schema_version(),
        generated_at_unix: now,
        generated_at: sys::format_datetime_z(now),
        verdict,
        notes,
        distro_name: sys::sanitize_display(&distro.name),
        distro_id: distro.id.clone(),
        package_manager: pm,
        summary,
        trust,
        state,
        biggest,
        hidden_biggest,
        orphans,
        hidden_orphans,
        updates,
        hidden_updates,
        unavailable,
    }
}

/// Biggest first where sizes are known; packages without a
/// size last. Ties by name, then arch, so the order is a
/// contract rather than listing order.
fn sort_by_size(entries: &mut [PackageEntry]) {
    entries.sort_by(|a, b| {
        match (a.size_bytes, b.size_bytes) {
            (Some(x), Some(y)) => y.cmp(&x),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        }
        .then_with(|| a.name.cmp(&b.name))
        .then_with(|| a.arch.cmp(&b.arch))
    });
}

/// Find an inventory package by orphan-list name. dnf lists
/// carry an arch suffix (name.x86_64); the bare name is tried
/// first, then the name without its last dot segment.
fn find_package<'a>(packages: &'a [RawPackage], name: &str) -> Option<&'a RawPackage> {
    if let Some(raw) = packages.iter().find(|p| p.name == name) {
        return Some(raw);
    }
    if let Some((bare, _arch)) = name.rsplit_once('.') {
        return packages.iter().find(|p| p.name == bare);
    }
    None
}

/// "a, b, c and 4 more" for note text.
fn name_list(names: &[String], total: usize, cap: usize) -> String {
    let shown: Vec<&str> = names.iter().take(cap).map(|n| n.as_str()).collect();
    let rest = total.saturating_sub(shown.len());
    if rest > 0 {
        format!("{} and {} more", shown.join(", "), rest)
    } else {
        shown.join(", ")
    }
}

fn assess(
    inventory_read: bool,
    pm: PackageManager,
    summary: &PackagesSummary,
    biggest: &[PackageEntry],
    orphans: &[PackageEntry],
    trust: &PackageTrustSummary,
    state: &PackageStateSummary,
) -> (String, Vec<Note>) {
    if !inventory_read {
        return (
            "No package data".to_string(),
            vec![Note {
                level: NoteLevel::Look,
                text: "No package records could be read on this system, so there is nothing to explain yet. The sections below name what was tried.".to_string(),
            }],
        );
    }

    let mut notes: Vec<Note> = Vec::new();

    // The headline count, with the manual split when known.
    let total_text = match summary.total_size_bytes {
        Some(bytes) => format!(" ({})", sys::human_bytes(bytes)),
        None => String::new(),
    };
    let split_text = match (summary.manual_count, summary.dependency_count) {
        (Some(manual), Some(deps)) => format!(
            " You chose {} of them directly; {} came in as dependencies.",
            manual, deps
        ),
        _ => String::new(),
    };
    let coverage_text = if summary.size_known > 0 && summary.size_known < summary.installed {
        format!(
            " Sizes are known for {} of them, and the total covers those.",
            summary.size_known
        )
    } else {
        String::new()
    };
    notes.push(Note {
        level: NoteLevel::Good,
        text: format!(
            "{} packages installed{}.{}{}",
            summary.installed, total_text, split_text, coverage_text
        ),
    });

    // Package state: whether the package manager itself
    // can still work. A broken state leads everything,
    // because the updates and removals below all depend
    // on it.
    match state.state {
        PackageStateKind::Broken => {
            let count = state.issue_count();
            let first = state.issues.first().map(|i| {
                format!(
                    " First: {} ({}).",
                    i.subject,
                    i.detail.trim_end_matches('.')
                )
            });
            notes.push(Note {
                level: NoteLevel::Look,
                text: format!(
                    "The package manager reports {} bad {} in its own database, so updates and installs can fail or refuse to start until it is repaired.{} `clinic check` names each one with the exact repair; fix this before the next upgrade.",
                    count,
                    plural(count, "state", "states"),
                    first.unwrap_or_default()
                ),
            });
        }
        PackageStateKind::Healthy => {
            notes.push(Note {
                level: NoteLevel::Good,
                text: "The package manager reports no bad state in its own database, so updates and installs can run.".to_string(),
            });
        }
        PackageStateKind::Unknown => {}
    }

    // Package trust: whether updates still prove where
    // they came from. Unsigned sources lead, because the
    // updates below install as root.
    match trust.state {
        TrustState::UnsignedAccepted => {
            let count = trust.offense_count();
            let first = trust
                .offenses
                .first()
                .map(|o| format!(" First: {} ({} in {}).", o.source, o.setting, o.file));
            notes.push(Note {
                level: NoteLevel::Look,
                text: format!(
                    "{} package {} unsigned packages, so the next update from {} installs whatever bytes arrive, as root, with no proof of who made them.{} `clinic check` names each source with the exact repair; fix this before the next upgrade.",
                    count,
                    plural(count, "source accepts", "sources accept"),
                    plural(count, "it", "them"),
                    first.unwrap_or_default()
                ),
            });
        }
        TrustState::Verified => {
            notes.push(Note {
                level: NoteLevel::Good,
                text: "Every package source read still verifies signatures, so updates prove where they came from before they install.".to_string(),
            });
        }
        TrustState::Unknown => {}
    }

    // Pending updates. Security updates lead.
    match (summary.pending_updates, summary.security_updates) {
        (Some(pending), Some(security)) if security > 0 => {
            notes.push(Note {
                level: NoteLevel::Look,
                text: format!(
                    "{} security {} waiting ({} {} in total). Run `sudo apt update && sudo apt upgrade` soon; the checkup counts them too, and nothing here updates the system for you.",
                    security,
                    plural(security, "update is", "updates are"),
                    pending,
                    plural(pending, "update", "updates")
                ),
            });
        }
        (Some(pending), _) if pending > 0 => {
            let level = if pending >= 10 {
                NoteLevel::Watch
            } else {
                NoteLevel::Good
            };
            notes.push(Note {
                level,
                text: format!(
                    "{} package {} waiting in the local lists. The count is as fresh as your last list refresh; `{}` brings the system current.",
                    pending,
                    plural(pending, "update is", "updates are"),
                    update_command(pm)
                ),
            });
        }
        (Some(_), _) => {
            notes.push(Note {
                level: NoteLevel::Good,
                text: "No updates are waiting in the local package lists. The lists are as fresh as your last refresh.".to_string(),
            });
        }
        (None, _) => {}
    }

    // Orphans, sized, pointed at the checkup.
    if let Some(count) = summary.orphan_count {
        if count > 0 {
            let names: Vec<String> = orphans.iter().map(|o| o.name.clone()).collect();
            let size_text = match summary.orphan_size_bytes {
                Some(bytes) => format!(" ({})", sys::human_bytes(bytes)),
                None => String::new(),
            };
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "{} orphan {}{} nothing needs anymore: {}. `clinic check` lists them with the removal command for your system.",
                    count,
                    plural(count, "package", "packages"),
                    size_text,
                    name_list(&names, count, 4)
                ),
            });
        }
    }

    // The cache, pointed at the checkup fix.
    if let Some(bytes) = summary.cache_bytes {
        if bytes >= CACHE_NOTE_BYTES {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "The downloaded package cache holds {}. It is only needed for reinstalls and downgrades; `clinic check` offers the cleanup with a preview first.",
                    sys::human_bytes(bytes)
                ),
            });
        }
    }

    // One package dominating the installed total.
    if let (Some(top), Some(total)) = (biggest.first(), summary.total_size_bytes) {
        if let Some(bytes) = top.size_bytes {
            let share = bytes as f64 * 100.0 / total.max(1) as f64;
            if bytes >= BIG_PACKAGE_BYTES && share >= BIG_PACKAGE_SHARE {
                notes.push(Note {
                    level: NoteLevel::Watch,
                    text: format!(
                        "{} alone is {}, {:.0} percent of everything installed. That is normal for large applications and toolchains; `clinic space` shows where its files sit.",
                        top.name,
                        sys::human_bytes(bytes),
                        share
                    ),
                });
            }
        }
    }

    // Foreign packages (Arch): built outside the official
    // repositories, usually from the AUR.
    if let Some(count) = summary.foreign_count {
        if count > 0 {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "{} packages came from outside the official repositories (the AUR or local builds). They are fine to keep, and worth remembering at upgrade time: their build recipes are community maintained.",
                    count
                ),
            });
        }
    }

    // Held packages (apt): pinned back from updates on purpose.
    if let Some(count) = summary.held_count {
        if count > 0 {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "{} packages are held back from updates. A hold is deliberate, and it also blocks security fixes for those packages until it is released with `sudo apt-mark unhold`.",
                    count
                ),
            });
        }
    }

    // App packages outside the system manager.
    let mut app_parts: Vec<String> = Vec::new();
    if let Some(n) = summary.snap_packages {
        app_parts.push(format!("{} snaps", n));
    }
    if let (Some(apps), Some(runtimes)) = (summary.flatpak_apps, summary.flatpak_runtimes) {
        app_parts.push(format!("{} flatpak apps ({} runtimes)", apps, runtimes));
    }
    if !app_parts.is_empty() {
        notes.push(Note {
            level: NoteLevel::Good,
            text: format!(
                "Installed outside the system packages: {}. The checkup's app-packages check watches their leftovers.",
                app_parts.join(", ")
            ),
        });
    }

    let verdict = if notes.iter().any(|n| n.level == NoteLevel::Look) {
        "Worth a look"
    } else {
        "All quiet"
    };
    (verdict.to_string(), notes)
}

/// Pick the singular or plural wording for a count.
fn plural(count: usize, one: &'static str, many: &'static str) -> &'static str {
    if count == 1 {
        one
    } else {
        many
    }
}

fn update_command(pm: PackageManager) -> &'static str {
    match pm {
        PackageManager::Pacman => "sudo pacman -Syu",
        PackageManager::Apt => "sudo apt update && sudo apt upgrade",
        PackageManager::Dnf => "sudo dnf upgrade",
        PackageManager::Zypper => "sudo zypper update",
        PackageManager::Apk => "sudo apk update && sudo apk upgrade",
        PackageManager::Unknown => "your package manager's update command",
    }
}

/// Plain-language note on what kind of package a name is.
/// Name patterns only; an unrecognized name gets no note
/// rather than an invented one.
pub fn package_note(name: &str) -> Option<&'static str> {
    let n = name;
    if n.contains("linux-headers")
        || n.ends_with("-dev")
        || n.ends_with("-devel")
        || n.ends_with("-headers")
    {
        return Some("Build headers and development files. Other software needs these to compile against this package; running programs usually do not.");
    }
    if n.ends_with("-dbgsym")
        || n.ends_with("-dbg")
        || n.contains("debuginfo")
        || n.contains("debugsource")
    {
        return Some("Debug symbols. They make crash reports readable and are only needed when diagnosing a failing program.");
    }
    if n.contains("firmware") {
        return Some("Device firmware: the small programs hardware such as network cards and graphics chips load when they start.");
    }
    if n == "kernel"
        || n.starts_with("linux-image")
        || n.starts_with("linux-modules")
        || n.starts_with("kernel-core")
        || n.starts_with("kernel-modules")
        || n.starts_with("linux-lts")
        || n.starts_with("linux-virt")
        || n.starts_with("linux-stable")
        || n.starts_with("linux-edge")
        || n.starts_with("linux-rpi")
    {
        return Some("Part of the Linux kernel itself, the core of the system. Old kernels pile up after updates; the checkup's old-kernels check handles the cleanup.");
    }
    if n.starts_with("fonts-") || n.ends_with("-fonts") || n.starts_with("font-") {
        return Some(
            "Fonts. Large font packages are common on systems that read many languages or scripts.",
        );
    }
    if n.ends_with("-doc") || n.ends_with("-docs") || n.contains("manpages") {
        return Some("Documentation for other packages. Safe to keep; it only costs disk space.");
    }
    // LibreOffice starts with "lib" but is an office suite,
    // not a library.
    if n.starts_with("lib") && !n.starts_with("libreoffice") {
        return Some("A shared library: code other programs load while they run. Libraries are rarely removed by hand; the package manager tracks what needs them.");
    }
    None
}

// ---- inventory parsers -----------------------------------------------

/// Parse the dpkg-query listing: status, name, installed size
/// in KiB, version, arch, tab separated. Only packages in the
/// installed state (status abbrev starting "ii") count;
/// config-files leftovers (rc) and half states do not.
fn parse_dpkg(stdout: &str) -> Vec<RawPackage> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 5 || !fields[0].trim().starts_with("ii") {
            continue;
        }
        let name = sys::sanitize_display(fields[1].trim());
        if name.is_empty() {
            continue;
        }
        let size_bytes = fields[2]
            .trim()
            .parse::<u64>()
            .ok()
            .map(|kib| kib.saturating_mul(1024));
        out.push(RawPackage {
            name,
            version: nonempty(fields[3]),
            arch: nonempty(fields[4]),
            size_bytes,
        });
    }
    out
}

/// Parse the rpm listing: name, size in bytes, version-release,
/// arch, tab separated. The gpg-pubkey pseudo packages are key
/// records, not software, and are skipped.
fn parse_rpm(stdout: &str) -> Vec<RawPackage> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 4 {
            continue;
        }
        let name = sys::sanitize_display(fields[0].trim());
        if name.is_empty() || name == "gpg-pubkey" {
            continue;
        }
        out.push(RawPackage {
            name,
            version: nonempty(fields[2]),
            arch: nonempty(fields[3]),
            size_bytes: fields[1].trim().parse::<u64>().ok(),
        });
    }
    out
}

/// Parse `pacman -Qi` output: one block per package, fields
/// as "Name            : value". The installed size carries a
/// unit suffix ("12.34 MiB").
fn parse_pacman_qi(stdout: &str) -> Vec<RawPackage> {
    let mut out = Vec::new();
    for block in stdout.split("\n\n") {
        let mut name: Option<String> = None;
        let mut version: Option<String> = None;
        let mut arch: Option<String> = None;
        let mut size_bytes: Option<u64> = None;
        for line in block.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "Name" => name = Some(sys::sanitize_display(value)),
                "Version" => version = nonempty(value),
                "Architecture" => arch = nonempty(value),
                "Installed Size" => size_bytes = sys::parse_size(value),
                _ => {}
            }
        }
        if let Some(name) = name.filter(|n| !n.is_empty()) {
            out.push(RawPackage {
                name,
                version,
                arch,
                size_bytes,
            });
        }
    }
    out
}

/// Parse `apk info -s` output: a "name-version installed
/// size:" line followed by the size in bytes. The name and
/// version split at the last dash whose tail starts with a
/// digit, so names with dashes survive.
fn parse_apk_info(stdout: &str) -> Vec<RawPackage> {
    let mut out = Vec::new();
    let mut pending: Option<(String, Option<String>)> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(head) = trimmed.strip_suffix(" installed size:") {
            let (name, version) = split_apk_name_version(head.trim());
            pending = Some((sys::sanitize_display(&name), version));
            continue;
        }
        if let Some((name, version)) = pending.take() {
            if !name.is_empty() {
                out.push(RawPackage {
                    name,
                    version,
                    arch: None,
                    size_bytes: trimmed.parse::<u64>().ok(),
                });
            }
        }
    }
    out
}

/// Split "musl-1.2.5-r0" into ("musl", Some("1.2.5-r0")) and
/// "alpine-baselayout-3.4-r0" into ("alpine-baselayout", ...).
fn split_apk_name_version(head: &str) -> (String, Option<String>) {
    let bytes = head.as_bytes();
    for i in (0..bytes.len()).rev() {
        if bytes[i] == b'-' {
            let tail = &head[i + 1..];
            if tail.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                return (head[..i].to_string(), Some(tail.to_string()));
            }
        }
    }
    (head.to_string(), None)
}

fn nonempty(field: &str) -> Option<String> {
    let value = sys::sanitize_display(field.trim());
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

/// Parse a name listing into a set. apt-mark prints bare
/// names (sometimes with an arch suffix), pacman -Qe prints
/// "name version", dnf userinstalled prints bare names, and
/// the apk world file carries version constraints
/// ("busybox=1.36"). The first token, minus any constraint
/// or arch suffix, is the name.
fn parse_name_list(stdout: &str, pm: PackageManager) -> HashSet<String> {
    let mut out = HashSet::new();
    for line in stdout.lines() {
        let token = line.split_whitespace().next().unwrap_or("");
        if token.is_empty() || token.starts_with('#') {
            continue;
        }
        let name = match pm {
            PackageManager::Apk => token
                .split(['=', '<', '>', '~'])
                .next()
                .unwrap_or("")
                .to_string(),
            PackageManager::Apt => token.split(':').next().unwrap_or("").to_string(),
            _ => token.to_string(),
        };
        if !name.is_empty() {
            out.insert(sys::sanitize_display(&name));
        }
    }
    out
}

/// Count `snap list` rows. The first line is the header.
fn count_snap_list(stdout: &str) -> usize {
    stdout
        .lines()
        .skip(1)
        .filter(|l| !l.trim().is_empty())
        .count()
}

fn count_lines(stdout: &str) -> usize {
    stdout.lines().filter(|l| !l.trim().is_empty()).count()
}

// ---- orphan and update parsers ---------------------------------------
//
// These parsers are shared with the packages check, which
// counts the same lists. They live here so the check and the
// tool can never disagree about what a listing says.

/// Orphan names from the manager's orphan listing.
fn orphan_names(pm: PackageManager, stdout: &str) -> Vec<String> {
    match pm {
        PackageManager::Apt => apt_autoremove_names(stdout),
        PackageManager::Zypper => zypper_package_names(stdout),
        _ => stdout
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect(),
    }
}

/// Package names from `apt-get -s autoremove` "Remv pkg [ver]"
/// lines.
pub fn apt_autoremove_names(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| l.strip_prefix("Remv "))
        .filter_map(|rest| rest.split_whitespace().next())
        .map(|s| s.to_string())
        .collect()
}

/// Package names from a `zypper packages` table. Rows look
/// like `i | @System | libfoo | 1.0-1 | x86_64`; the header
/// and the separator line carry no install status and are
/// skipped.
pub fn zypper_package_names(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| {
            let fields: Vec<&str> = l.split('|').collect();
            if fields.len() < 5 || !fields[0].contains('i') {
                return None;
            }
            let name = fields[2].trim();
            if name.is_empty() {
                None
            } else {
                Some(name.to_string())
            }
        })
        .collect()
}

/// Pending update names, plus the security count where the
/// manager marks it (apt only; null elsewhere).
fn update_names(pm: PackageManager, stdout: &str) -> (Vec<String>, Option<usize>) {
    match pm {
        PackageManager::Apt => {
            let (names, security) = apt_upgradable(stdout);
            (names, Some(security))
        }
        PackageManager::Pacman => (
            stdout
                .lines()
                .filter_map(|l| l.split_whitespace().next())
                .map(|s| s.to_string())
                .collect(),
            None,
        ),
        PackageManager::Dnf => (dnf_update_names(stdout), None),
        PackageManager::Zypper => (zypper_update_names(stdout), None),
        PackageManager::Apk => (apk_update_names(stdout), None),
        PackageManager::Unknown => (Vec::new(), None),
    }
}

/// Upgradable names and security count from
/// `apt list --upgradable` output.
pub fn apt_upgradable(stdout: &str) -> (Vec<String>, usize) {
    let mut names = Vec::new();
    let mut security = 0;
    for line in stdout.lines() {
        if line.starts_with("Listing") || line.trim().is_empty() {
            continue;
        }
        if line.contains("[upgradable from") {
            if let Some(name) = line.split('/').next() {
                let name = name.trim();
                if !name.is_empty() {
                    names.push(name.to_string());
                }
            }
            if line.contains("-security") {
                security += 1;
            }
        }
    }
    (names, security)
}

/// Update names from `dnf check-update -q` output. The
/// trailing "Obsoleting Packages" section lists replacements
/// a second time and must not double the count. Names carry
/// an arch suffix (vim.x86_64), stripped to the bare name.
pub fn dnf_update_names(stdout: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in stdout.lines() {
        if line.starts_with("Obsoleting Packages") {
            break;
        }
        if line.split_whitespace().count() >= 3 {
            if let Some(token) = line.split_whitespace().next() {
                let name = match token.rsplit_once('.') {
                    Some((bare, _arch)) => bare.to_string(),
                    None => token.to_string(),
                };
                names.push(name);
            }
        }
    }
    names
}

/// Update names from `zypper list-updates` output. Rows
/// carry a `v` status (`v | repo | name | current |
/// available | arch`).
pub fn zypper_update_names(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| {
            let fields: Vec<&str> = l.split('|').collect();
            if fields.len() >= 5 && fields[0].trim() == "v" {
                let name = fields[2].trim();
                if name.is_empty() {
                    None
                } else {
                    Some(name.to_string())
                }
            } else {
                None
            }
        })
        .collect()
}

/// Update names from `apk version -l '<'` output. Lines look
/// like `musl-1.2.5-r0 < 1.2.5-r1`.
pub fn apk_update_names(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter(|l| l.contains(" < "))
        .filter_map(|l| l.split(" < ").next())
        .map(|head| split_apk_name_version(head.trim()).0)
        .filter(|name| !name.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn debian() -> DistroInfo {
        DistroInfo::parse("NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n")
    }

    fn arch() -> DistroInfo {
        DistroInfo::parse("NAME=\"Arch Linux\"\nID=arch\n")
    }

    fn fedora() -> DistroInfo {
        DistroInfo::parse("NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=41\n")
    }

    fn suse() -> DistroInfo {
        DistroInfo::parse(
            "NAME=\"openSUSE Tumbleweed\"\nID=opensuse-tumbleweed\nID_LIKE=\"opensuse suse\"\n",
        )
    }

    fn alpine() -> DistroInfo {
        DistroInfo::parse("NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.22.1\n")
    }

    const DPKG: &str = "ii \tbash\t3000\t5.2-1\tamd64\nii \tlinux-image-6.8.0-45-generic\t12000\t6.8.0-45.45\tamd64\nii \tlibssl3t64\t6000\t3.0.13-1\tamd64\nii \ttexlive-full\t900000\t2023.1\tall\nrc \toldpkg\t100\t1.0\tamd64\nii \tnosize\t\t1.0\tamd64\n";

    #[test]
    fn dpkg_parses_installed_only() {
        let pkgs = parse_dpkg(DPKG);
        assert_eq!(pkgs.len(), 5);
        assert_eq!(pkgs[0].name, "bash");
        assert_eq!(pkgs[0].size_bytes, Some(3000 * 1024));
        assert_eq!(pkgs[4].name, "nosize");
        assert_eq!(pkgs[4].size_bytes, None);
    }

    #[test]
    fn rpm_parses_and_skips_pubkeys() {
        let text = "bash\t4000000\t5.2-1.fc41\tx86_64\ngpg-pubkey\t0\t4f2a6fd2-62a7d453\t(none)\nvim\t2000000\t9.1-1.fc41\tx86_64\n";
        let pkgs = parse_rpm(text);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[1].name, "vim");
        assert_eq!(pkgs[1].size_bytes, Some(2_000_000));
    }

    #[test]
    fn pacman_qi_parses_blocks() {
        let text = "Name            : bash\nVersion         : 5.2-1\nArchitecture    : x86_64\nInstalled Size  : 3.10 MiB\n\nName            : linux\nVersion         : 6.12-1\nArchitecture    : x86_64\nInstalled Size  : 150.5 MiB\n";
        let pkgs = parse_pacman_qi(text);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].name, "bash");
        assert_eq!(pkgs[0].size_bytes, sys::parse_size("3.10 MiB"));
        assert_eq!(pkgs[1].version.as_deref(), Some("6.12-1"));
    }

    #[test]
    fn apk_info_parses_sizes() {
        let text = "musl-1.2.5-r0 installed size:\n  655360\nalpine-baselayout-3.4.3-r0 installed size:\n  123456\n";
        let pkgs = parse_apk_info(text);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].name, "musl");
        assert_eq!(pkgs[0].version.as_deref(), Some("1.2.5-r0"));
        assert_eq!(pkgs[1].name, "alpine-baselayout");
        assert_eq!(pkgs[1].size_bytes, Some(123456));
    }

    #[test]
    fn name_lists_handle_each_manager() {
        let apt = parse_name_list("bash\nlibfoo:amd64\n", PackageManager::Apt);
        assert!(apt.contains("bash") && apt.contains("libfoo"));
        let pac = parse_name_list("bash 5.2-1\nvim 9.1-1\n", PackageManager::Pacman);
        assert!(pac.contains("bash") && pac.contains("vim"));
        let world = parse_name_list("musl\nbusybox=1.36.1-r0\n# comment\n", PackageManager::Apk);
        assert!(world.contains("musl") && world.contains("busybox"));
        assert_eq!(world.len(), 2);
    }

    #[test]
    fn shared_parsers_match_the_check() {
        assert_eq!(
            apt_autoremove_names("Remv libfoo [1.0]\nRemv libbar [2.0]\n"),
            vec!["libfoo", "libbar"]
        );
        let (names, security) = apt_upgradable(
            "Listing... Done\nvim/noble-updates 2:9.1 amd64 [upgradable from: 2:9.0]\nopenssl/noble-security 3.0 amd64 [upgradable from: 2.9]\n",
        );
        assert_eq!(names, vec!["vim", "openssl"]);
        assert_eq!(security, 1);
        assert_eq!(
            dnf_update_names("vim.x86_64  9.1-1  updates\n\nObsoleting Packages\nvim-minimal.x86_64  9.1-1  updates\n"),
            vec!["vim"]
        );
        assert_eq!(
            zypper_package_names("S  | Repository | Name   | Version | Arch\n---+------------+--------+---------+-------\ni  | @System    | libfoo | 1.0-1   | x86_64\n"),
            vec!["libfoo"]
        );
        assert_eq!(
            zypper_update_names("v | Main | openssl | 3.0.1-1 | 3.0.2-1 | x86_64\n"),
            vec!["openssl"]
        );
        assert_eq!(
            apk_update_names("musl-1.2.5-r0 < 1.2.5-r1\nbusybox-1.36.1-r0 < 1.36.1-r2\n"),
            vec!["musl", "busybox"]
        );
    }

    #[test]
    fn debian_report_counts_and_sorts() {
        let report = collect_from(
            &debian(),
            PackagesInput {
                inventory: Some(DPKG),
                manual: Some("bash\ntexlive-full\n"),
                held: Some("bash\n"),
                orphans: Some("Remv libssl3t64 [3.0]\n"),
                updates: Some("Listing...\nopenssl/noble-security 3.0 amd64 [upgradable from: 2.9]\nvim/noble-updates 9.1 amd64 [upgradable from: 9.0]\n"),
                cache_bytes: Some(600 * 1024 * 1024),
                ..Default::default()
            },
            &PackagesOptions::default(),
        );
        assert_eq!(report.package_manager, PackageManager::Apt);
        assert_eq!(report.summary.installed, 5);
        assert_eq!(report.summary.size_known, 4);
        assert_eq!(report.summary.manual_count, Some(2));
        assert_eq!(report.summary.dependency_count, Some(3));
        assert_eq!(report.summary.held_count, Some(1));
        assert_eq!(report.summary.orphan_count, Some(1));
        assert_eq!(report.summary.orphan_size_bytes, Some(6000 * 1024));
        assert_eq!(report.summary.pending_updates, Some(2));
        assert_eq!(report.summary.security_updates, Some(1));
        assert_eq!(report.biggest[0].name, "texlive-full");
        assert_eq!(report.biggest[0].manual, Some(true));
        assert_eq!(report.biggest.last().unwrap().name, "nosize");
        assert_eq!(report.updates, vec!["openssl", "vim"]);
        // Security updates make it worth a look.
        assert_eq!(report.verdict, "Worth a look");
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("1 security update is waiting")));
        assert!(report.notes.iter().any(|n| n.text.contains("orphan")));
        assert!(report.notes.iter().any(|n| n.text.contains("cache")));
        assert!(report.notes.iter().any(|n| n.text.contains("held back")));
        // The kernel package carries its plain note.
        let kernel = report
            .biggest
            .iter()
            .find(|p| p.name.starts_with("linux-image"))
            .unwrap();
        assert!(kernel.note.as_deref().unwrap().contains("kernel"));
    }

    #[test]
    fn unsigned_trust_leads_the_read_and_verified_reads_quiet() {
        use crate::package_trust::{PackageTrustSummary, TrustOffense, TrustState};
        let unsigned = collect_from(
            &debian(),
            PackagesInput {
                inventory: Some(DPKG),
                trust: Some(PackageTrustSummary {
                    state: TrustState::UnsignedAccepted,
                    offenses: vec![TrustOffense {
                        source: "every apt source".to_string(),
                        file: "/etc/apt/apt.conf.d/99local".to_string(),
                        setting: "APT::Get::AllowUnauthenticated \"true\"".to_string(),
                        repair: "set it to \"false\"".to_string(),
                        global: true,
                    }],
                    hidden_offenses: 0,
                    global_offense: true,
                    detail: "package signature checks are switched off for every source"
                        .to_string(),
                }),
                ..Default::default()
            },
            &PackagesOptions::default(),
        );
        assert_eq!(unsigned.verdict, "Worth a look");
        let note = unsigned
            .notes
            .iter()
            .find(|n| n.text.contains("unsigned packages"))
            .unwrap();
        assert_eq!(note.level, NoteLevel::Look);
        assert!(note.text.contains("every apt source"));
        assert!(note.text.contains("before the next upgrade"));
        assert!(!note.text.contains('\u{2014}'));

        let verified = collect_from(
            &debian(),
            PackagesInput {
                inventory: Some(DPKG),
                trust: Some(PackageTrustSummary {
                    state: TrustState::Verified,
                    detail: "every package source read still verifies package signatures"
                        .to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            &PackagesOptions::default(),
        );
        assert_eq!(verified.verdict, "All quiet");
        assert!(verified
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Good && n.text.contains("verifies signatures")));

        // An unknown trust state with a real reason lands
        // in unavailable; the not-collected default does
        // not.
        let unknown = collect_from(
            &debian(),
            PackagesInput {
                inventory: Some(DPKG),
                trust: Some(PackageTrustSummary {
                    state: TrustState::Unknown,
                    detail: "no package source configuration could be read".to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            &PackagesOptions::default(),
        );
        assert!(unknown
            .unavailable
            .iter()
            .any(|u| u.contains("Package trust: no package source configuration")));
    }

    #[test]
    fn broken_state_leads_the_read_and_healthy_reads_quiet() {
        use crate::package_state::{PackageIssueKind, PackageStateIssue};
        let broken = collect_from(
            &debian(),
            PackagesInput {
                inventory: Some(DPKG),
                state: Some(PackageStateSummary {
                    state: PackageStateKind::Broken,
                    issues: vec![PackageStateIssue {
                        kind: PackageIssueKind::DpkgBadState,
                        subject: "foo:amd64".to_string(),
                        detail: "dpkg lists this package as only half configured.".to_string(),
                        repair: "Run `sudo dpkg --configure -a`.".to_string(),
                    }],
                    hidden_issues: 0,
                    detail: "dpkg --audit lists 1 package in a bad state.".to_string(),
                }),
                ..Default::default()
            },
            &PackagesOptions::default(),
        );
        assert_eq!(broken.verdict, "Worth a look");
        let note = broken
            .notes
            .iter()
            .find(|n| n.text.contains("package manager reports"))
            .unwrap();
        assert_eq!(note.level, NoteLevel::Look);
        assert!(note.text.contains("foo:amd64"));
        assert!(note.text.contains("before the next upgrade"));
        assert!(!note.text.contains('\u{2014}'));

        let healthy = collect_from(
            &debian(),
            PackagesInput {
                inventory: Some(DPKG),
                state: Some(PackageStateSummary {
                    state: PackageStateKind::Healthy,
                    detail: "dpkg --audit reports no packages in a bad state.".to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            &PackagesOptions::default(),
        );
        assert!(healthy
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Good && n.text.contains("no bad state")));

        // An unknown state with a real reason lands in
        // unavailable; the not-collected default does not.
        let unknown = collect_from(
            &debian(),
            PackagesInput {
                inventory: Some(DPKG),
                state: Some(PackageStateSummary {
                    state: PackageStateKind::Unknown,
                    detail: "dpkg is not installed.".to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            &PackagesOptions::default(),
        );
        assert!(unknown
            .unavailable
            .iter()
            .any(|u| u.contains("Package state: dpkg is not installed")));
    }

    #[test]
    fn arch_report_marks_foreign() {
        let report = collect_from(
            &arch(),
            PackagesInput {
                inventory: Some("Name            : bash\nVersion         : 5.2-1\nArchitecture    : x86_64\nInstalled Size  : 3.10 MiB\n\nName            : yay\nVersion         : 12-1\nArchitecture    : x86_64\nInstalled Size  : 5.00 MiB\n"),
                manual: Some("bash 5.2-1\nyay 12-1\n"),
                foreign: Some("yay 12-1\n"),
                orphans: Some(""),
                updates: Some("linux 6.11-1 -> 6.12-1\n"),
                ..Default::default()
            },
            &PackagesOptions::default(),
        );
        assert_eq!(report.summary.foreign_count, Some(1));
        assert_eq!(report.summary.orphan_count, Some(0));
        assert_eq!(report.summary.pending_updates, Some(1));
        assert_eq!(report.summary.security_updates, None);
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("outside the official repositories")));
        assert_eq!(report.verdict, "All quiet");
    }

    #[test]
    fn suse_manual_is_honestly_unknown() {
        let report = collect_from(
            &suse(),
            PackagesInput {
                inventory: Some("bash\t4000000\t5.2-1\tx86_64\n"),
                orphans: Some("i  | @System | libfoo | 1.0-1 | x86_64\n"),
                updates: Some("No updates found.\n"),
                ..Default::default()
            },
            &PackagesOptions::default(),
        );
        assert_eq!(report.summary.manual_count, None);
        assert_eq!(report.biggest[0].manual, None);
        assert!(report
            .unavailable
            .iter()
            .any(|u| u.contains("zypper does not mark")));
        // The orphan name is not in the inventory: counted, unsized.
        assert_eq!(report.summary.orphan_count, Some(1));
        assert_eq!(report.orphans[0].size_bytes, None);
        assert_eq!(report.summary.pending_updates, Some(0));
    }

    #[test]
    fn alpine_has_no_orphan_list() {
        let report = collect_from(
            &alpine(),
            PackagesInput {
                inventory: Some("musl-1.2.5-r0 installed size:\n  655360\n"),
                manual: Some("musl\n"),
                updates: Some("musl-1.2.5-r0 < 1.2.5-r1\n"),
                ..Default::default()
            },
            &PackagesOptions::default(),
        );
        assert_eq!(report.summary.manual_count, Some(1));
        assert_eq!(report.summary.orphan_count, None);
        assert!(report
            .unavailable
            .iter()
            .any(|u| u.contains("apk removes unneeded")));
        assert_eq!(report.updates, vec!["musl"]);
    }

    #[test]
    fn fedora_orphans_match_through_arch_suffix() {
        let report = collect_from(
            &fedora(),
            PackagesInput {
                inventory: Some("vim\t2000000\t9.1-1\tx86_64\nlibfoo\t500000\t1.0-1\tx86_64\n"),
                manual: Some("vim\n"),
                orphans: Some("libfoo.x86_64\n"),
                updates: Some("vim.x86_64  9.2-1  updates\n"),
                ..Default::default()
            },
            &PackagesOptions::default(),
        );
        assert_eq!(report.summary.orphan_count, Some(1));
        assert_eq!(report.orphans[0].size_bytes, Some(500_000));
        assert_eq!(report.updates, vec!["vim"]);
    }

    #[test]
    fn missing_inventory_is_no_package_data() {
        let report = collect_from(
            &debian(),
            PackagesInput::default(),
            &PackagesOptions::default(),
        );
        assert_eq!(report.verdict, "No package data");
        assert_eq!(report.summary.installed, 0);
        assert!(report.biggest.is_empty());
        assert!(!report.unavailable.is_empty());
    }

    #[test]
    fn top_cap_and_hidden_count() {
        let report = collect_from(
            &debian(),
            PackagesInput {
                inventory: Some(DPKG),
                ..Default::default()
            },
            &PackagesOptions { top: 2 },
        );
        assert_eq!(report.biggest.len(), 2);
        assert_eq!(report.hidden_biggest, 3);
    }

    #[test]
    fn snap_and_flatpak_counts() {
        let report = collect_from(
            &debian(),
            PackagesInput {
                inventory: Some(DPKG),
                snap: Some("Name  Version  Rev  Tracking  Publisher  Notes\ncore22  1  1  latest/stable  canonical  base\nfirefox  1  1  latest/stable  mozilla  -\n"),
                flatpak_apps: Some("org.mozilla.firefox\norg.gimp.GIMP\n"),
                flatpak_runtimes: Some("org.freedesktop.Platform\n"),
                ..Default::default()
            },
            &PackagesOptions::default(),
        );
        assert_eq!(report.summary.snap_packages, Some(2));
        assert_eq!(report.summary.flatpak_apps, Some(2));
        assert_eq!(report.summary.flatpak_runtimes, Some(1));
        assert!(report.notes.iter().any(|n| n.text.contains("snaps")));
    }

    #[test]
    fn package_notes_cover_kinds() {
        assert!(package_note("linux-headers-6.8")
            .unwrap()
            .contains("headers"));
        assert!(package_note("libssl-dev").unwrap().contains("headers"));
        assert!(package_note("libssl3").unwrap().contains("library"));
        assert!(package_note("linux-firmware").unwrap().contains("firmware"));
        assert!(package_note("fonts-noto").unwrap().contains("Fonts"));
        assert!(package_note("python3-doc")
            .unwrap()
            .contains("Documentation"));
        assert!(package_note("bash").is_none());
        assert!(package_note("libreoffice-core").is_none());
    }
}
