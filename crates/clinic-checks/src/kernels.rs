//! Old kernels: keep the running one plus one fallback, treat the rest.
//!
//! Safety rules, in order: the running kernel is never removed; a kernel
//! newer than the running one is never removed either, because it is the
//! one waiting for a reboot; and one fallback older than the running
//! kernel always stays, so the machine keeps two bootable kernels.
//! Sizes come from the package database and are reported as "about"
//! numbers, because generated files such as the initramfs are not part
//! of a package's recorded size.

use std::cmp::Ordering;

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, DistroFamily, Family, Finding, FixPlan, FixStep,
    Impact, Safety, ScoreCategory, Severity,
};

pub struct KernelsCheck;

impl Check for KernelsCheck {
    fn id(&self) -> &'static str {
        "old-kernels"
    }

    fn family(&self) -> Family {
        Family::Disk
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let running = running_kernel();
        match ctx.distro.family {
            DistroFamily::Debian | DistroFamily::Fedora if running.is_empty() => {
                CheckOutcome::skipped("could not determine the running kernel")
            }
            DistroFamily::Debian => debian(&running),
            DistroFamily::Fedora => fedora(&running),
            DistroFamily::Arch => arch(),
            DistroFamily::Suse | DistroFamily::Alpine | DistroFamily::Unknown => {
                CheckOutcome::skipped("kernel check supports Arch/Debian/Fedora families")
            }
        }
    }
}

fn running_kernel() -> String {
    sys::run_capture("uname", &["-r"])
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_default()
}

fn kernel_word(n: usize) -> &'static str {
    if n == 1 {
        "kernel"
    } else {
        "kernels"
    }
}

// ---------------------------------------------------------------- Debian

/// Kernel packages found in the dpkg database.
struct DebianKernelPkgs {
    /// Image version (e.g. "6.8.0-45-generic") and size in bytes.
    images: Vec<(String, u64)>,
    /// Companion package name (modules, modules-extra, headers) and size.
    companions: Vec<(String, u64)>,
}

fn debian(running: &str) -> CheckOutcome {
    // dpkg-query exits nonzero when one pattern matches nothing, but it
    // still prints the matches for the other patterns, so judge by the
    // output rather than the exit code.
    let out = match sys::run_capture(
        "dpkg-query",
        &[
            "-W",
            "-f=${Package} ${Status} ${Installed-Size}\n",
            "linux-image-*",
            "linux-modules-*",
            "linux-headers-*",
        ],
    ) {
        Some(o) if !o.stdout.trim().is_empty() => o,
        // The tool ran but matched nothing: this machine's kernel is
        // not managed by dpkg (common in VMs and containers).
        Some(_) => return CheckOutcome::skipped("no kernel packages found in the dpkg database"),
        None => return CheckOutcome::skipped("dpkg-query unavailable"),
    };
    let pkgs = parse_debian_packages(&out.stdout);
    let versions: Vec<String> = pkgs.images.iter().map(|(v, _)| v.clone()).collect();
    let sel = select_debian_removable(&versions, running);
    if sel.removable.is_empty() {
        return CheckOutcome::clean();
    }

    // Purge each removable image together with its module and header
    // packages, which is where most of the space actually sits.
    let mut purge: Vec<String> = Vec::new();
    let mut bytes: u64 = 0;
    for version in &sel.removable {
        purge.push(format!("linux-image-{}", version));
        if let Some((_, size)) = pkgs.images.iter().find(|(v, _)| v == version) {
            bytes += size;
        }
        for name in debian_companion_names(version) {
            if let Some((_, size)) = pkgs.companions.iter().find(|(n, _)| *n == name) {
                purge.push(name);
                bytes += size;
            }
        }
    }

    let older_list: Vec<String> = {
        let mut all = sel.removable.clone();
        if let Some(f) = &sel.fallback {
            all.push(f.clone());
        }
        all
    };
    let size_note = if bytes > 0 {
        format!(
            " Together with their module and header packages they take about {}.",
            sys::human_bytes(bytes)
        )
    } else {
        String::new()
    };
    let reboot_note = match &sel.newer {
        Some(newer) => format!(
            " A newer kernel ({}) is already installed and waiting for a reboot. \
             This cleanup only touches kernels older than the one you are \
             running, so the new kernel is not affected. Reboot when \
             convenient to start using it.",
            newer
        ),
        None => String::new(),
    };

    let mut finding = Finding::new(
        "old-kernels",
        "old-kernels",
        Family::Disk,
        format!(
            "{} old {} can be removed",
            sel.removable.len(),
            kernel_word(sel.removable.len())
        ),
        format!(
            "You are running kernel {}. {} older {} installed: {}. One \
             fallback ({}) is worth keeping in case a new kernel misbehaves. \
             The rest ({}) only take space in /boot and /usr/lib/modules.{}\
             {} Removing them leaves the running kernel and the fallback \
             untouched.",
            running,
            older_list.len(),
            if older_list.len() == 1 {
                "kernel is"
            } else {
                "kernels are"
            },
            older_list.join(", "),
            sel.fallback.as_deref().unwrap_or("none"),
            sel.removable.join(", "),
            size_note,
            reboot_note
        ),
        Severity::Low,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::ReclaimableJunk,
        2.0,
        if bytes > 0 {
            format!(
                "{} removable old kernels ({})",
                sel.removable.len(),
                sys::human_bytes(bytes)
            )
        } else {
            format!("{} removable old kernels", sel.removable.len())
        },
    ))
    .with_fix(
        FixPlan::new(
            "Remove old kernels (keep running + 1 fallback)",
            Safety::Confirm,
            vec![FixStep::Command {
                program: "apt-get".into(),
                args: {
                    let mut a = vec!["purge".into(), "-y".into()];
                    a.extend(purge);
                    a
                },
                sudo: true,
                description: "Purge old kernel images with their modules and headers".into(),
                undo: None,
            }],
        )
        .with_warning(
            "Purged kernels cannot be restored by the clinic. The running \
             kernel and one fallback stay installed, so the machine keeps \
             two bootable kernels.",
        ),
    );
    if bytes > 0 {
        finding = finding.with_impact(Impact::bytes(bytes));
    }
    CheckOutcome::findings(vec![finding])
}

/// Which installed versions may go, which one is the kept fallback, and
/// whether a newer kernel is waiting for a reboot.
struct KernelSelection {
    removable: Vec<String>,
    fallback: Option<String>,
    newer: Option<String>,
}

/// Only kernels older than the running one are candidates, and the
/// newest of those stays as the fallback. Kernels newer than the
/// running one are never candidates: they are what the next reboot
/// should boot.
fn select_debian_removable(versions: &[String], running: &str) -> KernelSelection {
    let mut sorted: Vec<String> = versions.to_vec();
    sorted.sort_by(|a, b| sys::version_cmp(a, b));
    sorted.dedup();
    let older: Vec<String> = sorted
        .iter()
        .filter(|v| sys::version_cmp(v, running) == Ordering::Less)
        .cloned()
        .collect();
    let newer = sorted
        .iter()
        .rev()
        .find(|v| sys::version_cmp(v, running) == Ordering::Greater)
        .cloned();
    if older.len() <= 1 {
        return KernelSelection {
            removable: Vec::new(),
            fallback: older.last().cloned(),
            newer,
        };
    }
    KernelSelection {
        removable: older[..older.len() - 1].to_vec(),
        fallback: older.last().cloned(),
        newer,
    }
}

/// Companion package names that belong to one kernel version: the
/// module packages and the header packages (flavor-specific and the
/// shared base headers).
fn debian_companion_names(version: &str) -> Vec<String> {
    let mut names = vec![
        format!("linux-modules-{}", version),
        format!("linux-modules-extra-{}", version),
        format!("linux-headers-{}", version),
    ];
    if let Some(base) = debian_base_version(version) {
        names.push(format!("linux-headers-{}", base));
    }
    names
}

/// "6.8.0-45-generic" -> "6.8.0-45". The flavor is the suffix after the
/// last dash when it starts with a letter; a numeric suffix is part of
/// the version and stays.
fn debian_base_version(version: &str) -> Option<String> {
    let (base, flavor) = version.rsplit_once('-')?;
    if flavor
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
    {
        Some(base.to_string())
    } else {
        None
    }
}

/// Parse dpkg-query lines like
/// "linux-image-6.8.0-45-generic install ok installed 12345", where the
/// last field is the installed size in KiB. Only packages in
/// "install ok installed" state count; meta packages such as
/// linux-image-generic are not real kernels and never match.
fn parse_debian_packages(stdout: &str) -> DebianKernelPkgs {
    let mut images = Vec::new();
    let mut companions = Vec::new();
    for line in stdout.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let package = fields[0];
        let (status, size_kib) = match fields.last().and_then(|f| f.parse::<u64>().ok()) {
            Some(size) if fields.len() >= 5 => (fields[1..fields.len() - 1].join(" "), size),
            _ => (fields[1..].join(" "), 0),
        };
        if status != "install ok installed" {
            continue;
        }
        let size = size_kib.saturating_mul(1024);
        if let Some(rest) = package.strip_prefix("linux-image-") {
            if rest.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                images.push((rest.to_string(), size));
            }
        } else if package.starts_with("linux-modules-") || package.starts_with("linux-headers-") {
            companions.push((package.to_string(), size));
        }
    }
    DebianKernelPkgs { images, companions }
}

// ---------------------------------------------------------------- Fedora

fn fedora(running: &str) -> CheckOutcome {
    // rpm exits nonzero when a named package is not installed, but it
    // still prints the ones that are, so judge by the parsed output.
    let out = match sys::run_capture(
        "rpm",
        &[
            "-q",
            "--queryformat",
            "%{NAME} %{VERSION}-%{RELEASE} %{SIZE}\\n",
            "kernel",
            "kernel-core",
            "kernel-modules",
            "kernel-modules-extra",
        ],
    ) {
        Some(o) => o,
        None => return CheckOutcome::skipped("rpm unavailable"),
    };
    let pkgs = parse_fedora_kernels(&out.stdout);
    if pkgs.is_empty() {
        return CheckOutcome::skipped("rpm returned no kernel packages");
    }
    let sel = select_fedora_removable(&pkgs, running);
    if sel.removable.is_empty() {
        return CheckOutcome::clean();
    }

    let size_note = if sel.bytes > 0 {
        format!(" They take about {}.", sys::human_bytes(sel.bytes))
    } else {
        String::new()
    };
    let reboot_note = if sel.running_is_oldest_kept {
        " A newer kernel is already installed; reboot to start using it. \
         The running kernel is never removed by this cleanup."
    } else {
        ""
    };

    let mut finding = Finding::new(
        "old-kernels",
        "old-kernels",
        Family::Disk,
        format!(
            "{} old {} can be removed",
            sel.removable.len(),
            kernel_word(sel.removable.len())
        ),
        format!(
            "Fedora keeps old kernels as fallbacks; you have {} installed \
             (running {}): {}. Keeping the two newest is plenty, and the \
             running kernel always stays. The older ones ({}) only take \
             space in /boot and /usr/lib/modules.{}{} `dnf remove \
             --oldinstallonly` with a limit of two removes exactly those.",
            sel.versions.len(),
            running,
            sel.versions.join(", "),
            sel.removable.join(", "),
            size_note,
            reboot_note
        ),
        Severity::Low,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::ReclaimableJunk,
        2.0,
        if sel.bytes > 0 {
            format!(
                "{} removable old kernels ({})",
                sel.removable.len(),
                sys::human_bytes(sel.bytes)
            )
        } else {
            format!("{} removable old kernels", sel.removable.len())
        },
    ))
    .with_fix(
        FixPlan::new(
            "Remove old kernels beyond the newest two",
            Safety::Confirm,
            vec![FixStep::Command {
                program: "dnf".into(),
                args: vec![
                    "remove".into(),
                    "--oldinstallonly".into(),
                    "--setopt=installonly_limit=2".into(),
                    "-y".into(),
                ],
                sudo: true,
                description: "Remove old installonly kernel packages".into(),
                undo: None,
            }],
        )
        .with_warning(
            "Removed kernels cannot be restored by the clinic. The two \
             newest kernels and the running kernel stay installed.",
        ),
    );
    if sel.bytes > 0 {
        finding = finding.with_impact(Impact::bytes(sel.bytes));
    }
    CheckOutcome::findings(vec![finding])
}

struct FedoraSelection {
    /// All installed kernel versions, ascending.
    versions: Vec<String>,
    removable: Vec<String>,
    bytes: u64,
    /// True when the running kernel is kept only because it is running,
    /// i.e. two newer kernels exist and a reboot is pending.
    running_is_oldest_kept: bool,
}

/// dnf with installonly_limit=2 keeps the two newest installonly
/// kernels and never removes the running one, so the removable set is
/// every version outside that kept set.
fn select_fedora_removable(pkgs: &[(String, String, u64)], running: &str) -> FedoraSelection {
    let mut versions: Vec<String> = pkgs.iter().map(|(_, v, _)| v.clone()).collect();
    versions.sort_by(|a, b| sys::version_cmp(a, b));
    versions.dedup();
    let is_running = |v: &str| running == v || running.starts_with(&format!("{}.", v));
    let newest_two: Vec<&String> = versions.iter().rev().take(2).collect();
    let removable: Vec<String> = versions
        .iter()
        .filter(|v| !newest_two.contains(v) && !is_running(v))
        .cloned()
        .collect();
    let bytes: u64 = pkgs
        .iter()
        .filter(|(_, v, _)| removable.contains(v))
        .map(|(_, _, size)| size)
        .sum();
    let running_is_oldest_kept = versions
        .iter()
        .any(|v| is_running(v) && !newest_two.contains(&v));
    FedoraSelection {
        versions,
        removable,
        bytes,
        running_is_oldest_kept,
    }
}

/// Parse rpm queryformat lines like "kernel-core 6.11.4-301.fc41 12345678".
/// Lines such as "package kernel-modules-extra is not installed" do not
/// match the shape and are ignored.
fn parse_fedora_kernels(stdout: &str) -> Vec<(String, String, u64)> {
    let mut pkgs = Vec::new();
    for line in stdout.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 3 || !fields[0].starts_with("kernel") {
            continue;
        }
        if let Ok(size) = fields[2].parse::<u64>() {
            pkgs.push((fields[0].to_string(), fields[1].to_string(), size));
        }
    }
    pkgs
}

// ------------------------------------------------------------------ Arch

fn arch() -> CheckOutcome {
    // Arch keeps one version per kernel flavor; count flavors instead.
    let out = match sys::run_capture("pacman", &["-Qq"]) {
        Some(o) if o.success => o,
        _ => return CheckOutcome::skipped("pacman unavailable"),
    };
    let flavors: Vec<&str> = out
        .stdout
        .lines()
        .filter(|l| {
            matches!(
                *l,
                "linux"
                    | "linux-lts"
                    | "linux-zen"
                    | "linux-hardened"
                    | "linux-rt"
                    | "linux-rt-lts"
            )
        })
        .collect();
    if flavors.len() <= 2 {
        return CheckOutcome::clean();
    }

    let sizes = pacman_sizes(&flavors);
    let total: u64 = sizes.iter().map(|(_, s)| s).sum();
    let flavor_list = if sizes.len() == flavors.len() && total > 0 {
        flavors
            .iter()
            .map(|f| {
                let size = sizes
                    .iter()
                    .find(|(n, _)| n == f)
                    .map(|(_, s)| *s)
                    .unwrap_or(0);
                format!("{} ({})", f, sys::human_bytes(size))
            })
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        flavors.join(", ")
    };
    let total_note = if total > 0 {
        format!(" Together they take {}.", sys::human_bytes(total))
    } else {
        String::new()
    };

    let mut finding = Finding::new(
        "old-kernels",
        "old-kernels",
        Family::Disk,
        format!("{} kernel flavors installed", flavors.len()),
        format!(
            "Arch keeps one version per kernel flavor, and you have {}: {}. \
             Each is a full kernel in /usr/lib/modules.{} If you only boot \
             one or two, removing the others with `sudo pacman -R <flavor>` \
             frees real space. The clinic will not choose for you: which \
             kernel you boot is your call.",
            flavors.len(),
            flavor_list,
            total_note
        ),
        Severity::Info,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::ReclaimableJunk,
        1.0,
        format!("{} kernel flavors installed", flavors.len()),
    ));
    if total > 0 {
        finding = finding.with_impact(Impact::bytes(total));
    }
    CheckOutcome::findings(vec![finding])
}

fn pacman_sizes(flavors: &[&str]) -> Vec<(String, u64)> {
    let mut args: Vec<&str> = vec!["-Qi"];
    args.extend(flavors.iter());
    match sys::run_capture("pacman", &args) {
        Some(o) => parse_pacman_sizes(&o.stdout),
        None => Vec::new(),
    }
}

/// Parse `pacman -Qi` blocks: a "Name : linux" line followed later by
/// "Installed Size : 150.32 MiB" in the same block.
fn parse_pacman_sizes(stdout: &str) -> Vec<(String, u64)> {
    let mut sizes = Vec::new();
    let mut current: Option<String> = None;
    for line in stdout.lines() {
        if let Some((key, value)) = line.split_once(':') {
            match key.trim() {
                "Name" => current = Some(value.trim().to_string()),
                "Installed Size" => {
                    if let (Some(name), Some(bytes)) =
                        (current.take(), parse_pacman_size(value.trim()))
                    {
                        sizes.push((name, bytes));
                    }
                }
                _ => {}
            }
        }
    }
    sizes
}

fn parse_pacman_size(text: &str) -> Option<u64> {
    let mut parts = text.split_whitespace();
    let value: f64 = parts.next()?.parse().ok()?;
    let mult: f64 = match parts.next()? {
        "B" => 1.0,
        "KiB" => 1024.0,
        "MiB" => 1024.0 * 1024.0,
        "GiB" => 1024.0 * 1024.0 * 1024.0,
        "TiB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    if value.is_finite() && value >= 0.0 {
        Some((value * mult).round() as u64)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_debian_packages_with_sizes() {
        let s = "linux-image-6.8.0-45-generic install ok installed 15000\n\
                 linux-image-6.8.0-41-generic install ok installed 14900\n\
                 linux-image-6.8.0-40-generic deinstall ok config-files 14800\n\
                 linux-image-generic install ok installed 20\n\
                 linux-modules-6.8.0-41-generic install ok installed 90000\n\
                 linux-modules-extra-6.8.0-41-generic install ok installed 60000\n\
                 linux-headers-6.8.0-41-generic install ok installed 14000\n\
                 linux-headers-6.8.0-41 install ok installed 11000\n\
                 linux-headers-6.8.0-40-generic deinstall ok config-files 14000\n";
        let pkgs = parse_debian_packages(s);
        assert_eq!(
            pkgs.images,
            vec![
                ("6.8.0-45-generic".to_string(), 15000 * 1024),
                ("6.8.0-41-generic".to_string(), 14900 * 1024),
            ]
        );
        assert_eq!(pkgs.companions.len(), 4);
        assert!(pkgs
            .companions
            .contains(&("linux-headers-6.8.0-41".to_string(), 11000 * 1024)));
    }

    #[test]
    fn debian_selection_keeps_running_and_one_fallback() {
        let versions = v(&[
            "6.8.0-45-generic",
            "6.8.0-41-generic",
            "6.8.0-40-generic",
            "6.8.0-9-generic",
        ]);
        let sel = select_debian_removable(&versions, "6.8.0-45-generic");
        assert_eq!(sel.removable, v(&["6.8.0-9-generic", "6.8.0-40-generic"]));
        assert_eq!(sel.fallback.as_deref(), Some("6.8.0-41-generic"));
        assert_eq!(sel.newer, None);
    }

    #[test]
    fn debian_selection_never_removes_a_newer_kernel() {
        // Running 41, but 45 and 49 are installed and waiting for a
        // reboot. Only kernels older than 41 may go.
        let versions = v(&[
            "6.8.0-49-generic",
            "6.8.0-45-generic",
            "6.8.0-41-generic",
            "6.8.0-40-generic",
            "6.8.0-39-generic",
        ]);
        let sel = select_debian_removable(&versions, "6.8.0-41-generic");
        assert_eq!(sel.removable, v(&["6.8.0-39-generic"]));
        assert_eq!(sel.fallback.as_deref(), Some("6.8.0-40-generic"));
        assert_eq!(sel.newer.as_deref(), Some("6.8.0-49-generic"));
    }

    #[test]
    fn debian_selection_with_one_older_kernel_is_clean() {
        let versions = v(&["6.8.0-45-generic", "6.8.0-41-generic"]);
        let sel = select_debian_removable(&versions, "6.8.0-45-generic");
        assert!(sel.removable.is_empty());
        assert_eq!(sel.fallback.as_deref(), Some("6.8.0-41-generic"));
    }

    #[test]
    fn debian_selection_handles_running_not_installed() {
        // A custom running kernel: everything installed is older or
        // newer than it by version. Only the older side is removable.
        let versions = v(&["6.8.0-45-generic", "6.8.0-41-generic", "6.8.0-40-generic"]);
        let sel = select_debian_removable(&versions, "6.9.0-custom");
        assert_eq!(sel.removable, v(&["6.8.0-40-generic", "6.8.0-41-generic"]));
        assert_eq!(sel.fallback.as_deref(), Some("6.8.0-45-generic"));
    }

    #[test]
    fn companion_names_cover_modules_and_both_header_packages() {
        let names = debian_companion_names("6.8.0-45-generic");
        assert_eq!(
            names,
            vec![
                "linux-modules-6.8.0-45-generic",
                "linux-modules-extra-6.8.0-45-generic",
                "linux-headers-6.8.0-45-generic",
                "linux-headers-6.8.0-45",
            ]
        );
        // A numeric suffix is part of the version, not a flavor.
        assert_eq!(debian_base_version("6.8.0-45"), None);
        assert_eq!(
            debian_base_version("6.1.0-18-amd64").as_deref(),
            Some("6.1.0-18")
        );
    }

    #[test]
    fn version_sort_is_numeric_aware() {
        let mut versions = v(&["6.8.0-9-generic", "6.8.0-45-generic", "6.8.0-41-generic"]);
        versions.sort_by(|a, b| sys::version_cmp(a, b));
        assert_eq!(
            versions,
            v(&["6.8.0-9-generic", "6.8.0-41-generic", "6.8.0-45-generic"])
        );
    }

    #[test]
    fn fedora_selection_keeps_newest_two_and_running() {
        let pkgs = vec![
            ("kernel".into(), "6.11.4-301.fc41".into(), 100),
            ("kernel-core".into(), "6.11.4-301.fc41".into(), 50_000_000),
            (
                "kernel-modules".into(),
                "6.11.4-301.fc41".into(),
                60_000_000,
            ),
            ("kernel-core".into(), "6.11.3-300.fc41".into(), 50_000_000),
            ("kernel-core".into(), "6.10.9-200.fc40".into(), 49_000_000),
            (
                "kernel-modules".into(),
                "6.10.9-200.fc40".into(),
                59_000_000,
            ),
            ("kernel-core".into(), "6.10.8-199.fc40".into(), 48_000_000),
        ];
        let sel = select_fedora_removable(&pkgs, "6.11.4-301.fc41.x86_64");
        assert_eq!(sel.versions.len(), 4);
        assert_eq!(sel.removable, v(&["6.10.8-199.fc40", "6.10.9-200.fc40"]));
        assert_eq!(sel.bytes, 49_000_000 + 59_000_000 + 48_000_000);
        assert!(!sel.running_is_oldest_kept);
    }

    #[test]
    fn fedora_selection_protects_an_older_running_kernel() {
        // Running the oldest of three: dnf keeps it plus the two
        // newest, so nothing is removable yet.
        let pkgs = vec![
            ("kernel-core".into(), "6.11.4-301.fc41".into(), 50_000_000),
            ("kernel-core".into(), "6.11.3-300.fc41".into(), 50_000_000),
            ("kernel-core".into(), "6.10.9-200.fc40".into(), 49_000_000),
        ];
        let sel = select_fedora_removable(&pkgs, "6.10.9-200.fc40.x86_64");
        assert!(sel.removable.is_empty());
        assert!(sel.running_is_oldest_kept);
    }

    #[test]
    fn parses_fedora_kernels_and_ignores_missing_packages() {
        let s = "kernel 6.11.4-301.fc41 100\n\
                 kernel-core 6.11.4-301.fc41 50000000\n\
                 package kernel-modules-extra is not installed\n";
        let pkgs = parse_fedora_kernels(s);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(
            pkgs[1],
            ("kernel-core".into(), "6.11.4-301.fc41".into(), 50_000_000)
        );
    }

    #[test]
    fn parses_pacman_sizes() {
        let s = "Name            : linux\n\
                 Version         : 6.12.1.arch1-1\n\
                 Installed Size  : 150.32 MiB\n\
                 \n\
                 Name            : linux-lts\n\
                 Installed Size  : 1.02 GiB\n";
        let sizes = parse_pacman_sizes(s);
        assert_eq!(sizes.len(), 2);
        assert_eq!(sizes[0].0, "linux");
        assert_eq!(sizes[0].1, (150.32_f64 * 1024.0 * 1024.0).round() as u64);
        assert_eq!(
            sizes[1].1,
            (1.02_f64 * 1024.0 * 1024.0 * 1024.0).round() as u64
        );
        assert_eq!(parse_pacman_size("512 B"), Some(512));
        assert_eq!(parse_pacman_size("nonsense"), None);
    }
}
