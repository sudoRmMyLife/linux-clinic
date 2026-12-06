//! Old kernels: keep the running one plus a fallback, treat the rest.
//!
//! Safety rules, in order: the running kernel is never removed, and
//! the machine always keeps at least two bootable kernels. How the
//! kept set is chosen follows each family's own convention: Debian
//! keeps the running kernel plus the newest older version with all
//! its flavors (flavor names never decide which kernel is newer),
//! and a kernel newer than the running one (waiting for a reboot)
//! is never removed; Fedora and SUSE keep the two newest plus the running
//! one, which is what dnf and SUSE's purge-kernels do by default,
//! and SUSE additionally honors kernels the user pinned in
//! multiversion.kernels. Arch and Alpine keep one version per
//! flavor, so there the check only reports extra flavors and never
//! chooses. Sizes come from the package database and are reported
//! as "about" numbers, because generated files such as the
//! initramfs are not part of a package's recorded size.

use std::cmp::Ordering;

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, DistroFamily, Family, Finding, FixPlan, FixStep,
    Impact, Safety, ScoreCategory, Severity,
};

use crate::kernel_versions::{
    alpine_running_flavor, debian_base, debian_base_version, suse_running_base,
    suse_version_matches, ALPINE_FLAVORS, SUSE_MAIN_PACKAGES,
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
            DistroFamily::Debian | DistroFamily::Fedora | DistroFamily::Suse
                if running.is_empty() =>
            {
                CheckOutcome::skipped("could not determine the running kernel")
            }
            DistroFamily::Debian => debian(&running),
            DistroFamily::Fedora => fedora(&running),
            DistroFamily::Suse => suse(&running),
            DistroFamily::Arch => arch(),
            DistroFamily::Alpine => alpine(&running),
            DistroFamily::Unknown => CheckOutcome::skipped(
                "kernel check supports Arch/Debian/Fedora/SUSE/Alpine families",
            ),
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
    let (purge, bytes) = debian_purge_packages(&pkgs, &sel);

    let older_list: Vec<String> = {
        let mut all = sel.removable.clone();
        all.extend(sel.fallback.iter().cloned());
        all
    };
    let fallback_note = if sel.fallback.len() == 1 {
        format!(
            "One fallback ({}) is worth keeping in case a new kernel misbehaves.",
            sel.fallback[0]
        )
    } else {
        format!(
            "The fallback kernels ({}) are worth keeping in case a new kernel misbehaves.",
            sel.fallback.join(", ")
        )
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
            "You are running kernel {}. {} older {} installed: {}. {} \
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
            fallback_note,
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
                "{} removable old {} ({})",
                sel.removable.len(),
                kernel_word(sel.removable.len()),
                sys::human_bytes(bytes)
            )
        } else {
            format!(
                "{} removable old {}",
                sel.removable.len(),
                kernel_word(sel.removable.len())
            )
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

/// Which installed versions may go, which ones are the kept
/// fallback, and whether a newer kernel is waiting for a reboot.
struct KernelSelection {
    removable: Vec<String>,
    /// Every flavor of the newest version older than the running
    /// one. Flavors of one version stay together: the fallback is
    /// a version, not whichever flavor name sorts last.
    fallback: Vec<String>,
    newer: Option<String>,
}

/// Only kernels older than the running one are candidates, and the
/// newest older version stays as the fallback with all its
/// flavors. Older and newer are judged on the base version, never
/// on the flavor name: "6.8.0-45-lowlatency" is not newer than
/// "6.8.0-45-generic", it is the same kernel version in another
/// flavor, so it is neither removable nor a pending reboot.
/// Kernels with a newer base than the running one are never
/// candidates: they are what the next reboot should boot.
fn select_debian_removable(versions: &[String], running: &str) -> KernelSelection {
    let mut sorted: Vec<String> = versions.to_vec();
    sorted.sort_by(|a, b| sys::version_cmp(a, b));
    sorted.dedup();
    let running_base = debian_base(running);
    let base_cmp = |v: &str| sys::version_cmp(&debian_base(v), &running_base);
    let newer = sorted
        .iter()
        .rev()
        .find(|v| base_cmp(v) == Ordering::Greater)
        .cloned();
    let fallback_base = sorted
        .iter()
        .map(|v| debian_base(v))
        .filter(|b| sys::version_cmp(b, &running_base) == Ordering::Less)
        .max_by(|a, b| sys::version_cmp(a, b));
    let Some(fallback_base) = fallback_base else {
        return KernelSelection {
            removable: Vec::new(),
            fallback: Vec::new(),
            newer,
        };
    };
    let fallback: Vec<String> = sorted
        .iter()
        .filter(|v| debian_base(v) == fallback_base)
        .cloned()
        .collect();
    let removable: Vec<String> = sorted
        .iter()
        .filter(|v| sys::version_cmp(&debian_base(v), &fallback_base) == Ordering::Less)
        .cloned()
        .collect();
    KernelSelection {
        removable,
        fallback,
        newer,
    }
}

/// Companion package names that belong to one kernel flavor: the
/// module packages and the flavor's header package. The shared
/// base headers are handled separately in the purge builder,
/// because every flavor of a version uses them.
fn debian_companion_names(version: &str) -> Vec<String> {
    vec![
        format!("linux-modules-{}", version),
        format!("linux-modules-extra-{}", version),
        format!("linux-headers-{}", version),
    ]
}

/// The exact package list for the purge command, with the combined
/// size: each removable image with its flavor companions, plus
/// the shared base headers of a version only when every installed
/// flavor of that version is being removed. A kept fallback
/// flavor keeps its base headers, so module builds for the
/// fallback keep working.
fn debian_purge_packages(pkgs: &DebianKernelPkgs, sel: &KernelSelection) -> (Vec<String>, u64) {
    let mut purge: Vec<String> = Vec::new();
    let mut bytes: u64 = 0;
    let add = |name: String, size: u64, purge: &mut Vec<String>, bytes: &mut u64| {
        if !purge.contains(&name) {
            purge.push(name);
            *bytes += size;
        }
    };
    for version in &sel.removable {
        add(
            format!("linux-image-{}", version),
            pkgs.images
                .iter()
                .find(|(v, _)| v == version)
                .map(|(_, size)| *size)
                .unwrap_or(0),
            &mut purge,
            &mut bytes,
        );
        for name in debian_companion_names(version) {
            if let Some((_, size)) = pkgs.companions.iter().find(|(n, _)| *n == name) {
                add(name, *size, &mut purge, &mut bytes);
            }
        }
    }
    // Shared base headers: one package per base version, purged
    // only when no kept image shares that base.
    let kept_bases: Vec<String> = pkgs
        .images
        .iter()
        .map(|(v, _)| v.clone())
        .filter(|v| !sel.removable.contains(v))
        .map(|v| debian_base(&v))
        .collect();
    for version in &sel.removable {
        if let Some(base) = debian_base_version(version) {
            if kept_bases.contains(&base) {
                continue;
            }
            let name = format!("linux-headers-{}", base);
            if let Some((_, size)) = pkgs.companions.iter().find(|(n, _)| *n == name) {
                add(name, *size, &mut purge, &mut bytes);
            }
        }
    }
    (purge, bytes)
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
             space in /boot and /usr/lib/modules.{}{} The fix runs `dnf \
             remove --oldinstallonly` with a limit of two, which removes \
             those versions and keeps the running kernel.",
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
                "{} removable old {} ({})",
                sel.removable.len(),
                kernel_word(sel.removable.len()),
                sys::human_bytes(sel.bytes)
            )
        } else {
            format!(
                "{} removable old {}",
                sel.removable.len(),
                kernel_word(sel.removable.len())
            )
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

// ------------------------------------------------------------------ SUSE

/// Companion packages that belong to one flavor at one version:
/// extra and optional modules, and the flavor's build headers.
const SUSE_COMPANION_SUFFIXES: &[&str] = &["-extra", "-optional", "-devel"];

/// Build packages shared across flavors at one version. These go
/// only when their version is removable for every flavor that has
/// it, so a kept flavor never loses its build headers.
const SUSE_SHARED_PACKAGES: &[&str] = &["kernel-devel", "kernel-syms", "kernel-source"];

fn suse(running: &str) -> CheckOutcome {
    let mut query: Vec<&str> = vec![
        "-q",
        "--queryformat",
        "%{NAME} %{VERSION}-%{RELEASE} %{ARCH} %{SIZE}\\n",
    ];
    let mut names: Vec<String> = Vec::new();
    for main in SUSE_MAIN_PACKAGES {
        names.push(main.to_string());
        for suffix in SUSE_COMPANION_SUFFIXES {
            names.push(format!("{}{}", main, suffix));
        }
    }
    for shared in SUSE_SHARED_PACKAGES {
        names.push(shared.to_string());
    }
    query.extend(names.iter().map(|n| n.as_str()));
    // rpm exits nonzero when a named package is not installed, but
    // it still prints the ones that are, so judge by parsed output.
    let out = match sys::run_capture("rpm", &query) {
        Some(o) => o,
        None => return CheckOutcome::skipped("rpm unavailable"),
    };
    let pkgs = parse_suse_kernels(&out.stdout);
    if !pkgs.iter().any(|p| is_suse_main(&p.name)) {
        return CheckOutcome::skipped("rpm returned no kernel packages");
    }
    let running_base = suse_running_base(running);
    let config = std::fs::read_to_string("/etc/zypp/zypp.conf")
        .map(|text| parse_multiversion_kernels(&text))
        .unwrap_or_default();
    let sel = select_suse_removable(&pkgs, &running_base, &config);
    if sel.removable.is_empty() {
        return CheckOutcome::clean();
    }

    let (args, bytes) = suse_removal_packages(&pkgs, &sel);
    let removable_list = sel
        .removable
        .iter()
        .map(|(name, version)| format!("{} {}", name, version))
        .collect::<Vec<_>>()
        .join(", ");
    let size_note = if bytes > 0 {
        format!(
            " With their module and header packages they take about {}.",
            sys::human_bytes(bytes)
        )
    } else {
        String::new()
    };
    let config_note = if sel.kept_by_config.is_empty() {
        String::new()
    } else {
        format!(
            " Your multiversion.kernels setting also keeps {}, so those stay.",
            sel.kept_by_config.join(", ")
        )
    };
    let reboot_note = if sel.newer_waiting {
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
            "SUSE keeps several kernel versions side by side; you are \
             running {}. The older ones ({}) only take space in /boot and \
             /usr/lib/modules.{} Keeping the two newest of each flavor and \
             the running kernel is plenty, which is also what SUSE's own \
             purge-kernels keeps by default.{}{} Module packages built \
             only for a removed kernel go with it, because they cannot \
             work without it.",
            running, removable_list, size_note, config_note, reboot_note
        ),
        Severity::Low,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::ReclaimableJunk,
        2.0,
        if bytes > 0 {
            format!(
                "{} removable old {} ({})",
                sel.removable.len(),
                kernel_word(sel.removable.len()),
                sys::human_bytes(bytes)
            )
        } else {
            format!(
                "{} removable old {}",
                sel.removable.len(),
                kernel_word(sel.removable.len())
            )
        },
    ))
    .with_fix(
        FixPlan::new(
            "Remove old kernels beyond the newest two per flavor",
            Safety::Confirm,
            vec![FixStep::Command {
                program: "zypper".into(),
                args: {
                    let mut a = vec![
                        "--non-interactive".into(),
                        "remove".into(),
                        "--no-clean-deps".into(),
                    ];
                    a.extend(args);
                    a
                },
                sudo: true,
                description: "Remove old kernel versions with their module and header packages"
                    .into(),
                undo: None,
            }],
        )
        .with_warning(
            "Removed kernels cannot be restored by the clinic. The two \
             newest kernels of each flavor and the running kernel stay \
             installed, so the machine keeps bootable kernels to fall \
             back on.",
        ),
    );
    if bytes > 0 {
        finding = finding.with_impact(Impact::bytes(bytes));
    }
    CheckOutcome::findings(vec![finding])
}

struct SusePkg {
    name: String,
    /// VERSION-RELEASE, e.g. "6.4.0-150600.23.7.1".
    version: String,
    arch: String,
    size: u64,
}

fn is_suse_main(name: &str) -> bool {
    SUSE_MAIN_PACKAGES.contains(&name)
}

/// Parse rpm queryformat lines like
/// "kernel-default 6.4.0-150600.23.7.1 x86_64 12345678". Lines such
/// as "package kernel-rt is not installed" do not match the shape
/// and are ignored.
fn parse_suse_kernels(stdout: &str) -> Vec<SusePkg> {
    let mut pkgs = Vec::new();
    for line in stdout.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 4 || !fields[0].starts_with("kernel") {
            continue;
        }
        if !fields[1].chars().next().is_some_and(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(size) = fields[3].parse::<u64>() {
            pkgs.push(SusePkg {
                name: fields[0].to_string(),
                version: fields[1].to_string(),
                arch: fields[2].to_string(),
                size,
            });
        }
    }
    pkgs
}

/// Tokens of the uncommented `multiversion.kernels` line in
/// zypp.conf ("latest,latest-1,running", an explicit version, or
/// "oldest"). The last uncommented line wins.
fn parse_multiversion_kernels(conf: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for line in conf.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("multiversion.kernels") {
            if let Some((_, value)) = rest.split_once('=') {
                tokens = value
                    .split(',')
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty())
                    .collect();
            }
        }
    }
    tokens
}

struct SuseSelection {
    /// (package name, version) pairs that may be removed.
    removable: Vec<(String, String)>,
    /// Versions kept only because multiversion.kernels pins them,
    /// named in the finding so the user sees their setting honored.
    kept_by_config: Vec<String>,
    /// True when a kept kernel is newer than the running one.
    newer_waiting: bool,
}

/// Per flavor, keep the two newest versions and the running one,
/// plus anything multiversion.kernels pins (latest-N, oldest+N, or
/// an explicit version). The clinic floor never drops below two
/// newest plus running, even when the config keeps less, so the
/// machine always keeps a fallback.
fn select_suse_removable(pkgs: &[SusePkg], running_base: &str, config: &[String]) -> SuseSelection {
    let mut removable: Vec<(String, String)> = Vec::new();
    let mut kept_by_config: Vec<String> = Vec::new();
    let mut newer_waiting = false;
    for main in SUSE_MAIN_PACKAGES {
        let mut versions: Vec<String> = pkgs
            .iter()
            .filter(|p| p.name == *main)
            .map(|p| p.version.clone())
            .collect();
        versions.sort_by(|a, b| sys::version_cmp(a, b));
        versions.dedup();
        if versions.is_empty() {
            continue;
        }
        // A version newer than the running kernel is waiting for a
        // reboot. The running kernel's own rpm build number does
        // not count: it matches the running base above.
        if versions.iter().any(|v| {
            sys::version_cmp(v, running_base) == Ordering::Greater
                && !suse_version_matches(v, running_base)
        }) {
            newer_waiting = true;
        }
        let mut keep: Vec<String> = versions.iter().rev().take(2).cloned().collect();
        for v in &versions {
            if suse_version_matches(v, running_base) && !keep.contains(v) {
                keep.push(v.clone());
            }
        }
        for token in config {
            let pinned: Vec<String> = match token.as_str() {
                "latest" => versions.last().cloned().into_iter().collect(),
                "running" => versions
                    .iter()
                    .filter(|v| suse_version_matches(v, running_base))
                    .cloned()
                    .collect(),
                "oldest" => versions.first().cloned().into_iter().collect(),
                _ => {
                    if let Some(n) = token
                        .strip_prefix("latest-")
                        .and_then(|n| n.parse::<usize>().ok())
                    {
                        versions.iter().rev().nth(n).cloned().into_iter().collect()
                    } else if let Some(n) = token
                        .strip_prefix("oldest+")
                        .and_then(|n| n.parse::<usize>().ok())
                    {
                        versions.get(n).cloned().into_iter().collect()
                    } else if token.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                        // An explicit version pin, matched the same
                        // way as the running kernel so a pin without
                        // the build number still holds.
                        versions
                            .iter()
                            .filter(|v| suse_version_matches(v, token))
                            .cloned()
                            .collect()
                    } else {
                        Vec::new()
                    }
                }
            };
            for v in pinned {
                if !keep.contains(&v) {
                    keep.push(v.clone());
                    let label = format!("{} {}", main, v);
                    if !kept_by_config.contains(&label) {
                        kept_by_config.push(label);
                    }
                }
            }
        }
        for v in &versions {
            if !keep.contains(v) {
                removable.push((main.to_string(), v.clone()));
            }
        }
    }
    SuseSelection {
        removable,
        kept_by_config,
        newer_waiting,
    }
}

/// The exact package arguments for the removal command, with the
/// combined size: each removable kernel, its flavor companions at
/// the same version, and shared build packages whose version is
/// removable for every flavor that has it.
fn suse_removal_packages(pkgs: &[SusePkg], sel: &SuseSelection) -> (Vec<String>, u64) {
    let is_removable =
        |name: &str, version: &str| sel.removable.iter().any(|(n, v)| n == name && v == version);
    // A version is fully removable when no flavor keeps it: every
    // main package installed at that version is removable.
    let fully_removable = |version: &str| {
        let mains: Vec<&SusePkg> = pkgs
            .iter()
            .filter(|p| is_suse_main(&p.name) && p.version == version)
            .collect();
        !mains.is_empty() && mains.iter().all(|p| is_removable(&p.name, version))
    };
    let mut args: Vec<String> = Vec::new();
    let mut bytes: u64 = 0;
    for pkg in pkgs {
        let wanted = if is_suse_main(&pkg.name) {
            is_removable(&pkg.name, &pkg.version)
        } else if SUSE_SHARED_PACKAGES.contains(&pkg.name.as_str()) {
            fully_removable(&pkg.version)
        } else {
            SUSE_MAIN_PACKAGES.iter().any(|main| {
                pkg.name
                    .strip_prefix(main)
                    .is_some_and(|suffix| SUSE_COMPANION_SUFFIXES.contains(&suffix))
                    && is_removable(main, &pkg.version)
            })
        };
        if wanted {
            args.push(format!("{}-{}.{}", pkg.name, pkg.version, pkg.arch));
            bytes += pkg.size;
        }
    }
    args.sort();
    args.dedup();
    (args, bytes)
}

// ---------------------------------------------------------------- Alpine

fn alpine(running: &str) -> CheckOutcome {
    // apk replaces a kernel flavor in place on upgrade, so old
    // versions never pile up. What piles up is flavors: each is a
    // full kernel in /boot and /lib/modules.
    let out = match sys::run_capture("apk", &["info", "-v"]) {
        Some(o) => o,
        None => return CheckOutcome::skipped("apk unavailable"),
    };
    let flavors = parse_alpine_flavors(&out.stdout);
    if flavors.is_empty() {
        return CheckOutcome::skipped("no kernel packages found in the apk database");
    }
    if flavors.len() <= 2 {
        return CheckOutcome::clean();
    }

    let sizes = alpine_sizes(&flavors);
    let total: u64 = sizes.iter().map(|(_, s)| s).sum();
    let flavor_list = flavors
        .iter()
        .map(|(flavor, version)| {
            let size = sizes
                .iter()
                .find(|(n, _)| n == flavor)
                .map(|(_, s)| *s)
                .unwrap_or(0);
            if size > 0 {
                format!("linux-{} {} ({})", flavor, version, sys::human_bytes(size))
            } else {
                format!("linux-{} {}", flavor, version)
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let total_note = if total > 0 {
        format!(" Together they take {}.", sys::human_bytes(total))
    } else {
        String::new()
    };
    let running_note = match alpine_running_flavor(running) {
        Some(flavor) if flavors.iter().any(|(f, _)| f == flavor) => {
            format!(" You are running the linux-{} flavor.", flavor)
        }
        _ => String::new(),
    };

    let mut finding = Finding::new(
        "old-kernels",
        "old-kernels",
        Family::Disk,
        format!("{} kernel flavors installed", flavors.len()),
        format!(
            "Alpine keeps one version per kernel flavor (apk replaces it \
             in place on upgrade), and you have {}: {}. Each is a full \
             kernel in /boot and /lib/modules.{}{} If you only boot one \
             or two, removing the others with `sudo apk del \
             linux-<flavor>` frees real space. The clinic will not \
             choose for you: which kernel you boot is your call.",
            flavors.len(),
            flavor_list,
            total_note,
            running_note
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

/// Kernel flavor packages from `apk info -v` output: (flavor,
/// version) pairs. Module subpackages such as linux-lts-dev do not
/// parse as a version and are ignored.
fn parse_alpine_flavors(stdout: &str) -> Vec<(String, String)> {
    let mut flavors: Vec<(String, String)> = Vec::new();
    for line in stdout.lines() {
        let Some(rest) = line.trim().strip_prefix("linux-") else {
            continue;
        };
        // rest looks like "lts-6.12.9-r0": flavor, version, release.
        let mut parts = rest.split('-');
        let (Some(flavor), Some(version), Some(release)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if parts.next().is_some()
            || !ALPINE_FLAVORS.contains(&flavor)
            || !version.chars().next().is_some_and(|c| c.is_ascii_digit())
            || !release.starts_with('r')
            || !release[1..].chars().all(|c| c.is_ascii_digit())
        {
            continue;
        }
        let pair = (flavor.to_string(), version.to_string());
        if !flavors.contains(&pair) {
            flavors.push(pair);
        }
    }
    flavors.sort();
    flavors
}

fn alpine_sizes(flavors: &[(String, String)]) -> Vec<(String, u64)> {
    let names: Vec<String> = flavors
        .iter()
        .map(|(f, _)| format!("linux-{}", f))
        .collect();
    let mut args: Vec<&str> = vec!["info", "-s"];
    args.extend(names.iter().map(|n| n.as_str()));
    match sys::run_capture("apk", &args) {
        Some(o) => parse_apk_sizes(&o.stdout),
        None => Vec::new(),
    }
}

/// Parse `apk info -s` lines like
/// "linux-lts-6.12.9-r0 installed size: 64 MiB".
fn parse_apk_sizes(stdout: &str) -> Vec<(String, u64)> {
    let mut sizes = Vec::new();
    for line in stdout.lines() {
        let Some((package, size_text)) = line.split_once("installed size:") else {
            continue;
        };
        let package = package.trim();
        let Some(rest) = package.strip_prefix("linux-") else {
            continue;
        };
        let Some(flavor) = rest.split('-').next() else {
            continue;
        };
        if let Some(bytes) = parse_pacman_size(size_text.trim()) {
            sizes.push((flavor.to_string(), bytes));
        }
    }
    sizes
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
        assert_eq!(sel.fallback, v(&["6.8.0-41-generic"]));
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
        assert_eq!(sel.fallback, v(&["6.8.0-40-generic"]));
        assert_eq!(sel.newer.as_deref(), Some("6.8.0-49-generic"));
    }

    #[test]
    fn debian_selection_with_one_older_kernel_is_clean() {
        let versions = v(&["6.8.0-45-generic", "6.8.0-41-generic"]);
        let sel = select_debian_removable(&versions, "6.8.0-45-generic");
        assert!(sel.removable.is_empty());
        assert_eq!(sel.fallback, v(&["6.8.0-41-generic"]));
    }

    #[test]
    fn debian_selection_handles_running_not_installed() {
        // A custom running kernel: everything installed is older or
        // newer than it by version. Only the older side is removable.
        let versions = v(&["6.8.0-45-generic", "6.8.0-41-generic", "6.8.0-40-generic"]);
        let sel = select_debian_removable(&versions, "6.9.0-custom");
        assert_eq!(sel.removable, v(&["6.8.0-40-generic", "6.8.0-41-generic"]));
        assert_eq!(sel.fallback, v(&["6.8.0-45-generic"]));
    }

    #[test]
    fn debian_selection_keeps_flavors_of_one_version_together() {
        // Running 45-lowlatency. The 45-generic image is the same
        // version in another flavor: not older, not newer, never
        // removable. The fallback is version 43 with both flavors;
        // only 42 may go.
        let versions = v(&[
            "6.8.0-45-lowlatency",
            "6.8.0-45-generic",
            "6.8.0-43-lowlatency",
            "6.8.0-43-generic",
            "6.8.0-42-generic",
        ]);
        let sel = select_debian_removable(&versions, "6.8.0-45-lowlatency");
        assert_eq!(sel.removable, v(&["6.8.0-42-generic"]));
        assert_eq!(
            sel.fallback,
            v(&["6.8.0-43-generic", "6.8.0-43-lowlatency"])
        );
        assert_eq!(sel.newer, None);
    }

    #[test]
    fn debian_selection_same_version_flavor_is_not_a_pending_reboot() {
        // Running 45-generic with 45-lowlatency also installed. The
        // flavor name must not make lowlatency count as a newer
        // kernel waiting for a reboot.
        let versions = v(&[
            "6.8.0-45-generic",
            "6.8.0-45-lowlatency",
            "6.8.0-44-generic",
            "6.8.0-43-generic",
        ]);
        let sel = select_debian_removable(&versions, "6.8.0-45-generic");
        assert_eq!(sel.removable, v(&["6.8.0-43-generic"]));
        assert_eq!(sel.fallback, v(&["6.8.0-44-generic"]));
        assert_eq!(sel.newer, None);
    }

    #[test]
    fn companion_names_cover_modules_and_flavor_headers() {
        let names = debian_companion_names("6.8.0-45-generic");
        assert_eq!(
            names,
            vec![
                "linux-modules-6.8.0-45-generic",
                "linux-modules-extra-6.8.0-45-generic",
                "linux-headers-6.8.0-45-generic",
            ]
        );
    }

    #[test]
    fn debian_purge_keeps_shared_headers_of_a_kept_flavor() {
        // Fallback version 43 keeps both flavors, so its shared
        // base headers stay. Version 42 goes with everything,
        // including its base headers.
        let pkgs = DebianKernelPkgs {
            images: vec![
                ("6.8.0-45-lowlatency".into(), 100),
                ("6.8.0-43-lowlatency".into(), 100),
                ("6.8.0-43-generic".into(), 100),
                ("6.8.0-42-generic".into(), 100),
            ],
            companions: vec![
                ("linux-modules-6.8.0-42-generic".into(), 200),
                ("linux-headers-6.8.0-42-generic".into(), 50),
                ("linux-headers-6.8.0-42".into(), 40),
                ("linux-headers-6.8.0-43".into(), 40),
            ],
        };
        let versions: Vec<String> = pkgs.images.iter().map(|(v, _)| v.clone()).collect();
        let sel = select_debian_removable(&versions, "6.8.0-45-lowlatency");
        let (purge, bytes) = debian_purge_packages(&pkgs, &sel);
        assert_eq!(
            purge,
            vec![
                "linux-image-6.8.0-42-generic",
                "linux-modules-6.8.0-42-generic",
                "linux-headers-6.8.0-42-generic",
                "linux-headers-6.8.0-42",
            ]
        );
        assert_eq!(bytes, 390);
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

    fn suse_pkg(name: &str, version: &str, size: u64) -> SusePkg {
        SusePkg {
            name: name.to_string(),
            version: version.to_string(),
            arch: "x86_64".to_string(),
            size,
        }
    }

    #[test]
    fn parses_suse_kernels_and_ignores_missing_packages() {
        let s = "kernel-default 6.4.0-150600.23.7.1 x86_64 90000000\n\
                 kernel-default-extra 6.4.0-150600.23.7.1 x86_64 20000000\n\
                 package kernel-rt is not installed\n";
        let pkgs = parse_suse_kernels(s);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].name, "kernel-default");
        assert_eq!(pkgs[0].version, "6.4.0-150600.23.7.1");
        assert_eq!(pkgs[0].size, 90_000_000);
    }

    #[test]
    fn suse_selection_keeps_newest_two_and_running() {
        let pkgs = vec![
            suse_pkg("kernel-default", "6.4.0-150600.23.7.1", 90),
            suse_pkg("kernel-default", "6.4.0-150600.21.3.1", 89),
            suse_pkg("kernel-default", "6.4.0-150600.18.1.1", 88),
            suse_pkg("kernel-default", "6.4.0-150600.15.1.1", 87),
        ];
        let sel = select_suse_removable(&pkgs, "6.4.0-150600.23.7", &[]);
        assert_eq!(
            sel.removable,
            vec![
                ("kernel-default".into(), "6.4.0-150600.15.1.1".into()),
                ("kernel-default".into(), "6.4.0-150600.18.1.1".into()),
            ]
        );
        assert!(!sel.newer_waiting);
    }

    #[test]
    fn suse_selection_protects_an_older_running_kernel() {
        // Running the oldest of four: the two newest and the running
        // one stay, only the second-oldest may go.
        let pkgs = vec![
            suse_pkg("kernel-default", "6.4.0-150600.23.7.1", 90),
            suse_pkg("kernel-default", "6.4.0-150600.21.3.1", 89),
            suse_pkg("kernel-default", "6.4.0-150600.18.1.1", 88),
            suse_pkg("kernel-default", "6.4.0-150600.15.1.1", 87),
        ];
        let sel = select_suse_removable(&pkgs, "6.4.0-150600.15.1", &[]);
        assert_eq!(
            sel.removable,
            vec![("kernel-default".into(), "6.4.0-150600.18.1.1".into())]
        );
        assert!(sel.newer_waiting);
    }

    #[test]
    fn suse_selection_honors_config_pins() {
        let pkgs = vec![
            suse_pkg("kernel-default", "6.4.0-150600.23.7.1", 90),
            suse_pkg("kernel-default", "6.4.0-150600.21.3.1", 89),
            suse_pkg("kernel-default", "6.4.0-150600.18.1.1", 88),
            suse_pkg("kernel-default", "6.4.0-150600.15.1.1", 87),
        ];
        // "oldest" pins the GA kernel; an explicit pin without the
        // build number holds too. The clinic floor still keeps the
        // two newest.
        let config = vec!["oldest".to_string()];
        let sel = select_suse_removable(&pkgs, "6.4.0-150600.23.7", &config);
        assert_eq!(
            sel.removable,
            vec![("kernel-default".into(), "6.4.0-150600.18.1.1".into())]
        );
        assert_eq!(
            sel.kept_by_config,
            vec!["kernel-default 6.4.0-150600.15.1.1".to_string()]
        );
        let config = vec!["6.4.0-150600.18.1".to_string()];
        let sel = select_suse_removable(&pkgs, "6.4.0-150600.23.7", &config);
        assert_eq!(
            sel.removable,
            vec![("kernel-default".into(), "6.4.0-150600.15.1.1".into())]
        );
        // latest-2 keeps the third newest as well.
        let config = vec!["latest-2".to_string()];
        let sel = select_suse_removable(&pkgs, "6.4.0-150600.23.7", &config);
        assert_eq!(
            sel.removable,
            vec![("kernel-default".into(), "6.4.0-150600.15.1.1".into())]
        );
    }

    #[test]
    fn parses_multiversion_kernels_config() {
        let conf = "#multiversion.kernels = latest,running\n\
                    multiversion = provides:multiversion(kernel)\n\
                    multiversion.kernels = latest,latest-1,running\n";
        assert_eq!(
            parse_multiversion_kernels(conf),
            vec!["latest", "latest-1", "running"]
        );
        assert!(parse_multiversion_kernels("#multiversion.kernels = latest\n").is_empty());
        assert!(parse_multiversion_kernels("").is_empty());
    }

    #[test]
    fn suse_removal_names_companions_and_shared_packages() {
        // default has three versions (oldest removable), preempt
        // keeps the shared version, so kernel-devel at that version
        // must stay while default's own companions go.
        let pkgs = vec![
            suse_pkg("kernel-default", "6.4.0-3.1", 90),
            suse_pkg("kernel-default", "6.4.0-2.1", 89),
            suse_pkg("kernel-default", "6.4.0-1.1", 88),
            suse_pkg("kernel-default-extra", "6.4.0-1.1", 20),
            suse_pkg("kernel-default-devel", "6.4.0-1.1", 10),
            suse_pkg("kernel-preempt", "6.4.0-1.1", 91),
            suse_pkg("kernel-preempt", "6.4.0-0.1", 87),
            suse_pkg("kernel-devel", "6.4.0-1.1", 30),
            suse_pkg("kernel-devel", "6.4.0-0.1", 29),
        ];
        let sel = select_suse_removable(&pkgs, "6.4.0-3", &[]);
        assert_eq!(
            sel.removable,
            vec![("kernel-default".into(), "6.4.0-1.1".into())]
        );
        let (args, bytes) = suse_removal_packages(&pkgs, &sel);
        assert_eq!(
            args,
            vec![
                "kernel-default-6.4.0-1.1.x86_64".to_string(),
                "kernel-default-devel-6.4.0-1.1.x86_64".to_string(),
                "kernel-default-extra-6.4.0-1.1.x86_64".to_string(),
            ]
        );
        assert_eq!(bytes, 88 + 20 + 10);
        // With preempt also dropping 6.4.0-1.1, the shared
        // kernel-devel at that version joins the removal.
        let pkgs2 = vec![
            suse_pkg("kernel-default", "6.4.0-3.1", 90),
            suse_pkg("kernel-default", "6.4.0-2.1", 89),
            suse_pkg("kernel-default", "6.4.0-1.1", 88),
            suse_pkg("kernel-preempt", "6.4.0-3.1", 91),
            suse_pkg("kernel-preempt", "6.4.0-2.1", 90),
            suse_pkg("kernel-preempt", "6.4.0-1.1", 89),
            suse_pkg("kernel-devel", "6.4.0-1.1", 30),
        ];
        let sel2 = select_suse_removable(&pkgs2, "6.4.0-3", &[]);
        let (args2, bytes2) = suse_removal_packages(&pkgs2, &sel2);
        assert!(args2.contains(&"kernel-devel-6.4.0-1.1.x86_64".to_string()));
        assert_eq!(bytes2, 88 + 89 + 30);
    }

    #[test]
    fn parses_alpine_flavors() {
        let s = "busybox-1.36.1-r0\n\
                 linux-lts-6.12.9-r0\n\
                 linux-lts-dev-6.12.9-r0\n\
                 linux-virt-6.12.9-r0\n\
                 linux-stable-6.15.1-r1\n\
                 musl-1.2.5-r0\n";
        assert_eq!(
            parse_alpine_flavors(s),
            vec![
                ("lts".to_string(), "6.12.9".to_string()),
                ("stable".to_string(), "6.15.1".to_string()),
                ("virt".to_string(), "6.12.9".to_string()),
            ]
        );
        assert!(parse_alpine_flavors("busybox-1.36.1-r0\n").is_empty());
        assert_eq!(alpine_running_flavor("6.12.9-0-lts"), Some("lts"));
        assert_eq!(alpine_running_flavor("6.12.9-0-virt"), Some("virt"));
        assert_eq!(alpine_running_flavor("6.12.9"), None);
    }

    #[test]
    fn parses_apk_sizes() {
        let s = "linux-lts-6.12.9-r0 installed size: 64 MiB\n\
                 linux-virt-6.12.9-r0 installed size: 32 MiB\n";
        let sizes = parse_apk_sizes(s);
        assert_eq!(sizes.len(), 2);
        assert_eq!(sizes[0].0, "lts");
        assert_eq!(sizes[0].1, 64 * 1024 * 1024);
        assert_eq!(sizes[1].1, 32 * 1024 * 1024);
        assert!(parse_apk_sizes("nothing here\n").is_empty());
    }
}
