//! Package health: cache size, orphan packages, pending updates.

use std::path::Path;

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Impact,
    PackageManager, Safety, ScoreCategory, Severity,
};

const CACHE_REPORT_BYTES: u64 = 500 * 1024 * 1024;

pub struct PackagesCheck;

impl Check for PackagesCheck {
    fn id(&self) -> &'static str {
        "packages"
    }

    fn family(&self) -> Family {
        Family::Packages
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let pm = ctx.distro.family.package_manager();
        if pm == PackageManager::Unknown {
            return CheckOutcome::skipped("package check supports pacman/apt/dnf");
        }
        let mut findings = Vec::new();
        if let Some(f) = cache_finding(pm) {
            findings.push(f);
        }
        if let Some(f) = orphans_finding(pm) {
            findings.push(f);
        }
        if let Some(f) = updates_finding(pm) {
            findings.push(f);
        }
        if findings.is_empty() {
            CheckOutcome::clean()
        } else {
            CheckOutcome::findings(findings)
        }
    }
}

fn cache_dir(pm: PackageManager) -> Option<&'static Path> {
    match pm {
        PackageManager::Pacman => Some(Path::new("/var/cache/pacman/pkg")),
        PackageManager::Apt => Some(Path::new("/var/cache/apt/archives")),
        PackageManager::Dnf => Some(Path::new("/var/cache/dnf")),
        PackageManager::Unknown => None,
    }
}

fn cache_finding(pm: PackageManager) -> Option<Finding> {
    let dir = cache_dir(pm)?;
    if !dir.is_dir() {
        return None;
    }
    let bytes = sys::dir_size(dir);
    if bytes < CACHE_REPORT_BYTES {
        return None;
    }
    let gb = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    let points = (gb * 0.5).clamp(1.0, 4.0) as f32;
    let (program, args, desc) = match pm {
        PackageManager::Pacman => {
            if sys::which("paccache") {
                (
                    "paccache",
                    vec!["-rk1".to_string()],
                    "Keep only the newest cached version of each package",
                )
            } else {
                (
                    "pacman",
                    vec!["-Sc".to_string(), "--noconfirm".to_string()],
                    "Remove cached packages that are not installed and old versions",
                )
            }
        }
        PackageManager::Apt => (
            "apt-get",
            vec!["clean".to_string()],
            "Delete downloaded .deb files from the apt cache",
        ),
        PackageManager::Dnf => (
            "dnf",
            vec!["clean".to_string(), "packages".to_string()],
            "Delete cached RPM packages",
        ),
        PackageManager::Unknown => return None,
    };
    Some(
        Finding::new(
            "package-cache",
            "packages",
            Family::Packages,
            format!("Package cache is {}", sys::human_bytes(bytes)),
            format!(
                "Downloaded package files pile up in {}. They are only needed for \
                 reinstalls and downgrades; clearing the cache is routine maintenance \
                 and the package manager re-downloads anything it needs later.",
                dir.display()
            ),
            Severity::Low,
        )
        .with_impact(Impact::bytes(bytes))
        .with_deduction(Deduction::new(
            ScoreCategory::ReclaimableJunk,
            points,
            format!("Package cache {}", sys::human_bytes(bytes)),
        ))
        .with_fix(
            FixPlan::new(
                "Clean the package cache",
                Safety::Confirm,
                vec![FixStep::Command {
                    program: program.into(),
                    args,
                    sudo: true,
                    description: desc.into(),
                    undo: None,
                }],
            )
            .with_warning(
                "Cached packages are deleted. Your package manager can download them again when needed.",
            ),
        ),
    )
}

fn orphans_finding(pm: PackageManager) -> Option<Finding> {
    let orphans: Vec<String> = match pm {
        PackageManager::Pacman => {
            let out = sys::run_capture("pacman", &["-Qdtq"])?;
            out.stdout
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        }
        PackageManager::Apt => {
            let out = sys::run_capture("apt-get", &["-s", "autoremove"])?;
            parse_apt_autoremove(&out.stdout)
        }
        PackageManager::Dnf => {
            let out = sys::run_capture("dnf", &["repoquery", "--unneeded", "--cacheonly", "-q"])?;
            if !out.success {
                return None;
            }
            out.stdout
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        }
        PackageManager::Unknown => return None,
    };
    if orphans.is_empty() {
        return None;
    }
    let shown: Vec<&String> = orphans.iter().take(8).collect();
    let remove_hint = match pm {
        PackageManager::Pacman => "sudo pacman -Rns $(pacman -Qdtq)",
        PackageManager::Apt => "sudo apt-get autoremove",
        PackageManager::Dnf => "sudo dnf autoremove",
        PackageManager::Unknown => "",
    };
    Some(
        Finding::new(
            "package-orphans",
            "packages",
            Family::Packages,
            format!("{} orphan packages installed", orphans.len()),
            format!(
                "These packages were pulled in as dependencies and nothing needs them \
                 anymore: {}{}. Removing orphans is usually safe, but the clinic \
                 leaves the final call to you: run `{}` when ready.",
                shown
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                if orphans.len() > 8 { ", ..." } else { "" },
                remove_hint
            ),
            Severity::Low,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::PackageFreshness,
            (orphans.len() as f32 * 0.2).clamp(1.0, 3.0),
            format!("{} orphan packages", orphans.len()),
        )),
    )
}

/// Parse `apt-get -s autoremove` "Remv pkg [ver]" lines.
fn parse_apt_autoremove(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| l.strip_prefix("Remv "))
        .filter_map(|rest| rest.split_whitespace().next())
        .map(|s| s.to_string())
        .collect()
}

fn updates_finding(pm: PackageManager) -> Option<Finding> {
    let (count, security) = match pm {
        PackageManager::Pacman => {
            let out = sys::run_capture("pacman", &["-Qu"])?;
            let n = out.stdout.lines().filter(|l| !l.trim().is_empty()).count();
            (n, 0)
        }
        PackageManager::Apt => {
            let out = sys::run_capture("apt", &["list", "--upgradable"])?;
            parse_apt_upgradable(&out.stdout)
        }
        PackageManager::Dnf => {
            let out = sys::run_capture("dnf", &["check-update", "--cacheonly", "-q"])?;
            (parse_dnf_check_update(&out.stdout), 0)
        }
        PackageManager::Unknown => return None,
    };
    if count == 0 {
        return None;
    }
    let points = if security > 0 || count >= 200 {
        8.0
    } else if count >= 50 {
        5.0
    } else if count >= 10 {
        3.0
    } else {
        1.0
    };
    let update_cmd = match pm {
        PackageManager::Pacman => "sudo pacman -Syu",
        PackageManager::Apt => "sudo apt update && sudo apt upgrade",
        PackageManager::Dnf => "sudo dnf upgrade",
        PackageManager::Unknown => "",
    };
    let security_note = if security > 0 {
        format!(" {} of them are security updates.", security)
    } else {
        String::new()
    };
    Some(
        Finding::new(
            "pending-updates",
            "packages",
            Family::Packages,
            format!("{} package updates pending", count),
            format!(
                "Your package database lists {} updates waiting.{} The clinic does not \
                 update your system for you (that deserves your full attention), but \
                 running `{}` soon is a good idea.",
                count, security_note, update_cmd
            ),
            if security > 0 {
                Severity::High
            } else if count >= 50 {
                Severity::Medium
            } else {
                Severity::Low
            },
        )
        .with_deduction(Deduction::new(
            ScoreCategory::PackageFreshness,
            points,
            format!("{} pending updates{}", count, security_note),
        )),
    )
}

/// Count update lines in `dnf check-update -q` output. The trailing
/// "Obsoleting Packages" section lists replacements a second time and
/// must not double the count.
fn parse_dnf_check_update(stdout: &str) -> usize {
    let mut count = 0;
    for line in stdout.lines() {
        if line.starts_with("Obsoleting Packages") {
            break;
        }
        if line.split_whitespace().count() >= 3 {
            count += 1;
        }
    }
    count
}

/// Count upgradable lines in `apt list --upgradable` output.
fn parse_apt_upgradable(stdout: &str) -> (usize, usize) {
    let mut total = 0;
    let mut security = 0;
    for line in stdout.lines() {
        if line.starts_with("Listing") || line.trim().is_empty() {
            continue;
        }
        if line.contains("[upgradable from") {
            total += 1;
            if line.contains("-security") {
                security += 1;
            }
        }
    }
    (total, security)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_apt_autoremove() {
        let s = "Reading package lists...\nThe following packages will be REMOVED:\n  libfoo libbar\nRemv libfoo [1.0]\nRemv libbar [2.0]\n";
        assert_eq!(parse_apt_autoremove(s), vec!["libfoo", "libbar"]);
    }

    #[test]
    fn parses_dnf_check_update() {
        let s = "vim.x86_64  9.1-1  updates\nopenssl.x86_64  3.0-2  updates\n\nObsoleting Packages\nvim-minimal.x86_64  9.1-1  updates\n";
        assert_eq!(parse_dnf_check_update(s), 2);
    }

    #[test]
    fn parses_apt_upgradable() {
        let s = "Listing... Done\nvim/noble-updates 2:9.1 amd64 [upgradable from: 2:9.0]\nopenssl/noble-security 3.0 amd64 [upgradable from: 2.9]\n";
        assert_eq!(parse_apt_upgradable(s), (2, 1));
    }
}
