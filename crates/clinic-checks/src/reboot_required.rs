//! Reboot-required detection: a newer kernel is installed than the one
//! currently running (or the distro flagged a reboot).
//!
//! "Newer" is judged the way each family writes versions, through
//! the shared helpers in kernel_versions: Debian flavors of one
//! version are the same kernel, SUSE's rpm build number is not a
//! newer kernel, and a custom running kernel newer than anything
//! the package database holds is not a pending reboot. A false
//! reboot nag teaches users to ignore the real one, so every
//! comparison here errs toward silence.

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, DistroFamily, Family, Finding, ScoreCategory,
    Severity,
};

use crate::kernel_versions::{
    alpine_running_flavor, debian_base, suse_running_base, suse_running_flavor,
    suse_version_matches, ALPINE_FLAVORS, SUSE_MAIN_PACKAGES,
};

pub struct RebootRequiredCheck;

impl Check for RebootRequiredCheck {
    fn id(&self) -> &'static str {
        "reboot-required"
    }

    fn family(&self) -> Family {
        Family::Packages
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let reason = reboot_reason(ctx);
        match reason {
            Some(reason) => {
                let finding = Finding::new(
                    "reboot-required",
                    self.id(),
                    Family::Packages,
                    "A reboot is pending",
                    format!(
                        "{} Until you reboot, you keep running the old kernel (with its \
                         old bugs and security holes) while the new one sits unused. \
                         Reboot when it suits you; the clinic will not do it for you.",
                        reason
                    ),
                    Severity::Medium,
                )
                .with_deduction(Deduction::new(
                    ScoreCategory::PackageFreshness,
                    3.0,
                    "Reboot pending after kernel update",
                ));
                CheckOutcome::findings(vec![finding])
            }
            None => CheckOutcome::clean(),
        }
    }
}

fn reboot_reason(ctx: &CheckContext) -> Option<String> {
    // Debian/Ubuntu flag file.
    if std::path::Path::new("/var/run/reboot-required").exists() {
        return Some("Your distro flagged that a reboot is required after updates.".into());
    }
    let running = sys::run_capture("uname", &["-r"])?
        .stdout
        .trim()
        .to_string();
    if running.is_empty() {
        return None;
    }
    match ctx.distro.family {
        DistroFamily::Arch => {
            // After a kernel update, the running kernel's modules dir is gone.
            // After a kernel update, the running kernel's modules dir is
            // gone. Containers and chroots have no modules tree at all;
            // that is not a pending reboot.
            if !std::path::Path::new("/usr/lib/modules").is_dir() {
                return None;
            }
            let modules = format!("/usr/lib/modules/{}", running);
            if !std::path::Path::new(&modules).is_dir() {
                return Some(format!(
                    "Kernel {} is running but its modules directory is gone, which \
                     means a newer kernel was installed.",
                    running
                ));
            }
            None
        }
        DistroFamily::Debian => {
            let out = sys::run_capture(
                "dpkg-query",
                &["-W", "-f=${Package} ${Status}\n", "linux-image-*"],
            )?;
            debian_reboot_reason(&out.stdout, &running)
        }
        DistroFamily::Fedora => {
            // kernel-core is the bootable package; the "kernel"
            // metapackage is absent on minimal installs, and its
            // "not installed" line must never read as a version.
            let out = sys::run_capture(
                "rpm",
                &[
                    "-q",
                    "kernel",
                    "kernel-core",
                    "--qf",
                    "%{VERSION}-%{RELEASE}.%{ARCH}\n",
                ],
            )?;
            fedora_reboot_reason(&out.stdout, &running)
        }
        DistroFamily::Suse => {
            let mut args: Vec<&str> = vec!["-q"];
            args.extend(SUSE_MAIN_PACKAGES.iter().copied());
            args.extend(["--qf", "%{NAME} %{VERSION}-%{RELEASE}\n"]);
            let out = sys::run_capture("rpm", &args)?;
            suse_reboot_reason(&out.stdout, &running)
        }
        DistroFamily::Alpine => {
            let out = sys::run_capture("apk", &["info", "-v"])?;
            alpine_reboot_reason(&out.stdout, &running)
        }
        DistroFamily::Unknown => None,
    }
}

/// Debian: a reboot is pending when the newest installed image
/// has a newer base version than the running kernel. Flavors of
/// the running version are the same kernel, and a custom running
/// kernel newer than every packaged one needs no reboot.
fn debian_reboot_reason(stdout: &str, running: &str) -> Option<String> {
    let newest = stdout
        .lines()
        .filter_map(|l| {
            let mut fields = l.split_whitespace();
            let package = fields.next()?;
            let status: Vec<&str> = fields.collect();
            if !status.is_empty() && status.join(" ") != "install ok installed" {
                return None;
            }
            package.strip_prefix("linux-image-")
        })
        .filter(|v| v.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .max_by(|a, b| sys::version_cmp(a, b))?;
    if sys::version_cmp(&debian_base(newest), &debian_base(running)) == std::cmp::Ordering::Greater
    {
        return Some(format!(
            "Kernel {} is installed but {} is running.",
            newest, running
        ));
    }
    None
}

/// Fedora: a reboot is pending when the newest packaged kernel
/// version is strictly newer than the running one. Lines that do
/// not start with a digit ("package kernel is not installed") are
/// not versions.
fn fedora_reboot_reason(stdout: &str, running: &str) -> Option<String> {
    let newest = stdout
        .lines()
        .map(|l| l.trim())
        .filter(|l| l.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .max_by(|a, b| sys::version_cmp(a, b))?;
    if sys::version_cmp(newest, running) == std::cmp::Ordering::Greater {
        return Some(format!(
            "Kernel {} is installed but {} is running.",
            newest, running
        ));
    }
    None
}

/// SUSE: a reboot is pending when the newest kernel of the
/// running flavor is newer than the running kernel. The rpm
/// build number uname drops never counts as newer, and another
/// flavor's newer version is not a pending reboot for this one:
/// rebooting boots the flavor the bootloader already chose.
fn suse_reboot_reason(stdout: &str, running: &str) -> Option<String> {
    let pkgs = parse_suse_kernel_lines(stdout);
    if pkgs.is_empty() {
        return None;
    }
    let running_base = suse_running_base(running);
    let flavor_versions: Vec<&str> = match suse_running_flavor(running) {
        Some(flavor) => pkgs
            .iter()
            .filter(|(name, _)| name == flavor)
            .map(|(_, version)| version.as_str())
            .collect(),
        None => Vec::new(),
    };
    let candidates: Vec<&str> = if flavor_versions.is_empty() {
        pkgs.iter().map(|(_, version)| version.as_str()).collect()
    } else {
        flavor_versions
    };
    let newest = candidates
        .into_iter()
        .max_by(|a, b| sys::version_cmp(a, b))?;
    if sys::version_cmp(newest, &running_base) == std::cmp::Ordering::Greater
        && !suse_version_matches(newest, &running_base)
    {
        return Some(format!(
            "Kernel {} is installed but {} is running.",
            newest, running
        ));
    }
    None
}

/// Parse `rpm -q --qf "%{NAME} %{VERSION}-%{RELEASE}\n"` lines for
/// the SUSE kernel flavor packages. Lines for flavors that are
/// not installed ("package kernel-rt is not installed") do not
/// match the shape and are ignored.
fn parse_suse_kernel_lines(stdout: &str) -> Vec<(String, String)> {
    let mut pkgs = Vec::new();
    for line in stdout.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 2 || !SUSE_MAIN_PACKAGES.contains(&fields[0]) {
            continue;
        }
        if fields[1].chars().next().is_some_and(|c| c.is_ascii_digit()) {
            pkgs.push((fields[0].to_string(), fields[1].to_string()));
        }
    }
    pkgs
}

/// Alpine: a reboot is pending when the newest version of the
/// running flavor is newer than the running kernel. A newer
/// version of another flavor does not make this boot stale.
fn alpine_reboot_reason(stdout: &str, running: &str) -> Option<String> {
    let running_version = alpine_running_base(running)?;
    let flavors = parse_alpine_kernel_lines(stdout);
    if flavors.is_empty() {
        return None;
    }
    let same_flavor: Vec<&str> = match alpine_running_flavor(running) {
        Some(flavor) => flavors
            .iter()
            .filter(|(f, _)| f == flavor)
            .map(|(_, version)| version.as_str())
            .collect(),
        None => Vec::new(),
    };
    let candidates: Vec<&str> = if same_flavor.is_empty() {
        flavors
            .iter()
            .map(|(_, version)| version.as_str())
            .collect()
    } else {
        same_flavor
    };
    let newest = candidates
        .into_iter()
        .max_by(|a, b| sys::version_cmp(a, b))?;
    if sys::version_cmp(newest, &running_version) == std::cmp::Ordering::Greater {
        return Some(format!(
            "Kernel {} is installed but {} is running.",
            newest, running
        ));
    }
    None
}

/// Kernel (flavor, version) pairs from `apk info -v` output
/// ("linux-lts-6.12.9-r0" reduces to ("lts", "6.12.9")). Module
/// subpackages such as linux-lts-dev do not parse as a version
/// and are ignored.
fn parse_alpine_kernel_lines(stdout: &str) -> Vec<(String, String)> {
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
    flavors
}

/// The running Alpine kernel without its release and flavor suffixes:
/// uname reports "6.12.9-0-lts", the package version is "6.12.9".
fn alpine_running_base(running: &str) -> Option<String> {
    let mut parts = running.split('-');
    let version = parts.next()?;
    if version.is_empty()
        || !version
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
    {
        return None;
    }
    Some(version.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suse_running_newest_kernel_is_not_a_pending_reboot() {
        // Real rpm output carries the build number uname drops:
        // rpm 6.4.0-150600.23.7.1 runs as 6.4.0-150600.23.7-default.
        // The build number alone must never read as a newer kernel.
        let out = "kernel-default 6.4.0-150600.23.7.1\n\
                   kernel-default 6.4.0-150600.21.3.1\n\
                   package kernel-rt is not installed\n";
        assert_eq!(suse_reboot_reason(out, "6.4.0-150600.23.7-default"), None);
    }

    #[test]
    fn suse_newer_kernel_of_the_running_flavor_asks_for_a_reboot() {
        let out = "kernel-default 6.4.0-150600.24.1.1\n\
                   kernel-default 6.4.0-150600.23.7.1\n";
        let reason = suse_reboot_reason(out, "6.4.0-150600.23.7-default")
            .expect("a newer default kernel is a pending reboot");
        assert!(reason.contains("6.4.0-150600.24.1.1"));
    }

    #[test]
    fn suse_newer_kernel_of_another_flavor_stays_quiet() {
        // Running default; only the rt flavor has a newer version.
        // Rebooting boots default again, so there is nothing pending.
        let out = "kernel-default 6.4.0-150600.23.7.1\n\
                   kernel-rt 6.4.0-150600.24.1.1\n";
        assert_eq!(suse_reboot_reason(out, "6.4.0-150600.23.7-default"), None);
        assert_eq!(
            suse_reboot_reason(
                "package kernel-default is not installed\n",
                "6.4.0-1-default"
            ),
            None
        );
    }

    #[test]
    fn debian_same_version_flavor_is_not_a_pending_reboot() {
        // 45-lowlatency next to the running 45-generic is the same
        // kernel version, not a newer one waiting for a reboot.
        let out = "linux-image-6.8.0-45-generic install ok installed\n\
                   linux-image-6.8.0-45-lowlatency install ok installed\n\
                   linux-image-6.8.0-44-generic install ok installed\n";
        assert_eq!(debian_reboot_reason(out, "6.8.0-45-generic"), None);
    }

    #[test]
    fn debian_newer_version_asks_for_a_reboot() {
        let out = "linux-image-6.8.0-49-generic install ok installed\n\
                   linux-image-6.8.0-45-generic install ok installed\n\
                   linux-image-6.8.0-50-generic deinstall ok config-files\n";
        let reason = debian_reboot_reason(out, "6.8.0-45-generic")
            .expect("49 installed over running 45 is a pending reboot");
        assert!(reason.contains("6.8.0-49-generic"));
    }

    #[test]
    fn debian_custom_running_kernel_stays_quiet() {
        // A custom kernel newer than every packaged image: the
        // packaged kernels are the old ones, not a pending reboot.
        let out = "linux-image-6.8.0-45-generic install ok installed\n";
        assert_eq!(debian_reboot_reason(out, "6.9.0-custom"), None);
    }

    #[test]
    fn fedora_missing_metapackage_line_is_not_a_version() {
        // Minimal installs have kernel-core but no "kernel"
        // metapackage; rpm's not-installed line must not win the
        // newest-version comparison.
        let out = "package kernel is not installed\n6.11.4-301.fc41.x86_64\n";
        assert_eq!(fedora_reboot_reason(out, "6.11.4-301.fc41.x86_64"), None);
        let reason = fedora_reboot_reason(out, "6.11.3-300.fc41.x86_64")
            .expect("a newer packaged kernel is a pending reboot");
        assert!(reason.contains("6.11.4-301.fc41.x86_64"));
        // Running something newer than the packaged kernels: quiet.
        assert_eq!(fedora_reboot_reason(out, "6.12.0-custom.x86_64"), None);
    }

    #[test]
    fn alpine_kernel_parsing_and_flavor_scope() {
        let out =
            "busybox-1.36.1-r0\nlinux-lts-6.12.9-r0\nlinux-lts-dev-6.12.9-r0\nmusl-1.2.5-r0\n";
        assert_eq!(
            parse_alpine_kernel_lines(out),
            vec![("lts".to_string(), "6.12.9".to_string())]
        );
        assert_eq!(
            alpine_running_base("6.12.9-0-lts").as_deref(),
            Some("6.12.9")
        );
        assert_eq!(alpine_running_base("lts"), None);
        // Running the newest lts: quiet. A newer virt flavor does
        // not make the lts boot stale.
        assert_eq!(alpine_reboot_reason(out, "6.12.9-0-lts"), None);
        let cross = "linux-lts-6.12.9-r0\nlinux-virt-6.12.10-r0\n";
        assert_eq!(alpine_reboot_reason(cross, "6.12.9-0-lts"), None);
        // A newer lts than the running one is a pending reboot.
        let newer = "linux-lts-6.12.10-r0\nlinux-lts-6.12.9-r0\n";
        assert!(alpine_reboot_reason(newer, "6.12.9-0-lts").is_some());
    }
}
