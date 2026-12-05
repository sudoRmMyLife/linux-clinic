//! Reboot-required detection: a newer kernel is installed than the one
//! currently running (or the distro flagged a reboot).

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, DistroFamily, Family, Finding, ScoreCategory,
    Severity,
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
            let newest = out
                .stdout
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
                .filter(|v| {
                    v.chars()
                        .next()
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                })
                .max_by(|a, b| sys::version_cmp(a, b))?;
            if newest != running {
                return Some(format!(
                    "Kernel {} is installed but {} is running.",
                    newest, running
                ));
            }
            None
        }
        DistroFamily::Fedora => {
            let out = sys::run_capture(
                "rpm",
                &["-q", "kernel", "--qf", "%{VERSION}-%{RELEASE}.%{ARCH}\n"],
            )?;
            let newest = out.stdout.lines().max_by(|a, b| sys::version_cmp(a, b))?;
            if newest != running {
                return Some(format!(
                    "Kernel {} is installed but {} is running.",
                    newest, running
                ));
            }
            None
        }
        DistroFamily::Suse => {
            let out = sys::run_capture(
                "rpm",
                &[
                    "-q",
                    "kernel-default",
                    "kernel-preempt",
                    "kernel-rt",
                    "--qf",
                    "%{VERSION}-%{RELEASE}.%{ARCH}\n",
                ],
            )?;
            let newest = suse_newest_kernel(&out.stdout)?;
            let running_base = suse_running_base(&running);
            if sys::version_cmp(&newest, &running_base) == std::cmp::Ordering::Greater {
                return Some(format!(
                    "Kernel {} is installed but {} is running.",
                    newest, running
                ));
            }
            None
        }
        DistroFamily::Alpine => {
            let out = sys::run_capture("apk", &["info", "-v"])?;
            let newest = alpine_newest_kernel(&out.stdout)?;
            let running_base = alpine_running_base(&running)?;
            if sys::version_cmp(&newest, &running_base) == std::cmp::Ordering::Greater {
                return Some(format!(
                    "Kernel {} is installed but {} is running.",
                    newest, running
                ));
            }
            None
        }
        DistroFamily::Unknown => None,
    }
}

/// Newest installed SUSE kernel from `rpm -q` output, without the
/// architecture suffix. Lines for flavors that are not installed
/// ("package kernel-rt is not installed") do not start with a digit
/// and are ignored.
fn suse_newest_kernel(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .map(|l| l.trim())
        .filter(|l| {
            l.chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
        })
        .map(|l| match l.rsplit_once('.') {
            Some((base, _arch)) => base.to_string(),
            None => l.to_string(),
        })
        .max_by(|a, b| sys::version_cmp(a, b))
}

/// The running SUSE kernel without its flavor suffix: uname reports
/// "6.4.0-150600.23.7-default", the rpm version is the part before
/// the flavor. Only a trailing alphabetic segment is stripped.
fn suse_running_base(running: &str) -> String {
    match running.rsplit_once('-') {
        Some((base, flavor))
            if !flavor.is_empty() && flavor.chars().all(|c| c.is_ascii_alphabetic()) =>
        {
            base.to_string()
        }
        _ => running.to_string(),
    }
}

/// Newest installed Alpine kernel version from `apk info -v` output
/// ("linux-lts-6.12.9-r0" reduces to "6.12.9"). Kernel flavor
/// packages (linux-lts, linux-edge, linux-virt) all count; module
/// subpackages such as linux-lts-dev do not parse as a version and
/// are ignored.
fn alpine_newest_kernel(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .map(|l| l.trim())
        .filter_map(|l| l.strip_prefix("linux-"))
        .filter_map(|rest| {
            // rest looks like "lts-6.12.9-r0": flavor, version, release.
            let mut parts = rest.split('-');
            let _flavor = parts.next()?;
            let version = parts.next()?;
            let release = parts.next()?;
            if parts.next().is_some()
                || !version
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
                || !release.starts_with('r')
            {
                return None;
            }
            Some(version.to_string())
        })
        .max_by(|a, b| sys::version_cmp(a, b))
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
    fn suse_kernel_parsing() {
        let out = "6.4.0-150600.23.7.x86_64\npackage kernel-rt is not installed\n6.4.0-150600.21.3.x86_64\n";
        assert_eq!(
            suse_newest_kernel(out).as_deref(),
            Some("6.4.0-150600.23.7")
        );
        assert_eq!(
            suse_newest_kernel("package kernel-default is not installed\n"),
            None
        );
        assert_eq!(
            suse_running_base("6.4.0-150600.23.7-default"),
            "6.4.0-150600.23.7"
        );
        assert_eq!(suse_running_base("6.4.0-150600.23.7"), "6.4.0-150600.23.7");
        // Running the newest installed kernel is not a pending reboot.
        let newest = suse_newest_kernel(out).unwrap();
        let running = suse_running_base("6.4.0-150600.23.7-default");
        assert_eq!(
            sys::version_cmp(&newest, &running),
            std::cmp::Ordering::Equal
        );
    }

    #[test]
    fn alpine_kernel_parsing() {
        let out =
            "busybox-1.36.1-r0\nlinux-lts-6.12.9-r0\nlinux-lts-dev-6.12.9-r0\nmusl-1.2.5-r0\n";
        assert_eq!(alpine_newest_kernel(out).as_deref(), Some("6.12.9"));
        assert_eq!(alpine_newest_kernel("busybox-1.36.1-r0\n"), None);
        assert_eq!(
            alpine_running_base("6.12.9-0-lts").as_deref(),
            Some("6.12.9")
        );
        assert_eq!(
            alpine_running_base("6.12.9-0-virt").as_deref(),
            Some("6.12.9")
        );
        assert_eq!(alpine_running_base("lts"), None);
    }
}
