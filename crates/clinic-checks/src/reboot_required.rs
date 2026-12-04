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
            let out = sys::run_capture("dpkg-query", &["-W", "-f=${Package}\n", "linux-image-*"])?;
            let newest = out
                .stdout
                .lines()
                .filter_map(|l| l.trim().strip_prefix("linux-image-"))
                .filter(|v| {
                    v.chars()
                        .next()
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                })
                .max()?;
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
            let newest = out.stdout.lines().max()?;
            if newest != running {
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
