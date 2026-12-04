//! Old kernels: keep the running one plus one fallback, treat the rest.

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, DistroFamily, Family, Finding, FixPlan, FixStep,
    Safety, ScoreCategory, Severity,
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
            DistroFamily::Debian => debian(ctx, &running),
            DistroFamily::Fedora => fedora(ctx, &running),
            DistroFamily::Arch => arch(ctx),
            DistroFamily::Unknown => {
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

fn debian(_ctx: &CheckContext, running: &str) -> CheckOutcome {
    let out = match sys::run_capture(
        "dpkg-query",
        &["-W", "-f=${Package} ${Status}\n", "linux-image-*"],
    ) {
        Some(o) if o.success => o,
        _ => return CheckOutcome::skipped("dpkg-query unavailable"),
    };
    let images = parse_debian_images(&out.stdout);
    // Old = installed versions other than the running one. Keep the newest
    // old one as fallback; the rest are removable.
    let mut old: Vec<String> = images
        .iter()
        .filter(|v| v.as_str() != running)
        .cloned()
        .collect();
    old.sort_by(|a, b| sys::version_cmp(a, b));
    if old.len() <= 1 {
        return CheckOutcome::clean();
    }
    let removable: Vec<String> = old[..old.len() - 1].to_vec();
    let pkgs: Vec<String> = removable
        .iter()
        .map(|v| format!("linux-image-{}", v))
        .collect();

    let finding = Finding::new(
        "old-kernels",
        "old-kernels",
        Family::Disk,
        format!("{} old kernels installed", old.len()),
        format!(
            "You are running kernel {} and keep {} older ones. One fallback kernel is \
             wise; the rest ({}) only take space in /boot and /usr/lib/modules. \
             Removing them is safe: the running kernel and the newest fallback stay.",
            running,
            old.len(),
            removable.join(", ")
        ),
        Severity::Low,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::ReclaimableJunk,
        2.0,
        format!("{} removable old kernels", removable.len()),
    ))
    .with_fix(FixPlan::new(
        "Remove old kernels (keep running + 1 fallback)",
        Safety::Confirm,
        vec![FixStep::Command {
            program: "apt-get".into(),
            args: {
                let mut a = vec!["purge".into(), "-y".into()];
                a.extend(pkgs);
                a
            },
            sudo: true,
            description: "Purge old kernel images".into(),
            undo: None,
        }],
    ));
    CheckOutcome::findings(vec![finding])
}

/// Extract versions from dpkg output lines like
/// "linux-image-6.8.0-45-generic install ok installed".
fn parse_debian_images(stdout: &str) -> Vec<String> {
    let mut versions = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        let mut fields = line.split_whitespace();
        let package = match fields.next() {
            Some(p) => p,
            None => continue,
        };
        let status: Vec<&str> = fields.collect();
        if !status.is_empty() && status.join(" ") != "install ok installed" {
            continue;
        }
        if let Some(rest) = package.strip_prefix("linux-image-") {
            // Skip meta packages (linux-image-generic, linux-image-amd64...):
            // real images start with a digit.
            if rest
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
            {
                versions.push(rest.to_string());
            }
        }
    }
    versions
}

fn fedora(_ctx: &CheckContext, running: &str) -> CheckOutcome {
    let out = match sys::run_capture("rpm", &["-q", "kernel"]) {
        Some(o) if o.success => o,
        _ => return CheckOutcome::skipped("rpm unavailable"),
    };
    let count = out
        .stdout
        .lines()
        .filter(|l| l.starts_with("kernel-"))
        .count();
    if count <= 2 {
        return CheckOutcome::clean();
    }
    let finding = Finding::new(
        "old-kernels",
        "old-kernels",
        Family::Disk,
        format!("{} kernels installed", count),
        format!(
            "Fedora keeps old kernels as fallbacks; you have {} (running {}). Keeping \
             two is plenty. `dnf remove --oldinstallonly` removes the rest.",
            count, running
        ),
        Severity::Low,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::ReclaimableJunk,
        2.0,
        format!("{} kernels installed, 2 suffice", count),
    ))
    .with_fix(FixPlan::new(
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
    ));
    CheckOutcome::findings(vec![finding])
}

fn arch(_ctx: &CheckContext) -> CheckOutcome {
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
    let finding = Finding::new(
        "old-kernels",
        "old-kernels",
        Family::Disk,
        format!("{} kernel flavors installed", flavors.len()),
        format!(
            "Arch keeps one version per kernel flavor, and you have {}: {}. Each is a \
             full kernel in /usr/lib/modules. If you only boot one or two, removing \
             the others with `sudo pacman -R <flavor>` frees real space. The clinic \
             will not choose for you: which kernel you boot is your call.",
            flavors.len(),
            flavors.join(", ")
        ),
        Severity::Info,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::ReclaimableJunk,
        1.0,
        format!("{} kernel flavors installed", flavors.len()),
    ));
    CheckOutcome::findings(vec![finding])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_debian_images() {
        let s = "linux-image-6.8.0-45-generic install ok installed\nlinux-image-6.8.0-41-generic install ok installed\nlinux-image-6.8.0-40-generic deinstall ok config-files\nlinux-image-generic install ok installed\nlinux-headers-6.8.0-45 install ok installed\n";
        let v = parse_debian_images(s);
        assert_eq!(v, vec!["6.8.0-45-generic", "6.8.0-41-generic"]);
    }

    #[test]
    fn version_sort_is_numeric_aware() {
        let mut v = vec!["6.8.0-9-generic", "6.8.0-45-generic", "6.8.0-41-generic"];
        v.sort_by(|a, b| sys::version_cmp(a, b));
        assert_eq!(
            v,
            vec!["6.8.0-9-generic", "6.8.0-41-generic", "6.8.0-45-generic"]
        );
    }
}
