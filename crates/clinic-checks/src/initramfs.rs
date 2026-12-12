//! Early-boot images: kernels that cannot boot as
//! they stand.
//!
//! The kernel checks judge which kernels are installed
//! and whether their modules can load, and the
//! boot-entries check judges whether the firmware can
//! find a boot loader, but nothing judged the file
//! pair the loader actually starts. Most machines boot
//! a kernel together with an early-boot image (the
//! initramfs) that loads the storage drivers, unlocks
//! encrypted disks, and mounts the real root
//! filesystem. When a kernel update's image build
//! fails, a cleanup removes the wrong file, or a copy
//! runs out of space and leaves a truncated image, the
//! machine keeps running the old kernel and nothing
//! complains. The failure lands at the next reboot,
//! when the loader starts a kernel with no image, or
//! an empty one, and the boot stops before the root
//! disk is found.
//!
//! The check scores the shared early-boot image
//! summary (see clinic-core's initramfs module), which
//! pairs every kernel in /boot with the image naming
//! conventions of the families and scores only proven
//! states: a missing image counts only when the
//! machine provably boots with one (a sibling kernel
//! has its image, or the image builder is configured),
//! an empty or truncated image counts on its own, and
//! a machine that may boot without an image by design
//! skips with the reason named.
//!
//! Report only, with the exact rebuild route per
//! family. Building the image writes into /boot and
//! can fail for reasons that need the owner's eyes (a
//! full /boot is the usual cause, and it is also why
//! the image went missing), so the clinic names each
//! kernel, the file that should sit beside it, and
//! the command that rebuilds it, and changes nothing.

use clinic_core::firewall::in_container;
use clinic_core::initramfs::{InitramfsFaultKind, InitramfsState, InitramfsSummary};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, DistroFamily, Finding, ScoreCategory, Severity,
};

pub struct InitramfsCheck;

impl Check for InitramfsCheck {
    fn id(&self) -> &'static str {
        "initramfs"
    }

    fn family(&self) -> clinic_core::Family {
        clinic_core::Family::Boot
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        if in_container() {
            return CheckOutcome::skipped(
                "running in a container; the host machine owns the boot files",
            );
        }
        let summary = clinic_core::initramfs::collect_initramfs();
        self.run_with(&summary, ctx.distro.family)
    }
}

impl InitramfsCheck {
    fn run_with(&self, summary: &InitramfsSummary, family: DistroFamily) -> CheckOutcome {
        match summary.state {
            InitramfsState::Sound => CheckOutcome::clean(),
            InitramfsState::Unknown => CheckOutcome::skipped(summary.detail.clone()),
            InitramfsState::Broken | InitramfsState::Degraded => {
                let broken = summary.state == InitramfsState::Broken;
                let count = summary.fault_count();
                let points = if broken {
                    (6.0 + 0.5 * (count.saturating_sub(1) as f32)).min(8.0)
                } else {
                    (3.0 + 0.5 * (count.saturating_sub(1) as f32)).min(5.0)
                };
                let severity = if broken {
                    Severity::High
                } else {
                    Severity::Medium
                };

                let title = if broken {
                    format!(
                        "Next reboot can fail: {} kernel{} in /boot without a working early-boot image",
                        count,
                        if count == 1 { "" } else { "s" }
                    )
                } else {
                    format!(
                        "Fallback boot is broken: {} older kernel{} in /boot without a working early-boot image",
                        count,
                        if count == 1 { "" } else { "s" }
                    )
                };

                let mut lines: Vec<String> =
                    summary.faults.iter().map(|f| f.detail.clone()).collect();
                if summary.hidden_faults > 0 {
                    lines.push(format!(
                        "...and {} more in the same state.",
                        summary.hidden_faults
                    ));
                }

                let has_image_fault = summary
                    .faults
                    .iter()
                    .any(|f| f.kind != InitramfsFaultKind::EmptyKernel);
                let has_empty_kernel = summary
                    .faults
                    .iter()
                    .any(|f| f.kind == InitramfsFaultKind::EmptyKernel);
                let lead_kernel = summary
                    .faults
                    .iter()
                    .find(|f| f.kind != InitramfsFaultKind::EmptyKernel)
                    .map(|f| f.kernel.as_str());

                let mut repair = String::new();
                if has_image_fault {
                    repair.push_str(&image_repair(family, lead_kernel));
                    repair.push('\n');
                }
                if has_empty_kernel {
                    repair.push_str(&kernel_repair(family));
                    repair.push('\n');
                }
                repair.push_str(
                    "First check that /boot has room (`df -h /boot`): a full /boot is the usual reason an image build fails or truncates, and the rebuild will fail the same way until space is freed. After rebuilding, confirm the image file exists and runs to megabytes (`ls -lh /boot`), then run the checkup again.",
                );
                if broken {
                    repair.push_str(
                        " Do not reboot until this is fixed: the kernel the next boot most likely starts is one of the ones named above.",
                    );
                }

                let explanation = format!(
                    "{}\n{}\n{}\n\
                     Most machines boot a kernel together with an \
                     early-boot image (the initramfs): a small \
                     temporary system that loads the storage \
                     drivers, unlocks encrypted disks, and mounts \
                     the real root filesystem. A kernel started \
                     without its image, or with an empty one, can \
                     stop before the root disk is found, and on a \
                     machine with an encrypted root disk the \
                     unlock prompt itself lives in the missing \
                     image. Nothing complains while the current \
                     kernel keeps running, so this scores even \
                     though the failure only shows at the next \
                     reboot. This is report only: building the \
                     image writes into /boot and can fail for \
                     reasons that need your eyes, so the clinic \
                     names each kernel and the exact rebuild \
                     route and changes nothing.",
                    summary.detail,
                    lines.join("\n"),
                    repair
                );

                let reason = format!(
                    "{} kernel{} without a working early-boot image",
                    count,
                    if count == 1 { "" } else { "s" }
                );

                let finding = Finding::new(
                    "initramfs",
                    self.id(),
                    clinic_core::Family::Boot,
                    title,
                    explanation,
                    severity,
                )
                .with_deduction(Deduction::new(
                    ScoreCategory::Boot,
                    points,
                    reason,
                ));
                CheckOutcome::findings(vec![finding])
            }
        }
    }
}

/// A kernel name safe to print inside a command: the
/// names come from /boot file names, which are not a
/// trusted source.
fn command_kernel(kernel: Option<&str>) -> String {
    match kernel {
        Some(kernel)
            if !kernel.is_empty()
                && kernel.len() <= 128
                && kernel
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+')) =>
        {
            kernel.to_string()
        }
        _ => "VERSION".to_string(),
    }
}

/// The rebuild route for a missing, empty, or
/// truncated image, per distro family.
fn image_repair(family: DistroFamily, kernel: Option<&str>) -> String {
    let kernel = command_kernel(kernel);
    match family {
        DistroFamily::Debian => format!(
            "Rebuild the image with `sudo update-initramfs -c -k {kernel}` (use `-u` instead of `-c` when the image file exists but is empty or truncated). Repeat for each kernel named above."
        ),
        DistroFamily::Fedora => format!(
            "Rebuild the image with `sudo dracut --force /boot/initramfs-{kernel}.img {kernel}`. Repeat for each kernel named above."
        ),
        DistroFamily::Arch => {
            "Rebuild the images with `sudo mkinitcpio -P`, which regenerates every preset, including the fallback image.".to_string()
        }
        DistroFamily::Suse => format!(
            "Rebuild the image with `sudo dracut --force /boot/initrd-{kernel} {kernel}` (or `sudo mkinitrd` to rebuild every kernel's image). Repeat for each kernel named above."
        ),
        DistroFamily::Alpine => format!(
            "Rebuild the image by reinstalling the kernel package, `sudo apk add --force linux-{kernel}`, which regenerates the image for that flavor."
        ),
        DistroFamily::Unknown => {
            "Rebuild the image with the tool this system uses (update-initramfs, dracut, mkinitcpio, or mkinitfs), naming each kernel above.".to_string()
        }
    }
}

/// The repair route for an empty kernel file: the
/// package that owns it puts the real file back.
fn kernel_repair(family: DistroFamily) -> String {
    match family {
        DistroFamily::Debian => {
            "For an empty kernel file: reinstall its package with `sudo apt install --reinstall linux-image-VERSION`, which also rebuilds its image.".to_string()
        }
        DistroFamily::Fedora => {
            "For an empty kernel file: reinstall its package with `sudo dnf reinstall kernel-core-VERSION`.".to_string()
        }
        DistroFamily::Arch => {
            "For an empty kernel file: reinstall its package with `sudo pacman -S linux` (or the flavor package named by the file), then rebuild the images.".to_string()
        }
        DistroFamily::Suse => {
            "For an empty kernel file: reinstall its package with `sudo zypper install --force kernel-default-VERSION` (or the flavor the file names).".to_string()
        }
        DistroFamily::Alpine => {
            "For an empty kernel file: reinstall its package with `sudo apk add --force linux-FLAVOR`.".to_string()
        }
        DistroFamily::Unknown => {
            "For an empty kernel file: reinstall the kernel package that owns it with the package manager.".to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::initramfs::InitramfsFault;

    fn summary(state: InitramfsState, faults: Vec<InitramfsFault>) -> InitramfsSummary {
        InitramfsSummary {
            state,
            kernels_total: 2,
            kernels_paired: 1,
            faults,
            hidden_faults: 0,
            container: false,
            detail: "detail".to_string(),
        }
    }

    fn missing(kernel: &str, running: bool, newest: bool) -> InitramfsFault {
        InitramfsFault {
            kind: InitramfsFaultKind::MissingImage,
            kernel_file: format!("vmlinuz-{kernel}"),
            kernel: kernel.to_string(),
            image_file: Some(format!("initrd.img-{kernel}")),
            running,
            newest,
            detail: format!("Kernel {kernel} has no early-boot image beside it in /boot."),
        }
    }

    #[test]
    fn sound_state_is_clean_and_unknown_skips_with_its_reason() {
        let clean = InitramfsCheck.run_with(
            &summary(InitramfsState::Sound, vec![]),
            DistroFamily::Debian,
        );
        assert!(clean.findings.is_empty());
        assert!(clean.skipped.is_none());

        let skipped = InitramfsCheck.run_with(
            &summary(InitramfsState::Unknown, vec![]),
            DistroFamily::Debian,
        );
        assert!(skipped.findings.is_empty());
        assert_eq!(skipped.skipped.as_deref(), Some("detail"));
    }

    #[test]
    fn broken_state_scores_high_with_the_rebuild_route() {
        let out = InitramfsCheck.run_with(
            &summary(
                InitramfsState::Broken,
                vec![missing("6.8.0-45-generic", false, true)],
            ),
            DistroFamily::Debian,
        );
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.deduction.as_ref().unwrap().points, 6.0);
        assert!(f.title.contains("Next reboot can fail"), "{}", f.title);
        assert!(
            f.explanation
                .contains("sudo update-initramfs -c -k 6.8.0-45-generic"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("Do not reboot until this is fixed"),
            "{}",
            f.explanation
        );
        assert!(f.fix.is_none(), "report only: no fix plan");
    }

    #[test]
    fn degraded_state_scores_medium_without_the_reboot_warning() {
        let out = InitramfsCheck.run_with(
            &summary(
                InitramfsState::Degraded,
                vec![missing("6.8.0-41-generic", false, false)],
            ),
            DistroFamily::Fedora,
        );
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.deduction.as_ref().unwrap().points, 3.0);
        assert!(f.title.contains("Fallback boot is broken"), "{}", f.title);
        assert!(
            f.explanation.contains("sudo dracut --force"),
            "{}",
            f.explanation
        );
        assert!(
            !f.explanation.contains("Do not reboot"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn points_grow_per_fault_and_cap() {
        let faults: Vec<InitramfsFault> = (1..=8)
            .map(|n| missing(&format!("6.8.0-{n}-generic"), false, n == 8))
            .collect();
        let out =
            InitramfsCheck.run_with(&summary(InitramfsState::Broken, faults), DistroFamily::Arch);
        let f = &out.findings[0];
        assert_eq!(f.deduction.as_ref().unwrap().points, 8.0);
        assert!(f.explanation.contains("mkinitcpio -P"), "{}", f.explanation);
    }

    #[test]
    fn empty_kernel_gets_the_package_route() {
        let out = InitramfsCheck.run_with(
            &summary(
                InitramfsState::Broken,
                vec![InitramfsFault {
                    kind: InitramfsFaultKind::EmptyKernel,
                    kernel_file: "vmlinuz-6.8.0-45-generic".to_string(),
                    kernel: "6.8.0-45-generic".to_string(),
                    image_file: None,
                    running: false,
                    newest: true,
                    detail: "The kernel file vmlinuz-6.8.0-45-generic is empty.".to_string(),
                }],
            ),
            DistroFamily::Debian,
        );
        let f = &out.findings[0];
        assert!(
            f.explanation
                .contains("apt install --reinstall linux-image-"),
            "{}",
            f.explanation
        );
        assert!(
            !f.explanation.contains("update-initramfs -c"),
            "no image fault, so no image repair: {}",
            f.explanation
        );
    }

    #[test]
    fn unsafe_kernel_names_never_reach_a_command() {
        let out = InitramfsCheck.run_with(
            &summary(
                InitramfsState::Broken,
                vec![missing("6.8; rm -rf /", false, true)],
            ),
            DistroFamily::Debian,
        );
        let f = &out.findings[0];
        assert!(
            f.explanation.contains("update-initramfs -c -k VERSION"),
            "{}",
            f.explanation
        );
    }
}
