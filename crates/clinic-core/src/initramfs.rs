//! Early-boot images: will the next boot get past the
//! kernel?
//!
//! Most Linux machines boot in two stages. The boot
//! loader loads the kernel, and next to it an early-boot
//! image (the initramfs, also called initrd): a small
//! temporary system that loads the storage drivers,
//! unlocks encrypted disks, and mounts the real root
//! filesystem. The pair lives side by side in /boot,
//! one image per kernel: `vmlinuz-<version>` with
//! `initrd.img-<version>` on Debian-family systems,
//! `initramfs-<version>.img` on Fedora-family systems,
//! `initramfs-<flavor>.img` on Arch, `initrd-<version>`
//! on SUSE, `initramfs-<flavor>` on Alpine.
//!
//! The pair breaks quietly. A kernel update whose
//! image build failed (a full /boot, a builder error
//! scrolled past in the upgrade output), a cleanup that
//! removed the wrong file, or a copy that ran out of
//! space and left a truncated image: the machine keeps
//! running the old kernel and nothing complains. The
//! failure lands at the next reboot, when the loader
//! starts a kernel with no early-boot image, or an
//! empty one, and the boot stops before the root disk
//! is even found. On a machine with an encrypted root
//! disk there is no fallback path at all: the unlock
//! prompt lives in the missing image.
//!
//! The judge here is the /boot folder, read the way
//! the loader reads it, and only proven states score:
//!
//! - A kernel counts as missing its image only when
//!   the machine provably boots with one: another
//!   kernel in /boot has its image, an image file for
//!   this kernel exists but is empty or far too small
//!   to hold a system, or the image builder's
//!   configuration is present (initramfs-tools, dracut,
//!   or mkinitcpio). A machine with kernels and no
//!   images and no builder may boot without an image
//!   by design, with the drivers built into the
//!   kernel, so it reads as unknown, never as a fault
//!   and never as clean.
//! - Backup copies (`vmlinuz-<version>.old` and
//!   friends) and unified kernel images (a single
//!   `.efi` file carrying kernel and image together)
//!   are not judged: neither is expected to have a
//!   separate image beside it.
//! - No /boot folder, no kernel images in it (a boot
//!   partition that is not mounted, kernels kept on
//!   the EFI partition), and containers read as
//!   unknown with the reason named.
//!
//! The initramfs check scores the provable faults;
//! `clinic boot` carries the same summary next to the
//! boot timing, because the next reboot is where a
//! missing image lands.

use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;
use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The boot
/// report treats this exact text as "not collected".
pub const NOT_COLLECTED: &str = "Early-boot images were not collected for this report.";

/// Most faults listed in the summary; the rest are
/// counted in `hidden_faults`.
const MAX_FAULTS: usize = 10;

/// /boot entries read at most. A boot folder holds
/// dozens of files; a longer list has a bigger story.
const MAX_ENTRIES: usize = 512;

/// An early-boot image smaller than this cannot hold
/// the temporary system it is supposed to carry: real
/// images run to megabytes even on small systems, so
/// a file under this line is a truncated copy or a
/// failed build, not a working image.
const MIN_IMAGE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InitramfsState {
    /// Every judged kernel has an early-boot image
    /// beside it.
    Sound,
    /// A kernel that is neither running nor the newest
    /// is missing its image: the fallback boot is
    /// broken, the next ordinary reboot is not.
    Degraded,
    /// The running kernel, the newest kernel, or every
    /// kernel is missing its image: the next reboot
    /// can stop before the root disk is found.
    Broken,
    /// The pairing could not be judged.
    #[default]
    Unknown,
}

impl InitramfsState {
    pub fn label(&self) -> &'static str {
        match self {
            InitramfsState::Sound => "sound",
            InitramfsState::Degraded => "partly broken",
            InitramfsState::Broken => "broken",
            InitramfsState::Unknown => "could not be verified",
        }
    }
}

/// What kind of fault one entry names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InitramfsFaultKind {
    /// No early-boot image file exists for the kernel.
    MissingImage,
    /// The image file exists but holds nothing, or is
    /// a link to a file that does not exist.
    EmptyImage,
    /// The image file exists but is far too small to
    /// hold the temporary system: a truncated copy or
    /// a failed build.
    TruncatedImage,
    /// The kernel file itself is empty or a link to a
    /// file that does not exist.
    EmptyKernel,
}

/// One proven fault in the kernel and image pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitramfsFault {
    pub kind: InitramfsFaultKind,
    /// The kernel file in /boot, such as
    /// `vmlinuz-6.8.0-45-generic`.
    pub kernel_file: String,
    /// The version or flavor the kernel file names,
    /// such as `6.8.0-45-generic` or `linux-lts`.
    pub kernel: String,
    /// The image file the fault is about: the expected
    /// name when it is missing, the file found when it
    /// is empty or truncated. Null for an empty kernel.
    pub image_file: Option<String>,
    /// True when this is the kernel running right now.
    pub running: bool,
    /// True when this is the newest versioned kernel
    /// in /boot, the one the next reboot most likely
    /// starts.
    pub newest: bool,
    /// The fault in plain words.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitramfsSummary {
    pub state: InitramfsState,
    /// Kernel images judged in /boot.
    pub kernels_total: usize,
    /// Kernels with an early-boot image beside them.
    pub kernels_paired: usize,
    /// Proven faults, running and newest first, at
    /// most 10.
    pub faults: Vec<InitramfsFault>,
    /// Faults beyond the cap.
    pub hidden_faults: usize,
    pub container: bool,
    pub detail: String,
}

impl Default for InitramfsSummary {
    fn default() -> Self {
        InitramfsSummary {
            state: InitramfsState::Unknown,
            kernels_total: 0,
            kernels_paired: 0,
            faults: Vec::new(),
            hidden_faults: 0,
            container: false,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

impl InitramfsSummary {
    /// Total proven faults, listed plus hidden.
    pub fn fault_count(&self) -> usize {
        self.faults.len() + self.hidden_faults
    }

    fn unknown(detail: String) -> Self {
        InitramfsSummary {
            detail,
            ..InitramfsSummary::default()
        }
    }
}

/// Everything the classification needs, gathered from
/// the real system by `collect_initramfs` and passed
/// as fixtures by tests.
pub struct InitramfsInput<'a> {
    /// True when /boot exists and could be listed.
    pub boot_readable: bool,
    /// Every /boot entry: file name, and its size when
    /// it resolves to a regular file. None when the
    /// entry is a dangling link or not a regular file.
    pub entries: &'a [(String, Option<u64>)],
    /// True when an early-boot image builder's
    /// configuration is present (initramfs-tools,
    /// dracut, or mkinitcpio), so the machine is set
    /// up to build images for its kernels.
    pub builder_configured: bool,
    /// True when unified kernel images were found on
    /// an EFI partition: kernel and image in one file,
    /// so no separate pairing is expected.
    pub unified_images: bool,
    /// The running kernel release, as uname reports
    /// it, when it could be read.
    pub running_release: Option<&'a str>,
    pub container: bool,
}

/// Collect the early-boot image summary for the real
/// system.
pub fn collect_initramfs() -> InitramfsSummary {
    let container = in_container();
    let boot = Path::new("/boot");
    let mut entries: Vec<(String, Option<u64>)> = Vec::new();
    let mut boot_readable = false;
    if let Ok(read) = std::fs::read_dir(boot) {
        boot_readable = true;
        for entry in read.flatten().take(MAX_ENTRIES) {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let size = std::fs::metadata(entry.path())
                .ok()
                .filter(|m| m.is_file())
                .map(|m| m.len());
            entries.push((name, size));
        }
    }
    entries.sort();

    let builder_configured = [
        "/etc/initramfs-tools",
        "/etc/dracut.conf",
        "/etc/dracut.conf.d",
        "/etc/mkinitcpio.conf",
        "/etc/mkinitcpio.d",
    ]
    .iter()
    .any(|path| Path::new(path).exists());

    let unified_images = ["/boot/EFI/Linux", "/boot/efi/EFI/Linux", "/efi/EFI/Linux"]
        .iter()
        .any(|dir| {
            std::fs::read_dir(dir)
                .map(|read| {
                    read.flatten().any(|entry| {
                        entry
                            .file_name()
                            .to_str()
                            .is_some_and(|name| name.to_ascii_lowercase().ends_with(".efi"))
                    })
                })
                .unwrap_or(false)
        });

    let running = sys::read_capped(Path::new("/proc/sys/kernel/osrelease"), 256)
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty());

    evaluate(&InitramfsInput {
        boot_readable,
        entries: &entries,
        builder_configured,
        unified_images,
        running_release: running.as_deref(),
        container,
    })
}

/// The image file names a kernel can pair with, in
/// the order the families write them. The first name
/// is the one a missing-image fault names as expected
/// only when no sibling proves the local convention;
/// see `expected_name`.
fn image_candidates(kernel: &str) -> Vec<String> {
    vec![
        format!("initrd.img-{kernel}"),
        format!("initramfs-{kernel}.img"),
        format!("initrd-{kernel}"),
        format!("initramfs-{kernel}"),
        format!("initrd-{kernel}.img"),
    ]
}

/// Whether a /boot name is a kernel this module
/// judges, and the version or flavor it names.
/// Backup copies and unified images return None.
fn kernel_suffix(name: &str) -> Option<&str> {
    let suffix = name.strip_prefix("vmlinuz-")?;
    if suffix.is_empty()
        || suffix.ends_with(".old")
        || suffix.ends_with(".bak")
        || suffix.ends_with(".orig")
        || suffix.ends_with(".dpkg-old")
        || suffix.to_ascii_lowercase().ends_with(".efi")
    {
        return None;
    }
    Some(suffix)
}

/// Whether the kernel suffix names the running
/// kernel. Families write the pair differently:
/// Debian and Fedora suffixes equal the release, SUSE
/// adds the flavor after it, Alpine and Arch name
/// only the flavor.
fn is_running(suffix: &str, running: Option<&str>) -> bool {
    let Some(running) = running else {
        return false;
    };
    if suffix == running {
        return true;
    }
    if suffix
        .strip_prefix(running)
        .is_some_and(|rest| rest.starts_with('-'))
    {
        return true;
    }
    // Flavor-only names (vmlinuz-lts): the release
    // ends with the flavor on Alpine. A flavor with a
    // dash of its own (linux-lts) is judged by its
    // last token the same way.
    let flavor = suffix.rsplit('-').next().unwrap_or(suffix);
    suffix
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
        && running
            .rsplit('-')
            .next()
            .is_some_and(|last| last == flavor)
}

/// Classify the pairing from gathered evidence. Pure,
/// so tests pass fixtures.
pub fn evaluate(input: &InitramfsInput) -> InitramfsSummary {
    if input.container {
        return InitramfsSummary {
            container: true,
            ..InitramfsSummary::unknown(
                "running in a container; the host machine owns the boot files".to_string(),
            )
        };
    }
    if !input.boot_readable {
        return InitramfsSummary::unknown(
            "the /boot folder could not be listed, so the kernel and early-boot image pairing cannot be judged"
                .to_string(),
        );
    }

    let sizes: HashMap<&str, Option<u64>> = input
        .entries
        .iter()
        .map(|(name, size)| (name.as_str(), *size))
        .collect();

    let mut kernels: Vec<(&str, &str, Option<u64>)> = Vec::new();
    for (name, size) in input.entries {
        if let Some(suffix) = kernel_suffix(name) {
            kernels.push((name.as_str(), suffix, *size));
        }
    }
    if kernels.is_empty() {
        let detail = if input.unified_images {
            "this machine boots unified kernel images, which carry the early-boot image inside the same file, so there is no separate pairing to judge"
        } else {
            "no kernel images found in /boot, so the pairing cannot be judged (a separate boot partition may not be mounted, or the loader keeps kernels elsewhere)"
        };
        return InitramfsSummary::unknown(detail.to_string());
    }

    // The newest versioned kernel: flavor names carry
    // no version to compare, so they never claim it.
    let newest: Option<&str> = kernels
        .iter()
        .map(|(_, suffix, _)| *suffix)
        .filter(|suffix| suffix.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .max_by(|a, b| sys::version_cmp(a, b));

    // First pass: what image, if any, sits beside
    // each kernel, and does the machine provably boot
    // with images at all?
    struct Judged<'a> {
        file: &'a str,
        suffix: &'a str,
        kernel_size: Option<u64>,
        image: Option<(String, Option<u64>)>,
    }
    let mut judged: Vec<Judged> = Vec::new();
    let mut paired = 0usize;
    let mut image_file_seen = false;
    for (file, suffix, kernel_size) in &kernels {
        let mut image: Option<(String, Option<u64>)> = None;
        for candidate in image_candidates(suffix) {
            if let Some(size) = sizes.get(candidate.as_str()) {
                image_file_seen = true;
                // A working image settles the pairing;
                // keep looking past an empty candidate
                // in case another convention's file is
                // the real one.
                let working = size.is_some_and(|bytes| bytes >= MIN_IMAGE_BYTES);
                if working {
                    image = Some((candidate, *size));
                    break;
                }
                if image.is_none() {
                    image = Some((candidate, *size));
                }
            }
        }
        if image
            .as_ref()
            .is_some_and(|(_, size)| size.is_some_and(|bytes| bytes >= MIN_IMAGE_BYTES))
        {
            paired += 1;
        }
        judged.push(Judged {
            file,
            suffix,
            kernel_size: *kernel_size,
            image,
        });
    }

    let uses_images = paired > 0 || image_file_seen || input.builder_configured;

    // The naming convention a sibling proves, so a
    // missing-image fault names the file this machine
    // would actually build.
    let proven_pattern: Option<fn(&str) -> String> = judged.iter().find_map(|j| {
        let (name, _) = j.image.as_ref()?;
        if name.starts_with("initrd.img-") {
            Some((|k: &str| format!("initrd.img-{k}")) as fn(&str) -> String)
        } else if name.starts_with("initramfs-") && name.ends_with(".img") {
            Some((|k: &str| format!("initramfs-{k}.img")) as fn(&str) -> String)
        } else if name.starts_with("initrd-") && name.ends_with(".img") {
            Some((|k: &str| format!("initrd-{k}.img")) as fn(&str) -> String)
        } else if name.starts_with("initramfs-") {
            Some((|k: &str| format!("initramfs-{k}")) as fn(&str) -> String)
        } else if name.starts_with("initrd-") {
            Some((|k: &str| format!("initrd-{k}")) as fn(&str) -> String)
        } else {
            None
        }
    });

    let mut faults: Vec<InitramfsFault> = Vec::new();
    for j in &judged {
        let running = is_running(j.suffix, input.running_release);
        let is_newest = newest == Some(j.suffix);
        let kernel = sys::sanitize_display(j.suffix);
        let kernel_file = sys::sanitize_display(j.file);
        let mut push = |kind, image_file: Option<String>, detail: String| {
            faults.push(InitramfsFault {
                kind,
                kernel_file: kernel_file.clone(),
                kernel: kernel.clone(),
                image_file,
                running,
                newest: is_newest,
                detail,
            });
        };

        if j.kernel_size.is_none() || j.kernel_size == Some(0) {
            push(
                InitramfsFaultKind::EmptyKernel,
                None,
                format!(
                    "The kernel file {} is empty, so a boot entry starting it has no kernel to load.",
                    kernel_file
                ),
            );
            continue;
        }

        match &j.image {
            Some((_, Some(bytes))) if *bytes >= MIN_IMAGE_BYTES => {}
            Some((name, size)) => {
                let name = sys::sanitize_display(name);
                match size {
                    Some(bytes) if *bytes > 0 => push(
                        InitramfsFaultKind::TruncatedImage,
                        Some(name.clone()),
                        format!(
                            "The early-boot image {} beside kernel {} is only {}, far too small to hold the temporary system that mounts the root disk: a truncated copy or a failed build.",
                            name,
                            kernel,
                            sys::human_bytes(*bytes)
                        ),
                    ),
                    _ => push(
                        InitramfsFaultKind::EmptyImage,
                        Some(name.clone()),
                        format!(
                            "The early-boot image {} beside kernel {} is empty, so that kernel has nothing to mount the root disk with.",
                            name, kernel
                        ),
                    ),
                }
            }
            None => {
                if uses_images {
                    let expected = match proven_pattern {
                        Some(pattern) => pattern(j.suffix),
                        None => image_candidates(j.suffix).remove(0),
                    };
                    push(
                        InitramfsFaultKind::MissingImage,
                        Some(sys::sanitize_display(&expected)),
                        format!(
                            "Kernel {} has no early-boot image beside it in /boot ({} is missing), so a boot starting it can stop before the root disk is found.",
                            kernel,
                            sys::sanitize_display(&expected)
                        ),
                    );
                }
            }
        }
    }

    let kernels_total = kernels.len();
    if faults.is_empty() {
        if !uses_images {
            return InitramfsSummary {
                kernels_total,
                ..InitramfsSummary::unknown(
                    "no early-boot images in /boot and no image builder configured, so this machine may boot without one by design and the pairing is not judged"
                        .to_string(),
                )
            };
        }
        return InitramfsSummary {
            state: InitramfsState::Sound,
            kernels_total,
            kernels_paired: paired,
            faults: Vec::new(),
            hidden_faults: 0,
            container: false,
            detail: format!(
                "every kernel in /boot ({}) has its early-boot image beside it",
                kernels_total
            ),
        };
    }

    // Running first, then newest, then newest version
    // first, so the fault that lands at the next
    // reboot leads the list.
    faults.sort_by(|a, b| {
        b.running
            .cmp(&a.running)
            .then(b.newest.cmp(&a.newest))
            .then(sys::version_cmp(&b.kernel, &a.kernel))
            .then(a.kernel_file.cmp(&b.kernel_file))
    });

    let critical = faults.iter().any(|f| f.running || f.newest) || faults.len() >= kernels_total;
    let state = if critical {
        InitramfsState::Broken
    } else {
        InitramfsState::Degraded
    };
    let detail = match state {
        InitramfsState::Broken => format!(
            "{} of {} kernel(s) in /boot cannot boot as they stand, including the one the next reboot most likely starts",
            faults.len(),
            kernels_total
        ),
        _ => format!(
            "{} older kernel(s) in /boot cannot boot as they stand, so the fallback boot is broken",
            faults.len()
        ),
    };
    let hidden_faults = faults.len().saturating_sub(MAX_FAULTS);
    faults.truncate(MAX_FAULTS);
    InitramfsSummary {
        state,
        kernels_total,
        kernels_paired: paired,
        faults,
        hidden_faults,
        container: false,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input<'a>(
        entries: &'a [(String, Option<u64>)],
        builder: bool,
        running: Option<&'a str>,
    ) -> InitramfsInput<'a> {
        InitramfsInput {
            boot_readable: true,
            entries,
            builder_configured: builder,
            unified_images: false,
            running_release: running,
            container: false,
        }
    }

    fn entries(pairs: &[(&str, Option<u64>)]) -> Vec<(String, Option<u64>)> {
        pairs
            .iter()
            .map(|(name, size)| (name.to_string(), *size))
            .collect()
    }

    const KERNEL: Option<u64> = Some(12 * 1024 * 1024);
    const IMAGE: Option<u64> = Some(90 * 1024 * 1024);

    #[test]
    fn debian_pair_is_sound() {
        let e = entries(&[
            ("vmlinuz-6.8.0-45-generic", KERNEL),
            ("initrd.img-6.8.0-45-generic", IMAGE),
            ("vmlinuz-6.8.0-41-generic", KERNEL),
            ("initrd.img-6.8.0-41-generic", IMAGE),
        ]);
        let s = evaluate(&input(&e, true, Some("6.8.0-45-generic")));
        assert_eq!(s.state, InitramfsState::Sound);
        assert_eq!(s.kernels_total, 2);
        assert_eq!(s.kernels_paired, 2);
    }

    #[test]
    fn newest_kernel_missing_image_is_broken() {
        let e = entries(&[
            ("vmlinuz-6.8.0-45-generic", KERNEL),
            ("vmlinuz-6.8.0-41-generic", KERNEL),
            ("initrd.img-6.8.0-41-generic", IMAGE),
        ]);
        let s = evaluate(&input(&e, false, Some("6.8.0-41-generic")));
        assert_eq!(s.state, InitramfsState::Broken);
        assert_eq!(s.fault_count(), 1);
        let f = &s.faults[0];
        assert_eq!(f.kind, InitramfsFaultKind::MissingImage);
        assert_eq!(f.kernel, "6.8.0-45-generic");
        assert_eq!(f.image_file.as_deref(), Some("initrd.img-6.8.0-45-generic"));
        assert!(f.newest);
        assert!(!f.running);
    }

    #[test]
    fn older_kernel_missing_image_is_degraded() {
        let e = entries(&[
            ("vmlinuz-6.8.0-45-generic", KERNEL),
            ("initrd.img-6.8.0-45-generic", IMAGE),
            ("vmlinuz-6.8.0-41-generic", KERNEL),
        ]);
        let s = evaluate(&input(&e, false, Some("6.8.0-45-generic")));
        assert_eq!(s.state, InitramfsState::Degraded);
        assert_eq!(s.faults[0].kernel, "6.8.0-41-generic");
    }

    #[test]
    fn running_kernel_missing_image_is_broken_even_when_older() {
        let e = entries(&[
            ("vmlinuz-6.8.0-45-generic", KERNEL),
            ("initrd.img-6.8.0-45-generic", IMAGE),
            ("vmlinuz-6.8.0-41-generic", KERNEL),
        ]);
        let s = evaluate(&input(&e, false, Some("6.8.0-41-generic")));
        assert_eq!(s.state, InitramfsState::Broken);
        assert!(s.faults[0].running);
    }

    #[test]
    fn no_images_and_no_builder_is_unknown_not_a_fault() {
        let e = entries(&[("vmlinuz-6.12.1-custom", KERNEL)]);
        let s = evaluate(&input(&e, false, Some("6.12.1-custom")));
        assert_eq!(s.state, InitramfsState::Unknown);
        assert_eq!(s.fault_count(), 0);
        assert_eq!(s.kernels_total, 1);
    }

    #[test]
    fn builder_configured_proves_the_missing_image() {
        let e = entries(&[("vmlinuz-6.8.0-45-generic", KERNEL)]);
        let s = evaluate(&input(&e, true, Some("6.8.0-45-generic")));
        assert_eq!(s.state, InitramfsState::Broken);
        assert_eq!(s.faults[0].kind, InitramfsFaultKind::MissingImage);
    }

    #[test]
    fn empty_and_truncated_images_fault_without_other_proof() {
        let e = entries(&[
            ("vmlinuz-6.8.0-45-generic", KERNEL),
            ("initrd.img-6.8.0-45-generic", Some(0)),
        ]);
        let s = evaluate(&input(&e, false, None));
        assert_eq!(s.state, InitramfsState::Broken);
        assert_eq!(s.faults[0].kind, InitramfsFaultKind::EmptyImage);

        let e = entries(&[
            ("vmlinuz-6.8.0-45-generic", KERNEL),
            ("initrd.img-6.8.0-45-generic", Some(4096)),
        ]);
        let s = evaluate(&input(&e, false, None));
        assert_eq!(s.faults[0].kind, InitramfsFaultKind::TruncatedImage);
    }

    #[test]
    fn dangling_image_link_is_empty() {
        let e = entries(&[("vmlinuz-linux", KERNEL), ("initramfs-linux.img", None)]);
        let s = evaluate(&input(&e, false, None));
        assert_eq!(s.faults[0].kind, InitramfsFaultKind::EmptyImage);
        assert_eq!(s.state, InitramfsState::Broken);
    }

    #[test]
    fn family_conventions_all_pair() {
        // Fedora, SUSE, Alpine, Arch.
        for (kernel, image) in [
            (
                "vmlinuz-6.10.9-200.fc40.x86_64",
                "initramfs-6.10.9-200.fc40.x86_64.img",
            ),
            (
                "vmlinuz-5.14.21-150500.55.44-default",
                "initrd-5.14.21-150500.55.44-default",
            ),
            ("vmlinuz-lts", "initramfs-lts"),
            ("vmlinuz-linux-zen", "initramfs-linux-zen.img"),
        ] {
            let e = entries(&[(kernel, KERNEL), (image, IMAGE)]);
            let s = evaluate(&input(&e, false, None));
            assert_eq!(s.state, InitramfsState::Sound, "{kernel}");
        }
    }

    #[test]
    fn missing_image_names_the_proven_convention() {
        let e = entries(&[
            ("vmlinuz-6.10.9-200.fc40.x86_64", KERNEL),
            ("vmlinuz-6.9.4-200.fc40.x86_64", KERNEL),
            ("initramfs-6.9.4-200.fc40.x86_64.img", IMAGE),
        ]);
        let s = evaluate(&input(&e, false, None));
        assert_eq!(
            s.faults[0].image_file.as_deref(),
            Some("initramfs-6.10.9-200.fc40.x86_64.img")
        );
    }

    #[test]
    fn empty_kernel_faults_even_without_image_proof() {
        let e = entries(&[("vmlinuz-6.8.0-45-generic", Some(0))]);
        let s = evaluate(&input(&e, false, None));
        assert_eq!(s.state, InitramfsState::Broken);
        assert_eq!(s.faults[0].kind, InitramfsFaultKind::EmptyKernel);
        assert_eq!(s.faults[0].image_file, None);
    }

    #[test]
    fn backups_and_unified_images_are_not_judged() {
        let e = entries(&[
            ("vmlinuz-6.8.0-45-generic.old", KERNEL),
            ("vmlinuz-6.8.0-45-generic.efi", KERNEL),
        ]);
        let mut inp = input(&e, true, None);
        inp.unified_images = true;
        let s = evaluate(&inp);
        assert_eq!(s.state, InitramfsState::Unknown);
        assert!(s.detail.contains("unified"));
    }

    #[test]
    fn no_kernels_and_unreadable_boot_are_unknown() {
        let e = entries(&[("grub", None), ("config-6.8.0-45-generic", Some(1000))]);
        let s = evaluate(&input(&e, true, None));
        assert_eq!(s.state, InitramfsState::Unknown);
        assert!(s.detail.contains("no kernel images"));

        let mut inp = input(&e, true, None);
        inp.boot_readable = false;
        let s = evaluate(&inp);
        assert_eq!(s.state, InitramfsState::Unknown);
        assert!(s.detail.contains("could not be listed"));
    }

    #[test]
    fn container_is_unknown() {
        let e = entries(&[("vmlinuz-6.8.0-45-generic", KERNEL)]);
        let mut inp = input(&e, true, None);
        inp.container = true;
        let s = evaluate(&inp);
        assert_eq!(s.state, InitramfsState::Unknown);
        assert!(s.container);
    }

    #[test]
    fn arch_fallback_image_does_not_replace_the_main_one() {
        // initramfs-linux-fallback.img pairs with a
        // vmlinuz-linux-fallback that does not exist;
        // it must not count as the image for
        // vmlinuz-linux.
        let e = entries(&[
            ("vmlinuz-linux", KERNEL),
            ("initramfs-linux-fallback.img", IMAGE),
        ]);
        let s = evaluate(&input(&e, true, None));
        assert_eq!(s.state, InitramfsState::Broken);
        assert_eq!(s.faults[0].kind, InitramfsFaultKind::MissingImage);
    }

    #[test]
    fn running_match_covers_suse_and_alpine_shapes() {
        assert!(is_running(
            "5.14.21-150500.55.44-default",
            Some("5.14.21-150500.55.44-default")
        ));
        assert!(is_running("lts", Some("6.12.9-0-lts")));
        assert!(!is_running("linux", Some("6.10.3-arch1-1")));
        assert!(!is_running("6.8.0-41-generic", Some("6.8.0-45-generic")));
    }

    #[test]
    fn faults_cap_with_a_hidden_count() {
        let mut e = Vec::new();
        for n in 1..=13 {
            e.push((format!("vmlinuz-6.8.0-{n}-generic"), KERNEL));
        }
        let s = evaluate(&input(&e, true, None));
        assert_eq!(s.faults.len(), MAX_FAULTS);
        assert_eq!(s.hidden_faults, 3);
        assert_eq!(s.fault_count(), 13);
        // Newest leads.
        assert_eq!(s.faults[0].kernel, "6.8.0-13-generic");
    }

    #[test]
    fn hostile_names_are_sanitized() {
        let e = entries(&[("vmlinuz-6.8\u{1b}[31mred", KERNEL)]);
        let s = evaluate(&input(&e, true, None));
        assert!(!s.faults[0].kernel.contains('\u{1b}'));
        assert!(!s.faults[0].detail.contains('\u{1b}'));
    }
}
