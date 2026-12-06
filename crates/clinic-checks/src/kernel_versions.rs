//! Kernel version shapes shared by the kernel and reboot checks.
//!
//! Each family writes the running kernel differently from its
//! package database, and comparing the two raw strings invents
//! differences that are not real: Debian appends a flavor
//! ("6.8.0-45-generic"), SUSE's rpm release carries a build number
//! that uname drops, and Alpine appends a release and flavor
//! ("6.12.9-0-lts"). The helpers here reduce both sides to the
//! shape that can be compared honestly.

/// Kernel flavor packages that carry a bootable kernel on SUSE.
/// Anything else named kernel-* is a companion of one of these, a
/// shared build package, or something the checks do not understand
/// and therefore never touch.
pub(crate) const SUSE_MAIN_PACKAGES: &[&str] = &[
    "kernel-default",
    "kernel-preempt",
    "kernel-rt",
    "kernel-azure",
    "kernel-vanilla",
    "kernel-longterm",
    "kernel-default-base",
];

/// Kernel flavors Alpine ships as linux-<flavor> packages. Older
/// flavors stay listed so a long-lived install is still read
/// correctly.
pub(crate) const ALPINE_FLAVORS: &[&str] = &[
    "lts", "virt", "stable", "edge", "rpi", "rpi2", "rpi4", "hardened", "vanilla",
];

/// "6.8.0-45-generic" -> "6.8.0-45". The flavor is the suffix after
/// the last dash when it starts with a letter; a numeric suffix is
/// part of the version and stays.
pub(crate) fn debian_base_version(version: &str) -> Option<String> {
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

/// The Debian version without its flavor: "6.8.0-45-generic" and
/// "6.8.0-45-lowlatency" share the base "6.8.0-45". Flavor names
/// must never decide which kernel is newer, so comparisons that
/// decide removals or reboot nags use the base.
pub(crate) fn debian_base(version: &str) -> String {
    debian_base_version(version).unwrap_or_else(|| version.to_string())
}

/// The running SUSE kernel without its flavor suffix: uname reports
/// "6.4.0-150600.23.7-default", the rpm version is the part before
/// the flavor. Only a trailing alphabetic segment is stripped.
pub(crate) fn suse_running_base(running: &str) -> String {
    match running.rsplit_once('-') {
        Some((base, flavor))
            if !flavor.is_empty() && flavor.chars().all(|c| c.is_ascii_alphabetic()) =>
        {
            base.to_string()
        }
        _ => running.to_string(),
    }
}

/// Whether an rpm VERSION-RELEASE is the kernel uname describes.
/// The rpm release carries a build number that uname drops:
/// rpm "5.14.21-150500.55.44.1" is uname "5.14.21-150500.55.44".
/// A trailing run of numeric dot segments counts as that build
/// number; anything else is a different kernel.
pub(crate) fn suse_version_matches(version: &str, base: &str) -> bool {
    if version == base {
        return true;
    }
    match version.strip_prefix(base) {
        Some(rest) => {
            rest.len() > 1
                && rest.starts_with('.')
                && rest[1..]
                    .split('.')
                    .all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()))
        }
        None => false,
    }
}

/// The SUSE flavor package of the running kernel, from the uname
/// flavor suffix ("6.4.0-150600.23.7-default" runs kernel-default).
/// None when the suffix names no known flavor package.
pub(crate) fn suse_running_flavor(running: &str) -> Option<&'static str> {
    if running.ends_with("-default-base") {
        return Some("kernel-default-base");
    }
    let flavor = running.rsplit('-').next()?;
    SUSE_MAIN_PACKAGES
        .iter()
        .find(|main| main.strip_prefix("kernel-") == Some(flavor))
        .copied()
}

/// The flavor of the running Alpine kernel: uname reports
/// "6.12.9-0-lts", the flavor is the trailing token.
pub(crate) fn alpine_running_flavor(running: &str) -> Option<&str> {
    let flavor = running.rsplit('-').next()?;
    if ALPINE_FLAVORS.contains(&flavor) {
        Some(flavor)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debian_base_strips_only_a_letter_flavor() {
        assert_eq!(
            debian_base_version("6.8.0-45-generic").as_deref(),
            Some("6.8.0-45")
        );
        assert_eq!(
            debian_base_version("6.1.0-18-amd64").as_deref(),
            Some("6.1.0-18")
        );
        // A numeric suffix is part of the version, not a flavor.
        assert_eq!(debian_base_version("6.8.0-45"), None);
        assert_eq!(debian_base("6.8.0-45-lowlatency"), "6.8.0-45");
        assert_eq!(debian_base("6.8.0-45"), "6.8.0-45");
    }

    #[test]
    fn suse_running_match_ignores_the_build_number() {
        // uname drops the rpm build number: rpm ...44.1 runs as ...44.
        assert!(suse_version_matches(
            "5.14.21-150500.55.44.1",
            "5.14.21-150500.55.44"
        ));
        assert!(suse_version_matches("6.12.4-1.1", "6.12.4-1"));
        assert!(suse_version_matches("6.12.4-1", "6.12.4-1"));
        assert!(!suse_version_matches("6.12.4-2.1", "6.12.4-1"));
        assert!(!suse_version_matches("6.12.4-1.1", "6.12.4-2"));
        // A longer release segment is a different kernel, not a
        // build number: ...23.70 is not ...23.7 plus a build.
        assert!(!suse_version_matches(
            "6.4.0-150600.23.70.1",
            "6.4.0-150600.23.7"
        ));
        assert_eq!(
            suse_running_base("6.4.0-150600.23.7-default"),
            "6.4.0-150600.23.7"
        );
        assert_eq!(suse_running_base("6.4.0-150600.23.7"), "6.4.0-150600.23.7");
    }

    #[test]
    fn suse_running_flavor_maps_the_uname_suffix() {
        assert_eq!(
            suse_running_flavor("6.4.0-150600.23.7-default"),
            Some("kernel-default")
        );
        assert_eq!(suse_running_flavor("6.12.4-1-rt"), Some("kernel-rt"));
        assert_eq!(
            suse_running_flavor("6.4.0-150600.23.7-default-base"),
            Some("kernel-default-base")
        );
        assert_eq!(suse_running_flavor("6.12.4-1-custom"), None);
        assert_eq!(suse_running_flavor("6.12.4"), None);
    }

    #[test]
    fn alpine_running_flavor_reads_the_trailing_token() {
        assert_eq!(alpine_running_flavor("6.12.9-0-lts"), Some("lts"));
        assert_eq!(alpine_running_flavor("6.12.9-0-virt"), Some("virt"));
        assert_eq!(alpine_running_flavor("6.12.9"), None);
    }
}
