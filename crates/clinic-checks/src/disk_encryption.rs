//! Disk encryption: can anyone who takes the drive
//! read what is on it?
//!
//! The security checks guard the running system: its
//! accounts, its files, its kernel switches, its boot
//! chain. None of them read the guard that matters
//! when the machine is off or gone. A login password
//! only guards a running system; take the drive out,
//! or boot from other media, and an unencrypted
//! filesystem mounts and reads like any folder, so a
//! laptop with its whole disk readable scored clean.
//!
//! clinic-core's disk_encryption module traces the
//! storage chain under the root and home filesystems
//! through sysfs and claims only what the chain
//! proves: encrypted when every branch passes through
//! a LUKS target before reaching a physical disk, not
//! encrypted when a branch provably ends at a physical
//! disk with no encryption layer in between. Virtual
//! disks, loop devices, unreadable markers, virtual
//! machines (whose host may encrypt below the guest),
//! and filesystems that encrypt outside the block
//! chain (ZFS) read as unknown and skip. Swap is
//! judged the same way, because a swap area on a
//! plain disk holds copies of memory that anyone with
//! the drive can read.
//!
//! Report only, on purpose. Encrypting a disk is a
//! deliberate act with a passphrase to choose and a
//! backup to make first, and the clinic does not
//! repartition or re-encrypt a drive on a finding's
//! say-so. The findings name the routes and the
//! honest limits.

use clinic_core::disk_encryption::{
    collect_disk_encryption, DiskEncryptionSummary, EncryptionVerdict, SwapEncryption,
};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct DiskEncryptionCheck;

impl Check for DiskEncryptionCheck {
    fn id(&self) -> &'static str {
        "disk-encryption"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let summary = collect_disk_encryption();
        decide(&summary)
    }
}

fn decide(summary: &DiskEncryptionSummary) -> CheckOutcome {
    let mut findings = Vec::new();
    if is_plain(summary.system) {
        findings.push(system_finding(summary.system));
    }
    if let Some(home) = summary.home {
        if is_plain(home) {
            findings.push(home_finding(home));
        }
    }
    if summary.swap == SwapEncryption::NotEncrypted {
        findings.push(swap_finding());
    }
    if !findings.is_empty() {
        return CheckOutcome::findings(findings);
    }
    if summary.system == EncryptionVerdict::Unknown {
        return CheckOutcome::skipped(summary.detail.clone());
    }
    CheckOutcome::clean()
}

fn is_plain(verdict: EncryptionVerdict) -> bool {
    matches!(
        verdict,
        EncryptionVerdict::NotEncrypted | EncryptionVerdict::PartiallyEncrypted
    )
}

/// The shared tail of the filesystem findings: what
/// disk encryption does and does not cover, and the
/// two mechanisms the storage-chain proof cannot see,
/// so no finding oversells the claim.
const HONEST_LIMITS: &str = "Disk encryption protects a powered-off machine and a removed drive: without the passphrase the blocks are noise. It does not protect an unlocked, running system, it does not stop malware, and a weak passphrase can be guessed offline, so use a long passphrase and store the recovery key somewhere offline. The small boot partition stays unencrypted by design, because the firmware has to read it; Secure Boot is the guard for that part. Two other mechanisms encrypt outside the storage chain this check traces, so it cannot see them: a self-encrypting drive encrypts inside its own firmware, and per-folder encryption (fscrypt) encrypts files rather than the disk. If you rely on one of those, or you keep this disk unencrypted deliberately, add \"disk-encryption\" to the ignored checks in the clinic config instead. The clinic does not encrypt a drive itself: choosing a passphrase and making a backup first are deliberate acts only the owner should take.";

fn system_finding(verdict: EncryptionVerdict) -> Finding {
    let (title, opening) = match verdict {
        EncryptionVerdict::PartiallyEncrypted => (
            "Part of the disk holding your system is not encrypted",
            "The storage chain under your root filesystem was traced device by device, and part of it ends at a physical disk with no encryption layer in between, while another part passes through one. Data striped or spread across that chain can land on the readable disk, so the system is only partly protected.",
        ),
        _ => (
            "The disk holding your system is not encrypted",
            "The storage chain under your root filesystem was traced device by device, and it ends at a physical disk with no encryption layer in between.",
        ),
    };
    Finding::new(
        "disk-encryption-system",
        "disk-encryption",
        Family::Hygiene,
        title.to_string(),
        format!(
            "{} That means the login password is the only thing guarding your files, and it only guards a running system: anyone who takes the drive out, or boots the machine from other media, can mount the filesystem and read everything on it, documents, browser sessions, and keys included, without ever signing in. Disk encryption (LUKS) closes that path by scrambling every block until a passphrase unlocks it at boot. The easiest route is the encryption option in the installer when the system is next installed. Encrypting the existing install is possible but is a job to plan: back up everything first, then either reinstall with encryption enabled, or convert in place with `cryptsetup reencrypt` from a live system, which rewrites the whole disk and must not lose power midway. A middle route is to encrypt only a separate data partition or the home filesystem and move the sensitive files there. {}",
            opening, HONEST_LIMITS
        ),
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        3.0,
        "The system disk has no encryption layer, so its files can be read off the drive".to_string(),
    ))
}

fn home_finding(verdict: EncryptionVerdict) -> Finding {
    let (title, opening) = match verdict {
        EncryptionVerdict::PartiallyEncrypted => (
            "Part of the disk holding your home folder is not encrypted",
            "Your home folder lives on its own filesystem, and part of its storage chain ends at a physical disk with no encryption layer in between, while another part passes through one.",
        ),
        _ => (
            "The disk holding your home folder is not encrypted",
            "Your home folder lives on its own filesystem, and its storage chain ends at a physical disk with no encryption layer in between.",
        ),
    };
    Finding::new(
        "disk-encryption-home",
        "disk-encryption",
        Family::Hygiene,
        title.to_string(),
        format!(
            "{} Home is where documents, photos, browser sessions, and keys live, and the login password only guards a running system: anyone who takes the drive out, or boots the machine from other media, can mount this filesystem and read all of it without signing in. The routes, from least to most disruptive: move the home folder onto an encrypted filesystem, encrypt this filesystem with LUKS (back up first; the conversion rewrites the disk and must not lose power midway), or switch home to an encrypted per-user setup such as systemd-homed or fscrypt. Encrypting at the next reinstall, with the installer's encryption option covering home as well, is the cleanest long-term shape. {}",
            opening, HONEST_LIMITS
        ),
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        3.0,
        "The home disk has no encryption layer, so personal files can be read off the drive".to_string(),
    ))
}

fn swap_finding() -> Finding {
    Finding::new(
        "disk-encryption-swap",
        "disk-encryption",
        Family::Hygiene,
        "Swap sits on an unencrypted disk".to_string(),
        "A swap area on this machine sits on a disk with no encryption layer under it. Swap holds copies of memory that the system pushed out of RAM, and memory holds the sensitive things: documents being edited, browser sessions, and keys. Anyone who takes the drive can read those copies off the swap area even when the filesystems themselves are encrypted, and hibernation writes a full memory image there. The fixes: put swap on an encrypted filesystem (a swap file on an encrypted root filesystem inherits its encryption), encrypt the swap partition with a random key generated at each boot (the standard crypttab route; note that a random key makes hibernation impossible, because the image cannot be read back), give the swap partition a persistent LUKS key when hibernation matters, or use zram swap, which lives in memory and clears at power off. The clinic does not change swap itself: reworking swap while the system runs on it is a deliberate act for the owner.".to_string(),
        Severity::Low,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        1.5,
        "Swap is unencrypted, so copies of memory can be read off the disk".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::disk_encryption::NOT_COLLECTED;

    fn summary(
        system: EncryptionVerdict,
        home: Option<EncryptionVerdict>,
        swap: SwapEncryption,
    ) -> DiskEncryptionSummary {
        DiskEncryptionSummary {
            state: system,
            system,
            home,
            swap,
            virtual_machine: false,
            container: false,
            detail: "detail".to_string(),
        }
    }

    fn findings(outcome: CheckOutcome) -> Vec<Finding> {
        assert!(outcome.skipped.is_none(), "skipped: {:?}", outcome.skipped);
        outcome.findings
    }

    #[test]
    fn encrypted_everything_is_clean() {
        let out = decide(&summary(
            EncryptionVerdict::Encrypted,
            None,
            SwapEncryption::Encrypted,
        ));
        assert!(out.skipped.is_none());
        assert!(out.findings.is_empty());
        // No swap at all is also clean.
        let out = decide(&summary(
            EncryptionVerdict::Encrypted,
            Some(EncryptionVerdict::Encrypted),
            SwapEncryption::NoSwap,
        ));
        assert!(out.findings.is_empty());
    }

    #[test]
    fn plain_system_scores_medium_hygiene_report_only() {
        let f = findings(decide(&summary(
            EncryptionVerdict::NotEncrypted,
            None,
            SwapEncryption::NoSwap,
        )));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "disk-encryption-system");
        assert_eq!(f[0].severity, Severity::Medium);
        assert!(f[0].fix.is_none(), "encrypting a disk is not automatable");
        let d = f[0].deduction.as_ref().expect("deduction");
        assert_eq!(d.category, ScoreCategory::Hygiene);
        assert_eq!(d.points, 3.0);
        assert!(f[0].explanation.contains("cryptsetup reencrypt"));
        assert!(f[0].explanation.contains("self-encrypting drive"));
        assert!(f[0].explanation.contains("fscrypt"));
    }

    #[test]
    fn partial_system_uses_the_partial_wording() {
        let f = findings(decide(&summary(
            EncryptionVerdict::PartiallyEncrypted,
            None,
            SwapEncryption::NoSwap,
        )));
        assert_eq!(f.len(), 1);
        assert!(f[0].title.contains("Part of the disk"));
    }

    #[test]
    fn plain_home_and_swap_score_beside_the_system() {
        let f = findings(decide(&summary(
            EncryptionVerdict::Encrypted,
            Some(EncryptionVerdict::NotEncrypted),
            SwapEncryption::NotEncrypted,
        )));
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].id, "disk-encryption-home");
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[1].id, "disk-encryption-swap");
        assert_eq!(f[1].severity, Severity::Low);
        let d = f[1].deduction.as_ref().expect("deduction");
        assert_eq!(d.points, 1.5);
        assert!(f[1].explanation.contains("hibernation"));
        assert!(f[1].explanation.contains("zram"));
    }

    #[test]
    fn unknown_system_skips_with_the_reason() {
        let mut s = summary(EncryptionVerdict::Unknown, None, SwapEncryption::Unknown);
        s.detail = "the system filesystem could not be judged: virtual disk".to_string();
        let out = decide(&s);
        let reason = out.skipped.expect("skipped");
        assert!(reason.contains("virtual disk"), "reason: {}", reason);
        assert!(out.findings.is_empty());

        let mut s = summary(EncryptionVerdict::Unknown, None, SwapEncryption::Unknown);
        s.detail = NOT_COLLECTED.to_string();
        assert!(decide(&s).skipped.is_some());
    }

    #[test]
    fn plain_swap_scores_even_when_the_system_is_unknown() {
        // Swap proof stands on its own chain, so a plain
        // swap area scores even when the root filesystem
        // could not be judged.
        let f = findings(decide(&summary(
            EncryptionVerdict::Unknown,
            None,
            SwapEncryption::NotEncrypted,
        )));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "disk-encryption-swap");
    }
}
