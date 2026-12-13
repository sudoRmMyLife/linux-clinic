//! Encrypted drives set to unlock at boot: will the
//! next boot find them, and the keys that open them?
//!
//! The fstab check judges the mounts the boot
//! promises; this check judges the unlock step that
//! runs before them. /etc/crypttab lists the
//! encrypted devices the machine unlocks while
//! booting, and it goes stale quietly: a drive is
//! replaced and its UUID changes, a key file is
//! deleted, a detached header moves. The machine
//! runs fine until the next boot, when the unlock
//! waits for a device that will never appear, stops
//! at a passphrase prompt for a drive that was meant
//! to open itself, or fails outright. clinic-core's
//! crypttab module reads the list and judges every
//! line against the devices and files that exist;
//! this check scores the provable faults in the Boot
//! category, because the next boot is where they
//! land.
//!
//! The same module judges a key file that exists by
//! its permission bits. A key file any local account
//! can read defeats the encryption for anyone with a
//! shell: the copy opens the drive from anywhere.
//! Only provable exposure scores at full weight,
//! mirroring swap-perms and credential-perms: others
//! or the file's group hold read or write, every
//! folder above the file lets that class through,
//! and a group that provably has no other members
//! does not count as exposure at all. A loose mode a
//! private folder currently shields scores Low,
//! because tightening it keeps the key private if
//! the folder permissions ever change. Loose-key
//! faults score in Hygiene rather than Boot: the
//! boot still unlocks, it is the key that is
//! exposed. Only the key file is judged this way; a
//! detached header is not a secret and an unlock
//! script has to be executable to run.
//!
//! The list itself stays report only, on purpose.
//! The repairs are one-line edits to /etc/crypttab
//! or restoring a key file, and a wrong edit there
//! can leave a drive locked at boot. The clinic
//! names the exact line, the exact values to look
//! up, and the test commands, and leaves the edit
//! to the human who owns the boot. The one
//! automatic fix is tightening a loose key file:
//! removing the group and other permission bits
//! changes nothing about the key, so the next boot
//! unlocks exactly as before, and the undo restores
//! the old mode. The executor refuses a sudo chmod
//! that would add permission bits, and protected
//! paths are listed with the manual command
//! instead. Key file contents are never read.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use clinic_core::crypttab::{
    collect_crypttab, CrypttabFault, CrypttabFaultKind, CrypttabKeyExposure, CrypttabState,
    CrypttabSummary,
};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Safety,
    ScoreCategory, Severity,
};

pub struct CrypttabCheck;

impl Check for CrypttabCheck {
    fn id(&self) -> &'static str {
        "crypttab"
    }

    fn family(&self) -> Family {
        Family::Boot
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        self.run_with(ctx, &collect_crypttab())
    }
}

impl CrypttabCheck {
    fn run_with(&self, ctx: &CheckContext, summary: &CrypttabSummary) -> CheckOutcome {
        match summary.state {
            CrypttabState::Unknown => CheckOutcome::skipped(summary.detail.clone()),
            CrypttabState::Healthy if summary.entries_total == 0 => {
                CheckOutcome::skipped(summary.detail.clone())
            }
            CrypttabState::Healthy => CheckOutcome::clean(),
            CrypttabState::Degraded | CrypttabState::Broken => {
                let count = summary.fault_count();
                let kinds = |kind: CrypttabFaultKind| summary.faults.iter().any(|f| f.kind == kind);
                let boot_risk = kinds(CrypttabFaultKind::MissingDevice)
                    || kinds(CrypttabFaultKind::MissingKeyFile)
                    || kinds(CrypttabFaultKind::MissingHeader)
                    || kinds(CrypttabFaultKind::MissingScript);
                let line_fault = kinds(CrypttabFaultKind::DuplicateTarget)
                    || kinds(CrypttabFaultKind::UnreadableLine);
                let loose: Vec<&CrypttabFault> = summary
                    .faults
                    .iter()
                    .filter(|f| f.kind == CrypttabFaultKind::LooseKeyFile)
                    .collect();
                let everyone = loose
                    .iter()
                    .any(|f| f.exposure == Some(CrypttabKeyExposure::Everyone));
                let group = loose
                    .iter()
                    .any(|f| matches!(f.exposure, Some(CrypttabKeyExposure::Group) | None));
                // Severity and points follow the worst
                // class present, growing per extra fault
                // and capped the way that class caps on
                // its own: a boot that stalls and a key
                // everyone can read are High, a duplicate
                // line and a group-readable key Medium, a
                // shielded loose key Low at a flat point,
                // mirroring swap-perms and
                // credential-perms.
                let (severity, points) = if boot_risk || everyone {
                    let cap = if boot_risk { 6.5 } else { 6.0 };
                    (
                        Severity::High,
                        (4.0 + 0.5 * (count.saturating_sub(1) as f32)).min(cap),
                    )
                } else if line_fault || group {
                    let cap = if group { 5.0 } else { 4.5 };
                    (
                        Severity::Medium,
                        (2.5 + 0.5 * (count.saturating_sub(1) as f32)).min(cap),
                    )
                } else {
                    (Severity::Low, 1.0)
                };
                // A loose key alone is a hygiene fault,
                // not a boot fault: the boot still
                // unlocks, it is the key that is exposed.
                let category = if boot_risk || line_fault {
                    ScoreCategory::Boot
                } else {
                    ScoreCategory::Hygiene
                };
                let title = if boot_risk || line_fault {
                    format!(
                        "Encrypted drives that will not unlock as written: {} crypttab {}",
                        count,
                        if count == 1 { "fault" } else { "faults" }
                    )
                } else if everyone || group {
                    format!("{} encryption key file(s) exposed to other accounts", count)
                } else {
                    format!("{} encryption key file(s) with loose permissions", count)
                };
                let mut lines: Vec<String> = summary
                    .faults
                    .iter()
                    .map(|f| format!("Line {}: {}", f.line, f.detail))
                    .collect();
                if summary.hidden_faults > 0 {
                    lines.push(format!(
                        "...and {} more in the same state.",
                        summary.hidden_faults
                    ));
                }
                let mut explanation = format!(
                    "{}\n{}\n\
                     Repair routes, by kind: for a missing device, compare the line against reality with `lsblk -f`, which lists every drive with its current UUID and label, and with `sudo cryptsetup luksUUID <device>` for the LUKS identifier itself: either correct the identifier on the line, or, if the drive is removable and often absent, add `nofail` (or `noauto`, to unlock it only by hand) to the line's options so the boot no longer waits for it. For a missing key file, restore the file from wherever it was backed up, or point the line at its new path; if the passphrase prompt is acceptable after all, set the key field to `none` so the prompt is the plan instead of the surprise. A key file that is gone for good cannot be recreated from the drive: the passphrase, or another enrolled key, is what opens it then. For a missing detached header, restore the header file from its backup and point `header=` at it: without the header, no passphrase opens the drive. For a missing script, restore the script or point the option at its new path. For a duplicate target name, keep the line naming the drive that should get that name and delete the other. For an unreadable line, open /etc/crypttab at that line and give it the shape target, device, key file, options. After editing, `sudo cryptdisks_start <target>` on Debian-family systems, or `sudo systemctl start systemd-cryptsetup@<target>.service` where systemd manages the unlock, tests one line without rebooting, and `sudo cryptsetup open --test-passphrase <device>` proves a passphrase or key file still opens the drive without changing anything.",
                    summary.detail,
                    lines.join("\n")
                );
                if !loose.is_empty() {
                    explanation.push_str(
                        " For a loose key file, tighten it so only its owner can read or change it: `sudo chmod 600 <key file>` for the usual root-owned key, with the exact command for each file in the fix below or the manual list after it. Tightening does not change the key, so the next boot unlocks exactly as before. If the file was readable by other accounts on a shared machine, tightening cannot uncopy a key that was already copied: enroll a fresh key file with `sudo cryptsetup luksAddKey <device> <new key file>`, point the line at it, prove it with `sudo cryptsetup open --test-passphrase --key-file <new key file> <device>`, and only then remove the old key slot with `sudo cryptsetup luksRemoveKey <device> <old key file>`.",
                    );
                }
                explanation.push_str(
                    "\nThese lines run at every boot before the filesystems on the drives can mount, so each fault above is a boot that stalls, prompts, or fails, or a key another account can reach, however long the file has sat there looking right. The list itself is report only: the clinic does not edit /etc/crypttab itself, because a wrong edit there can leave a drive locked at boot, so it names each fault and the exact route and changes nothing there.",
                );
                if !loose.is_empty() {
                    explanation.push_str(
                        " The only automatic fix offered here tightens a loose key file's permissions, removing the group and other bits and adding none, and its undo restores the old mode.",
                    );
                }
                explanation.push_str(
                    " Run the repair above, then run the checkup again to confirm every listed drive and key path exists and every key file is private.",
                );

                // The tightening fix, one step per loose
                // key file. The same file named on two
                // lines is tightened once.
                let home_uid = std::fs::metadata(&ctx.home).map(|m| m.uid()).ok();
                let mut steps: Vec<FixStep> = Vec::new();
                let mut manual: Vec<String> = Vec::new();
                let mut seen: Vec<PathBuf> = Vec::new();
                for fault in &loose {
                    let Some(subject) = &fault.subject else {
                        continue;
                    };
                    let named = PathBuf::from(subject);
                    match tighten_route(ctx, &named, home_uid) {
                        TightenRoute::Step(step) => {
                            if let FixStep::Chmod { path, .. } = &step {
                                if seen.contains(path) {
                                    continue;
                                }
                                seen.push(path.clone());
                            }
                            steps.push(step);
                        }
                        TightenRoute::Manual(command) => {
                            if !manual.contains(&command) {
                                manual.push(command);
                            }
                        }
                        TightenRoute::AlreadyTight => {}
                    }
                }
                if !manual.is_empty() {
                    explanation.push_str(&format!(
                        "\nThe automatic fix leaves these out, so run these yourself when ready:\n{}",
                        manual.join("\n")
                    ));
                }

                let reason = if boot_risk || line_fault {
                    if count == 1 {
                        "1 encrypted drive that will not unlock as written".to_string()
                    } else {
                        format!("{} encrypted-drive unlock faults in /etc/crypttab", count)
                    }
                } else if everyone || group {
                    format!(
                        "{} encryption key file(s) exposed to other local accounts",
                        count
                    )
                } else {
                    format!("{} encryption key file(s) with loose permissions", count)
                };
                let mut finding = Finding::new(
                    "crypttab",
                    self.id(),
                    Family::Boot,
                    title,
                    explanation,
                    severity,
                )
                .with_deduction(Deduction::new(category, points, reason));
                if !steps.is_empty() {
                    finding = finding.with_fix(FixPlan::new(
                        "Tighten encryption key file permissions",
                        Safety::Safe,
                        steps,
                    ));
                }
                CheckOutcome::findings(vec![finding])
            }
        }
    }
}

enum TightenRoute {
    Step(FixStep),
    Manual(String),
    /// The file is already tight by the time the fix
    /// is built, so there is nothing to do.
    AlreadyTight,
}

/// How one loose key file may be tightened: a chmod
/// step the executor will accept, or the exact manual
/// command with the reason it is left out. The file
/// is examined again here, at its canonical target
/// when the named path is a symlink, and the new
/// mode only ever removes the group and other bits:
/// the owner bits stay as they are, so a read-only
/// key file tightens to 400 rather than gaining a
/// write bit to reach 600. A plain chmod is offered
/// only for a file inside the home directory owned
/// by the home owner, because the executor refuses a
/// plain chmod anywhere else; every other file goes
/// through sudo. Protected paths are manual, with
/// the same overlap test swap-perms uses.
fn tighten_route(ctx: &CheckContext, named: &Path, home_uid: Option<u32>) -> TightenRoute {
    let manual = |sudo: bool, mode: u32, path: &Path, reason: &str| {
        TightenRoute::Manual(format!(
            "{}chmod {:o} {} ({})",
            if sudo { "sudo " } else { "" },
            mode,
            path.display(),
            reason
        ))
    };
    let Ok(path) = std::fs::canonicalize(named) else {
        return manual(
            true,
            0o600,
            named,
            "the file could not be examined again here",
        );
    };
    let Ok(meta) = std::fs::metadata(&path) else {
        return manual(
            true,
            0o600,
            named,
            "the file could not be examined again here",
        );
    };
    if !meta.is_file() {
        return manual(true, 0o600, &path, "not a regular file");
    }
    let mode = meta.permissions().mode();
    let perm = mode & 0o777;
    if perm & 0o077 == 0 {
        return TightenRoute::AlreadyTight;
    }
    let want = (mode & 0o7000) | (perm & 0o700);
    let resolved = resolved_location(&path);
    let in_home = resolved.starts_with(resolved_location(&ctx.home));
    let sudo = !(in_home && home_uid == Some(meta.uid()));
    let protected = ctx.config.protected_paths.iter().any(|p| {
        let prot = resolved_location(p);
        resolved == prot || resolved.starts_with(&prot) || prot.starts_with(&resolved)
    });
    if protected {
        return manual(sudo, want, &path, "protected by your config");
    }
    if !path.is_absolute() {
        return manual(
            sudo,
            want,
            &path,
            "not an absolute path, so the automatic fix leaves it out",
        );
    }
    TightenRoute::Step(FixStep::Chmod {
        path: path.clone(),
        mode: want,
        sudo,
        description: format!(
            "{}chmod {:o} {}",
            if sudo { "sudo " } else { "" },
            want,
            path.display()
        ),
    })
}

/// The path with symlinks resolved, mirroring the
/// executor: a symlink itself resolves to its parent
/// plus its name, an existing path canonicalizes,
/// and a missing path resolves its nearest existing
/// ancestor plus the remainder.
fn resolved_location(path: &Path) -> PathBuf {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
                let base = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
                return base.join(name);
            }
        }
    }
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    let mut ancestor = path;
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match ancestor.parent() {
            Some(parent) => {
                if let Some(name) = ancestor.file_name() {
                    rest.push(name.to_os_string());
                }
                ancestor = parent;
                if let Ok(base) = std::fs::canonicalize(ancestor) {
                    let mut out = base;
                    for part in rest.iter().rev() {
                        out.push(part);
                    }
                    return out;
                }
            }
            None => return path.to_path_buf(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::{Config, DistroInfo};

    fn ctx_for(home: &Path) -> CheckContext {
        CheckContext {
            home: home.to_path_buf(),
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: clinic_core::sys::now_unix(),
        }
    }

    fn summary(state: CrypttabState, faults: Vec<CrypttabFault>) -> CrypttabSummary {
        CrypttabSummary {
            state,
            faults,
            hidden_faults: 0,
            entries_total: 1,
            entries_checked: 1,
            entries_may_be_absent: 0,
            unjudgeable: 0,
            detail: "detail".to_string(),
        }
    }

    fn fault(kind: CrypttabFaultKind) -> CrypttabFault {
        CrypttabFault {
            kind,
            line: 1,
            target: Some("data".to_string()),
            subject: Some("UUID=9999-zzzz".to_string()),
            mode: None,
            exposure: None,
            detail: "Line 1 unlocks UUID=9999-zzzz as data, but that device is not present."
                .to_string(),
        }
    }

    fn loose_fault(key: &Path, mode: u32, exposure: CrypttabKeyExposure) -> CrypttabFault {
        CrypttabFault {
            kind: CrypttabFaultKind::LooseKeyFile,
            line: 1,
            target: Some("data".to_string()),
            subject: Some(key.display().to_string()),
            mode: Some(mode),
            exposure: Some(exposure),
            detail: format!(
                "Line 1 unlocks data with the key file {}, which is mode {:o}.",
                key.display(),
                mode
            ),
        }
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A temp root other accounts can walk through,
    /// with a home folder inside it, so key files
    /// outside the home folder take the sudo route
    /// and files inside take the plain route.
    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        set_mode(tmp.path(), 0o755);
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        set_mode(&home, 0o755);
        (tmp, home)
    }

    fn write_key(path: &Path, mode: u32) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
            set_mode(parent, 0o755);
        }
        std::fs::write(path, "not read").unwrap();
        set_mode(path, mode);
    }

    #[test]
    fn healthy_list_is_clean_and_no_list_skips() {
        let check = CrypttabCheck;
        let (_tmp, home) = fixture();
        let ctx = ctx_for(&home);
        let out = check.run_with(&ctx, &summary(CrypttabState::Healthy, vec![]));
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_none());

        let mut empty = summary(CrypttabState::Healthy, vec![]);
        empty.entries_total = 0;
        let out = check.run_with(&ctx, &empty);
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_some());
    }

    #[test]
    fn unknown_skips_with_the_reason() {
        let (_tmp, home) = fixture();
        let out = CrypttabCheck.run_with(&ctx_for(&home), &summary(CrypttabState::Unknown, vec![]));
        assert!(out.findings.is_empty());
        assert_eq!(out.skipped.as_deref(), Some("detail"));
    }

    #[test]
    fn missing_device_is_high_boot_report_only() {
        let (_tmp, home) = fixture();
        let out = CrypttabCheck.run_with(
            &ctx_for(&home),
            &summary(
                CrypttabState::Broken,
                vec![fault(CrypttabFaultKind::MissingDevice)],
            ),
        );
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.family, Family::Boot);
        assert!(f.fix.is_none(), "report only, no fix plan");
        assert!(f.explanation.contains("lsblk -f"));
        assert!(f.explanation.contains("does not edit /etc/crypttab"));
        let deduction = f.deduction.as_ref().unwrap();
        assert_eq!(deduction.category, ScoreCategory::Boot);
        assert_eq!(deduction.points, 4.0);
    }

    #[test]
    fn degraded_is_medium_and_points_grow_capped() {
        let (_tmp, home) = fixture();
        let faults: Vec<CrypttabFault> = (0..12)
            .map(|_| fault(CrypttabFaultKind::DuplicateTarget))
            .collect();
        let out =
            CrypttabCheck.run_with(&ctx_for(&home), &summary(CrypttabState::Degraded, faults));
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.deduction.as_ref().unwrap().points, 4.5);
    }

    #[test]
    fn broken_points_grow_capped() {
        let (_tmp, home) = fixture();
        let faults: Vec<CrypttabFault> = (0..12)
            .map(|_| fault(CrypttabFaultKind::MissingKeyFile))
            .collect();
        let out = CrypttabCheck.run_with(&ctx_for(&home), &summary(CrypttabState::Broken, faults));
        assert_eq!(out.findings[0].deduction.as_ref().unwrap().points, 6.5);
    }

    #[test]
    fn everyone_readable_key_is_high_hygiene_with_a_sudo_fix() {
        let (tmp, home) = fixture();
        let key = tmp.path().join("luks/data.key");
        write_key(&key, 0o644);
        let out = CrypttabCheck.run_with(
            &ctx_for(&home),
            &summary(
                CrypttabState::Degraded,
                vec![loose_fault(&key, 0o644, CrypttabKeyExposure::Everyone)],
            ),
        );
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(
            f.title,
            "1 encryption key file(s) exposed to other accounts"
        );
        let deduction = f.deduction.as_ref().unwrap();
        assert_eq!(deduction.category, ScoreCategory::Hygiene);
        assert_eq!(deduction.points, 4.0);
        assert!(
            f.explanation.contains("sudo chmod 600 <key file>"),
            "{}",
            f.explanation
        );
        assert!(f.explanation.contains("luksAddKey"), "{}", f.explanation);
        assert!(
            f.explanation.contains("does not edit /etc/crypttab"),
            "{}",
            f.explanation
        );
        let fix = f.fix.as_ref().expect("fix offered");
        assert_eq!(fix.title, "Tighten encryption key file permissions");
        assert_eq!(fix.safety, Safety::Safe);
        assert_eq!(fix.steps.len(), 1);
        match &fix.steps[0] {
            FixStep::Chmod {
                path,
                mode,
                sudo,
                description,
            } => {
                assert_eq!(path, &std::fs::canonicalize(&key).unwrap());
                assert_eq!(*mode, 0o600);
                assert!(*sudo, "outside the home folder takes sudo");
                assert_eq!(description, &format!("sudo chmod 600 {}", path.display()));
            }
            other => panic!("expected chmod step, got {:?}", other),
        }
    }

    #[test]
    fn group_and_shielded_keys_score_medium_and_low() {
        let (tmp, home) = fixture();
        let key = tmp.path().join("luks/data.key");
        write_key(&key, 0o640);
        let out = CrypttabCheck.run_with(
            &ctx_for(&home),
            &summary(
                CrypttabState::Degraded,
                vec![loose_fault(&key, 0o640, CrypttabKeyExposure::Group)],
            ),
        );
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(
            f.deduction.as_ref().unwrap().category,
            ScoreCategory::Hygiene
        );
        assert_eq!(f.deduction.as_ref().unwrap().points, 2.5);
        assert!(f.fix.is_some());

        write_key(&key, 0o644);
        let out = CrypttabCheck.run_with(
            &ctx_for(&home),
            &summary(
                CrypttabState::Degraded,
                vec![loose_fault(&key, 0o644, CrypttabKeyExposure::NotExposed)],
            ),
        );
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Low);
        assert_eq!(f.deduction.as_ref().unwrap().points, 1.0);
        assert_eq!(f.title, "1 encryption key file(s) with loose permissions");
        assert!(f.fix.is_some(), "shielded keys still tighten");
    }

    #[test]
    fn missing_device_beside_a_loose_key_scores_boot_and_fixes_only_the_key() {
        let (tmp, home) = fixture();
        let key = tmp.path().join("luks/data.key");
        write_key(&key, 0o644);
        let out = CrypttabCheck.run_with(
            &ctx_for(&home),
            &summary(
                CrypttabState::Broken,
                vec![
                    fault(CrypttabFaultKind::MissingDevice),
                    loose_fault(&key, 0o644, CrypttabKeyExposure::Everyone),
                ],
            ),
        );
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::High);
        let deduction = f.deduction.as_ref().unwrap();
        assert_eq!(deduction.category, ScoreCategory::Boot);
        assert_eq!(deduction.points, 4.5);
        let fix = f.fix.as_ref().expect("the key tightening is offered");
        assert_eq!(fix.steps.len(), 1, "the missing device stays report only");
    }

    #[test]
    fn protected_key_is_reported_without_a_fix() {
        let (tmp, home) = fixture();
        let key = tmp.path().join("luks/data.key");
        write_key(&key, 0o644);
        let mut ctx = ctx_for(&home);
        ctx.config.protected_paths = vec![std::fs::canonicalize(&key).unwrap()];
        let out = CrypttabCheck.run_with(
            &ctx,
            &summary(
                CrypttabState::Degraded,
                vec![loose_fault(&key, 0o644, CrypttabKeyExposure::Everyone)],
            ),
        );
        let f = &out.findings[0];
        assert!(f.fix.is_none(), "protected file must not get a fix");
        assert!(
            f.explanation.contains(&format!(
                "sudo chmod 600 {}",
                std::fs::canonicalize(&key).unwrap().display()
            )) && f.explanation.contains("protected by your config"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn read_only_key_tightens_without_adding_bits() {
        let (tmp, home) = fixture();
        let key = tmp.path().join("luks/data.key");
        write_key(&key, 0o444);
        let out = CrypttabCheck.run_with(
            &ctx_for(&home),
            &summary(
                CrypttabState::Degraded,
                vec![loose_fault(&key, 0o444, CrypttabKeyExposure::Everyone)],
            ),
        );
        let fix = out.findings[0].fix.as_ref().expect("fix offered");
        match &fix.steps[0] {
            FixStep::Chmod { mode, sudo, .. } => {
                assert_eq!(*mode, 0o400, "owner bits stay as they are");
                assert!(*sudo);
            }
            other => panic!("expected chmod step, got {:?}", other),
        }
        set_mode(&key, 0o644);
    }

    #[test]
    fn key_inside_home_is_a_plain_chmod_and_a_symlink_aims_at_its_target() {
        let (tmp, home) = fixture();
        let key = home.join("data.key");
        write_key(&key, 0o644);
        let out = CrypttabCheck.run_with(
            &ctx_for(&home),
            &summary(
                CrypttabState::Degraded,
                vec![loose_fault(&key, 0o644, CrypttabKeyExposure::Everyone)],
            ),
        );
        let fix = out.findings[0].fix.as_ref().expect("fix offered");
        match &fix.steps[0] {
            FixStep::Chmod { mode, sudo, .. } => {
                assert_eq!(*mode, 0o600);
                assert!(!sudo, "inside the home folder stays plain");
            }
            other => panic!("expected chmod step, got {:?}", other),
        }

        let target = tmp.path().join("real.key");
        write_key(&target, 0o644);
        let link = tmp.path().join("data.key");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let out = CrypttabCheck.run_with(
            &ctx_for(&home),
            &summary(
                CrypttabState::Degraded,
                vec![loose_fault(&link, 0o644, CrypttabKeyExposure::Everyone)],
            ),
        );
        let fix = out.findings[0].fix.as_ref().expect("fix offered");
        match &fix.steps[0] {
            FixStep::Chmod { path, sudo, .. } => {
                assert_eq!(
                    path,
                    &std::fs::canonicalize(&target).unwrap(),
                    "the fix aims at the target"
                );
                assert!(*sudo);
            }
            other => panic!("expected chmod step, got {:?}", other),
        }
    }

    /// A runner that performs chmod for real, so the
    /// sudo chmod route can be proven end to end
    /// without root.
    struct ChmodRunner;

    impl clinic_core::CommandRunner for ChmodRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            sudo: bool,
        ) -> Result<clinic_core::sys::CmdOutput, clinic_core::ExecError> {
            assert_eq!(program, "chmod");
            assert!(sudo);
            let mode = u32::from_str_radix(&args[0], 8).unwrap();
            std::fs::set_permissions(&args[1], std::fs::Permissions::from_mode(mode))?;
            Ok(clinic_core::sys::CmdOutput {
                stdout: String::new(),
                stderr: String::new(),
                success: true,
            })
        }
    }

    #[test]
    fn fix_dry_run_changes_nothing_and_undo_restores_the_old_mode() {
        let (tmp, home) = fixture();
        let key = tmp.path().join("luks/data.key");
        write_key(&key, 0o644);
        let out = CrypttabCheck.run_with(
            &ctx_for(&home),
            &summary(
                CrypttabState::Degraded,
                vec![loose_fault(&key, 0o644, CrypttabKeyExposure::Everyone)],
            ),
        );
        let plan = out.findings[0].fix.clone().expect("fix offered");
        let executor = clinic_core::Executor::for_home(home.clone(), vec![])
            .with_runner(Box::new(ChmodRunner));
        let preview = executor.dry_run(&plan);
        assert_eq!(preview.len(), 1);
        assert!(preview[0].contains("chmod 600"), "{}", preview[0]);
        assert_eq!(
            std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o644,
            "the dry run changes nothing"
        );
        executor.apply(&plan, "crypttab", 1_700_000_000).unwrap();
        assert_eq!(
            std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        executor.undo_last().unwrap();
        assert_eq!(
            std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o644,
            "undo restores the old mode exactly"
        );
    }
}
