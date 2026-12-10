//! Package trust: do package sources still verify signatures?
//!
//! Every mainstream package manager checks a cryptographic
//! signature on each package against keys the distribution
//! ships, so a package that was swapped on a mirror or in
//! transit fails the check and never installs. That guard
//! has an off switch in every family: apt's `trusted=yes`,
//! dnf's and zypper's `gpgcheck=0`, pacman's
//! `SigLevel = Never`. The switch is sometimes flipped to
//! make a third-party repository work quickly, and then it
//! stays flipped, leaving the machine accepting unsigned
//! code that installs as root while scoring clean.
//!
//! clinic-core's package_trust module reads the package
//! source configuration and classifies the settings that
//! provably accept unsigned packages; this check scores
//! that summary, and `clinic packages` carries the same
//! summary, so the tool and the checkup never disagree.
//! Deliberate and safe states stay quiet: commented lines,
//! disabled repositories, `repo_gpgcheck=0`, pacman's
//! default `DatabaseOptional` level, and plain HTTP
//! mirrors. Alpine reads as verified because apk always
//! verifies signatures and has no trust switch.
//!
//! Report only, on purpose. The repairs are one-line edits
//! to root-owned configuration, and removing a trust bypass
//! from a repository whose signing key is not installed
//! breaks updates until the key is added, so the key step
//! and the edit belong together in the hands of the person
//! who owns the machine. The finding names the exact
//! setting, the exact file, and the exact replacement.

use clinic_core::package_trust::{collect_package_trust, PackageTrustSummary, TrustState};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct PackageTrustCheck;

impl Check for PackageTrustCheck {
    fn id(&self) -> &'static str {
        "package-trust"
    }

    fn family(&self) -> Family {
        Family::Packages
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        decide(&collect_package_trust(ctx.distro.family))
    }
}

/// Score the trust summary: unknown skips with the reason
/// the summary names, verified is clean, and unsigned
/// sources become the finding.
fn decide(summary: &PackageTrustSummary) -> CheckOutcome {
    match summary.state {
        TrustState::Unknown => CheckOutcome::skipped(summary.detail.clone()),
        TrustState::Verified => CheckOutcome::clean(),
        TrustState::UnsignedAccepted => CheckOutcome::findings(vec![finding(summary)]),
    }
}

fn finding(summary: &PackageTrustSummary) -> Finding {
    let total = summary.offense_count();
    let base = if summary.global_offense { 5.0 } else { 4.0 };
    let points = (base + 0.5 * total.saturating_sub(1) as f32).min(6.0);

    let mut listed = String::new();
    for offense in &summary.offenses {
        listed.push_str(&format!(
            "\n- {} ({} in {}): {}",
            offense.source, offense.setting, offense.file, offense.repair
        ));
    }
    if summary.hidden_offenses > 0 {
        listed.push_str(&format!(
            "\n- and {} more source(s) with the same problem",
            summary.hidden_offenses
        ));
    }

    let title = if total == 1 {
        "A package source accepts unsigned packages".to_string()
    } else {
        format!("{total} package sources accept unsigned packages")
    };

    Finding::new(
        "package-trust-unsigned-sources",
        "package-trust",
        Family::Packages,
        title,
        format!(
            "Package managers check a cryptographic signature on every package against keys your distribution ships, so a package swapped on a mirror, altered in transit, or served by an impostor repository fails the check and never installs. The source(s) below have that check switched off, which means the next update from them installs whatever bytes arrive, as root, with no proof of who made them:{} The clinic does not edit these files itself: they are root-owned configuration, and switching a repository back to verified installs breaks its updates until its signing key is installed, so the key step and the edit belong together in your hands. Two honest limits: a signature proves a package came from the holder of a key, not that the key holder deserves your trust, so third-party repositories still warrant a look before you add them; and a plain HTTP mirror is not itself a problem, because the signature protects the package end to end, which is exactly the protection these settings remove.",
            listed
        ),
        Severity::High,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::PackageFreshness,
        points,
        summary.detail.clone(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::package_trust::TrustOffense;

    fn summary_with(count: usize, global: bool) -> PackageTrustSummary {
        let offenses: Vec<TrustOffense> = (0..count.min(10))
            .map(|i| TrustOffense {
                source: format!("the `r{i}` repository"),
                file: "/etc/yum.repos.d/x.repo".to_string(),
                setting: "gpgcheck=0".to_string(),
                repair: "set `gpgcheck=1` in the section".to_string(),
                global: global && i == 0,
            })
            .collect();
        PackageTrustSummary {
            state: TrustState::UnsignedAccepted,
            hidden_offenses: count.saturating_sub(offenses.len()),
            offenses,
            global_offense: global,
            detail: if global {
                "package signature checks are switched off for every source".to_string()
            } else if count == 1 {
                "the `r0` repository accepts unsigned packages".to_string()
            } else {
                format!("{count} package sources accept unsigned packages")
            },
        }
    }

    #[test]
    fn decide_skips_unknown_and_cleans_verified() {
        let skipped = decide(&PackageTrustSummary {
            state: TrustState::Unknown,
            detail: "no package source configuration could be read".to_string(),
            ..Default::default()
        });
        assert_eq!(
            skipped.skipped.as_deref(),
            Some("no package source configuration could be read")
        );
        let clean = decide(&PackageTrustSummary {
            state: TrustState::Verified,
            ..Default::default()
        });
        assert!(clean.skipped.is_none());
        assert!(clean.findings.is_empty());
    }

    #[test]
    fn finding_points_grow_with_offenses_and_cap() {
        let f = finding(&summary_with(1, false));
        assert_eq!(f.deduction.as_ref().map(|d| d.points), Some(4.0));
        assert_eq!(f.severity, Severity::High);

        let f = finding(&summary_with(9, true));
        assert_eq!(f.deduction.as_ref().map(|d| d.points), Some(6.0));
    }

    #[test]
    fn finding_text_has_no_em_dash_and_names_the_repair() {
        let f = finding(&summary_with(13, false));
        assert!(!f.explanation.contains('\u{2014}'));
        assert!(f.explanation.contains("gpgcheck=1"));
        assert!(f.explanation.contains("/etc/yum.repos.d/x.repo"));
        assert!(f.explanation.contains("and 3 more source(s)"));
        assert_eq!(f.title, "13 package sources accept unsigned packages");
    }
}
