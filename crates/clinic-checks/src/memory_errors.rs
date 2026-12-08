//! Memory errors: what the memory controller has recorded.
//!
//! Error-correcting memory (ECC) watches its own data. When a
//! memory cell flips a bit, the controller detects it and, for
//! the common single-bit case, corrects it before any program
//! sees wrong data. The kernel counts both outcomes through its
//! EDAC drivers: corrected errors, which ECC caught and fixed,
//! and uncorrected errors, which reached the data. Most consumer
//! machines have no ECC and no counters; servers and
//! workstations usually do.
//!
//! The rules stay conservative:
//!
//! - An uncorrected error is High. It means faulty memory has
//!   already handed wrong data to programs, which can corrupt
//!   files silently and crash programs at random. The finding
//!   says to back up, test the memory, and replace the stick.
//! - Corrected errors are Low at any count, because the data
//!   stayed correct, and Medium from 1,000 up: a count that
//!   high means a stick is failing steadily, and single-bit
//!   errors today become uncorrectable multi-bit errors as the
//!   cells degrade. A rising count matters more than any one
//!   reading, and the finding says so.
//! - No counters skips the check with that exact reason. Most
//!   consumer hardware does not report memory error counters,
//!   and missing counters must never read as "memory is fine".
//! - Report only. No software repairs a failing memory stick,
//!   so the finding explains the evidence and the physical
//!   steps (backup, memory test, reseat or replace) instead of
//!   offering a fix.

use std::path::Path;

use clinic_core::hwhealth;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct MemoryErrorsCheck;

/// Corrected errors at or above this count mean a stick is
/// failing steadily, not occasionally.
const CORRECTED_MEDIUM_AT: u64 = 1000;

impl Check for MemoryErrorsCheck {
    fn id(&self) -> &'static str {
        "memory-errors"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        evaluate_root(Path::new("/sys"))
    }
}

/// Read the EDAC counters under a sys root and judge them.
/// Fixture-testable: tests point this at a temporary tree.
fn evaluate_root(sys_root: &Path) -> CheckOutcome {
    let (corrected, uncorrected) = hwhealth::read_edac_counts(sys_root);
    evaluate(corrected, uncorrected)
}

fn evaluate(corrected: Option<u64>, uncorrected: Option<u64>) -> CheckOutcome {
    if corrected.is_none() && uncorrected.is_none() {
        return CheckOutcome::skipped("this machine does not report memory error counters");
    }
    let corrected = corrected.unwrap_or(0);
    let uncorrected = uncorrected.unwrap_or(0);
    match finding_for(corrected, uncorrected) {
        Some(finding) => CheckOutcome::findings(vec![finding]),
        None => CheckOutcome::clean(),
    }
}

fn finding_for(corrected: u64, uncorrected: u64) -> Option<Finding> {
    if uncorrected > 0 {
        let corrected_note = if corrected > 0 {
            format!(
                " The controller also corrected {} error{} on the way, which is \
                 the pattern of a stick wearing out rather than a one-off glitch.",
                hwhealth::format_grouped(corrected),
                if corrected == 1 { "" } else { "s" }
            )
        } else {
            String::new()
        };
        let explanation = format!(
            "This machine's memory corrects its own errors (ECC memory), and \
             the memory controller has recorded {} error{} it could not \
             correct.{} An uncorrected error means wrong data reached a \
             program: files can be corrupted silently, and programs can \
             crash in ways that look random.\n\n\
             Back up anything important now, before the next error lands in \
             something you care about. Then test the memory: most \
             distributions offer a memory test in the boot menu (often \
             memtest86+), and a full pass takes a while but names the \
             failing stick. Reseating the sticks sometimes clears a bad \
             contact; a stick that keeps erroring needs replacing, and the \
             memory test result is what a shop will ask for.\n\n\
             The clinic offers no automatic fix for this: no software \
             repairs a failing memory stick.",
            hwhealth::format_grouped(uncorrected),
            if uncorrected == 1 { "" } else { "s" },
            corrected_note
        );
        return Some(
            Finding::new(
                "memory-errors",
                "memory-errors",
                Family::Hygiene,
                format!(
                    "Memory recorded {} error{} it could not correct",
                    hwhealth::format_grouped(uncorrected),
                    if uncorrected == 1 { "" } else { "s" }
                ),
                explanation,
                Severity::High,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::Hygiene,
                6.0,
                format!(
                    "{} uncorrected memory error{}",
                    hwhealth::format_grouped(uncorrected),
                    if uncorrected == 1 { "" } else { "s" }
                ),
            )),
        );
    }

    if corrected == 0 {
        return None;
    }

    let (severity, points, meaning) = if corrected >= CORRECTED_MEDIUM_AT {
        (
            Severity::Medium,
            3.0,
            "A count this high means a memory stick is failing steadily. \
             Corrected errors are single-bit faults the memory caught in \
             time; as the cells degrade, faults grow into multi-bit errors \
             the memory cannot correct, and those corrupt data. Treat this \
             stick as living on borrowed time.",
        )
    } else {
        (
            Severity::Low,
            1.0,
            "A small count can come from a single cosmic-ray bit flip or a \
             marginal contact, and on its own it is not an emergency. What \
             matters is the trend: a count that keeps rising across days \
             means a stick is failing, while a count that sits still was \
             likely a one-off.",
        )
    };
    let explanation = format!(
        "This machine's memory corrects its own errors (ECC memory), and \
         the memory controller has corrected {} memory error{}. Corrected \
         means the memory caught the fault and fixed the data before any \
         program saw it, so nothing was corrupted by these errors.\n\n\
         {}\n\n\
         Note the count, then run `clinic check` again in a few days: if \
         the number climbed, test the memory (most distributions offer a \
         memory test in the boot menu, often memtest86+) and plan on \
         replacing the stick it names. Reseating the sticks sometimes \
         clears a bad contact. Keep backups current either way; memory \
         faults are one of the few problems that can corrupt files \
         quietly once they outgrow correction.\n\n\
         The clinic offers no automatic fix for this: no software repairs \
         a failing memory stick.",
        hwhealth::format_grouped(corrected),
        if corrected == 1 { "" } else { "s" },
        meaning
    );
    Some(
        Finding::new(
            "memory-errors",
            "memory-errors",
            Family::Hygiene,
            format!(
                "Memory has corrected {} error{}",
                hwhealth::format_grouped(corrected),
                if corrected == 1 { "" } else { "s" }
            ),
            explanation,
            severity,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Hygiene,
            points,
            format!(
                "{} corrected memory error{}",
                hwhealth::format_grouped(corrected),
                if corrected == 1 { "" } else { "s" }
            ),
        )),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_uncorrected_error_scores_high() {
        let outcome = evaluate(Some(0), Some(2));
        assert!(outcome.skipped.is_none());
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.id, "memory-errors");
        assert_eq!(finding.check_id, "memory-errors");
        assert_eq!(finding.family, Family::Hygiene);
        assert_eq!(finding.severity, Severity::High);
        assert!(
            finding.title.contains("2 errors it could not correct"),
            "{}",
            finding.title
        );
        assert!(finding.explanation.contains("Back up"));
        assert!(finding.explanation.contains("memtest86+"));
        assert!(finding.explanation.contains("replacing"));
        assert!(finding.explanation.contains("no automatic fix"));
        assert!(finding.fix.is_none(), "report only");
        let deduction = finding.deduction.as_ref().unwrap();
        assert_eq!(deduction.category, ScoreCategory::Hygiene);
        assert_eq!(deduction.points, 6.0);
    }

    #[test]
    fn uncorrected_with_corrected_names_both_counts() {
        let outcome = evaluate(Some(12400), Some(1));
        let finding = &outcome.findings[0];
        assert_eq!(finding.severity, Severity::High);
        assert!(
            finding.title.contains("1 error it could not correct"),
            "{}",
            finding.title
        );
        assert!(
            finding.explanation.contains("also corrected 12,400 errors"),
            "{}",
            finding.explanation
        );
    }

    #[test]
    fn many_corrected_errors_score_medium() {
        let outcome = evaluate(Some(5000), Some(0));
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.severity, Severity::Medium);
        assert!(
            finding.title.contains("corrected 5,000 errors"),
            "{}",
            finding.title
        );
        assert!(finding.explanation.contains("failing steadily"));
        assert!(finding.explanation.contains("nothing was corrupted"));
        assert_eq!(finding.deduction.as_ref().unwrap().points, 3.0);
    }

    #[test]
    fn the_medium_line_sits_at_one_thousand() {
        let below = evaluate(Some(999), Some(0));
        assert_eq!(below.findings[0].severity, Severity::Low);
        let at = evaluate(Some(1000), Some(0));
        assert_eq!(at.findings[0].severity, Severity::Medium);
    }

    #[test]
    fn a_few_corrected_errors_score_low_with_the_trend_advice() {
        let outcome = evaluate(Some(3), Some(0));
        let finding = &outcome.findings[0];
        assert_eq!(finding.severity, Severity::Low);
        assert!(
            finding.title.contains("corrected 3 errors"),
            "{}",
            finding.title
        );
        assert!(
            finding.explanation.contains("keeps rising"),
            "{}",
            finding.explanation
        );
        assert_eq!(finding.deduction.as_ref().unwrap().points, 1.0);
    }

    #[test]
    fn counters_at_zero_are_clean() {
        let outcome = evaluate(Some(0), Some(0));
        assert!(outcome.skipped.is_none());
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn no_counters_skips_with_the_exact_reason() {
        let outcome = evaluate(None, None);
        assert_eq!(
            outcome.skipped.as_deref(),
            Some("this machine does not report memory error counters")
        );
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn one_counter_family_alone_still_judges() {
        // Only corrected counters readable: uncorrected counts
        // as zero rather than skipping the evidence away.
        let outcome = evaluate(Some(7), None);
        assert!(outcome.skipped.is_none());
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].severity, Severity::Low);
    }

    #[test]
    fn a_fixture_edac_tree_drives_the_check() {
        let root =
            std::env::temp_dir().join(format!("clinic-memory-errors-test-{}", std::process::id()));
        let mc0 = root
            .join("devices")
            .join("system")
            .join("edac")
            .join("mc")
            .join("mc0");
        let mc1 = root
            .join("devices")
            .join("system")
            .join("edac")
            .join("mc")
            .join("mc1");
        std::fs::create_dir_all(&mc0).unwrap();
        std::fs::create_dir_all(&mc1).unwrap();
        std::fs::write(mc0.join("ce_count"), "600\n").unwrap();
        std::fs::write(mc0.join("ue_count"), "0\n").unwrap();
        std::fs::write(mc1.join("ce_count"), "450\n").unwrap();
        std::fs::write(mc1.join("ue_count"), "0\n").unwrap();

        let outcome = evaluate_root(&root);
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(
            outcome.findings[0].severity,
            Severity::Medium,
            "600 + 450 crosses the line"
        );

        let empty = root.join("elsewhere");
        std::fs::create_dir_all(&empty).unwrap();
        let skipped = evaluate_root(&empty);
        assert_eq!(
            skipped.skipped.as_deref(),
            Some("this machine does not report memory error counters")
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
