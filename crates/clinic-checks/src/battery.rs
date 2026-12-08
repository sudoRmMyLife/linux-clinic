//! Battery health: how much charge the battery still holds compared
//! with when it was new.
//!
//! The kernel reports two numbers for each battery: the capacity it
//! holds on a full charge today (`charge_full` or `energy_full`) and
//! the capacity it was designed for (`charge_full_design` or
//! `energy_full_design`). The ratio of the two is the battery health
//! percentage that vendor tools show. Energy figures (watt-hours) win
//! when both kinds exist, because watt-hours measure runtime directly
//! while amp-hours shift with voltage.
//!
//! The rules stay conservative, because a false alarm here sends
//! someone shopping for a battery they do not need:
//!
//! - Health of 80 percent or more is clean. 80 percent is the point
//!   where battery makers themselves start calling a battery worn.
//! - Below 80 percent the finding is report only. Worn cells do not
//!   recover, so there is no honest software fix to offer.
//! - A battery that reports a failure state in its `health` file
//!   (dead, over voltage, a timer expiry) is flagged even when the
//!   capacity ratio still looks fine, because such a battery can cut
//!   out without warning.
//! - Peripheral batteries (a wireless mouse reports itself the same
//!   way, with scope "Device") are not the machine battery and are
//!   ignored. Empty bays (`present` 0) are ignored too.
//! - No battery, or no usable capacity data, skips the check with a
//!   plain reason. Desktops and virtual machines land here.

use std::path::Path;

use clinic_core::hwhealth::{self, BatteryFacts};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct BatteryHealthCheck;

/// Health at or above this percent counts as a healthy battery.
const WARN_BELOW_PERCENT: f64 = 80.0;
/// Health below this percent counts as a heavily worn battery.
const HIGH_BELOW_PERCENT: f64 = 60.0;

impl Check for BatteryHealthCheck {
    fn id(&self) -> &'static str {
        "battery-health"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        evaluate(Path::new("/sys/class/power_supply"))
    }
}

fn evaluate(root: &Path) -> CheckOutcome {
    // The facts come from the shared health module, so this
    // check and the hardware report read the battery the
    // same way and can never disagree about it.
    let scan = hwhealth::scan_batteries(root);
    if scan.root_missing {
        return CheckOutcome::skipped("no battery found on this machine");
    }
    if scan.root_unreadable {
        return CheckOutcome::skipped("battery information could not be read");
    }
    if scan.batteries.is_empty() {
        return if scan.saw_unreadable {
            CheckOutcome::skipped("battery health data unavailable")
        } else {
            CheckOutcome::skipped("no battery found on this machine")
        };
    }

    let findings: Vec<Finding> = scan.batteries.iter().filter_map(finding_for).collect();
    if findings.is_empty() {
        CheckOutcome::clean()
    } else {
        CheckOutcome::findings(findings)
    }
}

fn finding_for(reading: &BatteryFacts) -> Option<Finding> {
    let percent = reading.health_percent();
    let shown = display_percent(percent);
    let model_note = match &reading.model {
        Some(model) => format!(" ({})", model),
        None => String::new(),
    };
    let cycles_note = match reading.cycles {
        Some(cycles) => format!(" This battery reports {} charge cycles.", cycles),
        None => String::new(),
    };

    if let Some(failure) = &reading.failure {
        let finding = Finding::new(
            format!("battery-health-{}", slug(&reading.name)),
            "battery-health",
            Family::Hygiene,
            format!("Battery {} reports a health failure", reading.name),
            format!(
                "Battery {}{} reports its own health as \"{}\". Its capacity \
                 reading is {}% of design ({} of {}), but a battery reporting \
                 a failure can cut out or shut the machine down without \
                 warning, whatever the gauge says.{} The clinic offers no \
                 automatic fix for this. Keep the machine on AC power, save \
                 work often, and have the battery checked or replaced.",
                reading.name,
                model_note,
                failure,
                shown,
                reading.full_text(),
                reading.design_text(),
                cycles_note
            ),
            Severity::High,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Hygiene,
            5.0,
            format!("Battery {} reports health: {}", reading.name, failure),
        ));
        return Some(finding);
    }

    if percent >= WARN_BELOW_PERCENT {
        return None;
    }

    let (severity, points, runtime_note) = if percent >= HIGH_BELOW_PERCENT {
        (
            Severity::Medium,
            3.0,
            "Wear like this is normal after years of use and it does not \
             heal. Keep using the machine on AC power as normal, and plan \
             on a replacement battery when the shorter runtime starts to \
             matter.",
        )
    } else {
        (
            Severity::High,
            5.0,
            "A battery this worn can shut down without warning under heavy \
             load even when the gauge still shows charge left. Plan on a \
             replacement soon, and keep the machine on AC power for \
             anything important until then.",
        )
    };

    let finding = Finding::new(
        format!("battery-health-{}", slug(&reading.name)),
        "battery-health",
        Family::Hygiene,
        format!(
            "Battery {} holds {}% of its design capacity",
            reading.name, shown
        ),
        format!(
            "Battery {}{} holds {} on a full charge. When new it held {}, \
             so a full charge now gives roughly {}% of the original \
             unplugged time.{} {} The clinic offers no automatic fix: no \
             software restores worn cells. If the reading looks wrong \
             after a battery swap, one full discharge and recharge lets \
             the gauge relearn the real capacity.",
            reading.name,
            model_note,
            reading.full_text(),
            reading.design_text(),
            shown,
            cycles_note,
            runtime_note
        ),
        severity,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        points,
        format!(
            "Battery {} holds {}% of design capacity",
            reading.name, shown
        ),
    ));
    Some(finding)
}

/// Percent for display: floored to one decimal so a battery just under
/// the 80 percent line never displays as 80.0, and capped at 100.
fn display_percent(percent: f64) -> String {
    let floored = (percent * 10.0).floor() / 10.0;
    format!("{:.1}", floored.min(100.0))
}

/// Finding id slug from a supply name: "BAT0" becomes "bat0".
fn slug(name: &str) -> String {
    let slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        "battery".to_string()
    } else {
        slug
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn write(dir: &Path, file: &str, value: &str) {
        fs::write(dir.join(file), value).unwrap();
    }

    /// Build a power supply root with one battery directory.
    fn fixture(files: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("power_supply");
        let bat = root.join("BAT0");
        fs::create_dir_all(&bat).unwrap();
        for (file, value) in files {
            write(&bat, file, value);
        }
        (tmp, root)
    }

    fn charge_battery(full: u64, design: u64) -> Vec<(String, String)> {
        vec![
            ("type".into(), "Battery\n".into()),
            ("present".into(), "1\n".into()),
            ("charge_full".into(), format!("{}\n", full)),
            ("charge_full_design".into(), format!("{}\n", design)),
        ]
    }

    fn run(files: &[(&str, &str)]) -> CheckOutcome {
        let (_tmp, root) = fixture(files);
        evaluate(&root)
    }

    fn run_owned(files: &[(String, String)]) -> CheckOutcome {
        let refs: Vec<(&str, &str)> = files
            .iter()
            .map(|(f, v)| (f.as_str(), v.as_str()))
            .collect();
        run(&refs)
    }

    #[test]
    fn healthy_battery_is_clean() {
        let outcome = run_owned(&charge_battery(4_800_000, 5_200_000));
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.is_none());
    }

    #[test]
    fn exactly_eighty_percent_is_clean() {
        let outcome = run_owned(&charge_battery(4_160_000, 5_200_000));
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn just_below_eighty_is_a_medium_finding() {
        // 79.9 percent: displays as 79.9, never rounded up to 80.0.
        let outcome = run_owned(&charge_battery(4_154_800, 5_200_000));
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.id, "battery-health-bat0");
        assert_eq!(f.severity, Severity::Medium);
        assert!(f.title.contains("79.9%"), "title: {}", f.title);
        assert!(f.fix.is_none());
        let d = f.deduction.as_ref().unwrap();
        assert_eq!(d.points, 3.0);
        assert!(d.reason.contains("79.9%"));
    }

    #[test]
    fn worn_battery_reports_mah_numbers() {
        let mut files = charge_battery(3_900_000, 5_200_000);
        files.push(("cycle_count".into(), "812\n".into()));
        files.push(("model_name".into(), "5B10W13908\n".into()));
        let outcome = run_owned(&files);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert!(f.title.contains("75.0%"), "title: {}", f.title);
        assert!(f.explanation.contains("3,900 mAh"), "{}", f.explanation);
        assert!(f.explanation.contains("5,200 mAh"), "{}", f.explanation);
        assert!(
            f.explanation.contains("812 charge cycles"),
            "{}",
            f.explanation
        );
        assert!(f.explanation.contains("5B10W13908"), "{}", f.explanation);
        assert!(f.explanation.contains("no software restores worn cells"));
    }

    #[test]
    fn heavily_worn_energy_battery_is_high() {
        let outcome = run(&[
            ("type", "Battery\n"),
            ("present", "1\n"),
            ("energy_full", "25200000\n"),
            ("energy_full_design", "56000000\n"),
        ]);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert!(f.title.contains("45.0%"), "title: {}", f.title);
        assert!(f.explanation.contains("25.2 Wh"), "{}", f.explanation);
        assert!(f.explanation.contains("56.0 Wh"), "{}", f.explanation);
        assert!(f.explanation.contains("shut down without warning"));
        assert_eq!(f.deduction.as_ref().unwrap().points, 5.0);
    }

    #[test]
    fn energy_wins_over_charge() {
        // Charge pair says 50 percent, energy pair says 90 percent.
        // The energy reading decides, so the battery is clean.
        let outcome = run(&[
            ("type", "Battery\n"),
            ("present", "1\n"),
            ("charge_full", "2600000\n"),
            ("charge_full_design", "5200000\n"),
            ("energy_full", "50400000\n"),
            ("energy_full_design", "56000000\n"),
        ]);
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.is_none());
    }

    #[test]
    fn over_design_capacity_is_clean() {
        // A new battery can report slightly more than its design figure.
        let outcome = run_owned(&charge_battery(5_460_000, 5_200_000));
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn dead_health_flag_overrides_good_ratio() {
        let mut files = charge_battery(4_800_000, 5_200_000);
        files.push(("health".into(), "Dead\n".into()));
        let outcome = run_owned(&files);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert!(f.title.contains("health failure"), "title: {}", f.title);
        assert!(f.explanation.contains("\"Dead\""), "{}", f.explanation);
        assert!(f.fix.is_none());
    }

    #[test]
    fn temporary_health_states_do_not_flag() {
        let mut files = charge_battery(4_800_000, 5_200_000);
        files.push(("health".into(), "Overheat\n".into()));
        let outcome = run_owned(&files);
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn no_battery_skips() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("power_supply");
        fs::create_dir_all(root.join("AC")).unwrap();
        write(&root.join("AC"), "type", "Mains\n");
        let outcome = evaluate(&root);
        assert!(outcome.findings.is_empty());
        assert_eq!(
            outcome.skipped.as_deref(),
            Some("no battery found on this machine")
        );
    }

    #[test]
    fn missing_root_skips() {
        let outcome = evaluate(Path::new("/nonexistent-power-supply-root"));
        assert_eq!(
            outcome.skipped.as_deref(),
            Some("no battery found on this machine")
        );
    }

    #[test]
    fn empty_bay_and_peripheral_battery_skip() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("power_supply");
        let bay = root.join("BAT0");
        fs::create_dir_all(&bay).unwrap();
        write(&bay, "type", "Battery\n");
        write(&bay, "present", "0\n");
        write(&bay, "charge_full", "1000000\n");
        write(&bay, "charge_full_design", "5200000\n");
        let mouse = root.join("hidpp_battery_0");
        fs::create_dir_all(&mouse).unwrap();
        write(&mouse, "type", "Battery\n");
        write(&mouse, "scope", "Device\n");
        write(&mouse, "charge_full", "500000\n");
        write(&mouse, "charge_full_design", "1000000\n");
        let outcome = evaluate(&root);
        assert!(outcome.findings.is_empty());
        assert_eq!(
            outcome.skipped.as_deref(),
            Some("no battery found on this machine")
        );
    }

    #[test]
    fn unreadable_capacity_skips_with_data_reason() {
        let outcome = run(&[
            ("type", "Battery\n"),
            ("present", "1\n"),
            ("charge_full", "0\n"),
            ("charge_full_design", "0\n"),
        ]);
        assert!(outcome.findings.is_empty());
        assert_eq!(
            outcome.skipped.as_deref(),
            Some("battery health data unavailable")
        );
    }

    #[test]
    fn implausible_ratio_is_unreadable() {
        // Full capacity triple the design figure is broken data.
        let outcome = run_owned(&charge_battery(15_600_000, 5_200_000));
        assert_eq!(
            outcome.skipped.as_deref(),
            Some("battery health data unavailable")
        );
    }

    #[test]
    fn two_batteries_report_only_the_worn_one() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("power_supply");
        for (name, full) in [("BAT0", "4800000\n"), ("BAT1", "2600000\n")] {
            let dir = root.join(name);
            fs::create_dir_all(&dir).unwrap();
            write(&dir, "type", "Battery\n");
            write(&dir, "present", "1\n");
            write(&dir, "charge_full", full);
            write(&dir, "charge_full_design", "5200000\n");
        }
        let outcome = evaluate(&root);
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].id, "battery-health-bat1");
    }

    #[test]
    fn formatting_helpers() {
        assert_eq!(display_percent(79.99), "79.9");
        assert_eq!(display_percent(105.0), "100.0");
        assert_eq!(slug("BAT0"), "bat0");
        assert_eq!(slug("CMB0"), "cmb0");
    }
}
