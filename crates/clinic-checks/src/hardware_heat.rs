//! Processor and graphics heat: parts running warm or hot.
//!
//! The kernel exposes temperature sensors for the processor, the
//! graphics processor, drives, and assorted other parts. A
//! processor or graphics processor that runs hot protects itself
//! by slowing down, so the machine feels slower than it should,
//! and heat sustained over months shortens the life of the part
//! and its neighbours. This check weighs the processor and
//! graphics sensors and says, in plain words, when cooling work
//! is due.
//!
//! The rules stay conservative:
//!
//! - Only processor and graphics sensors score here. Drive
//!   sensors are left to the drive health check, which already
//!   weighs drive temperature alongside wear and defects, so one
//!   hot drive is never counted twice. Other sensors (board,
//!   ambient) are shown by `clinic hardware` but do not score:
//!   their healthy ranges vary too much by maker to judge fairly.
//! - The worst sensor in each part class drives that class's
//!   finding, so a machine with sixteen processor sensors gets
//!   one processor finding, not sixteen. At most two findings:
//!   one for the processor, one for the graphics processor.
//! - Hot is Medium, warm is Low. The lines themselves live in
//!   the core health module: 5 degrees under the maker's
//!   critical limit when the sensor reports one, else 90 for
//!   hot and 75 for warm on these parts.
//! - Report only. Cooling is physical work (dust, vents, fans,
//!   airflow, thermal paste), and no software change cools a
//!   part safely, so the finding explains the evidence and the
//!   physical steps instead of offering a fix.
//! - No readable processor or graphics sensor skips the check
//!   with that exact reason. Containers and many virtual
//!   machines expose no sensors at all, and silence there must
//!   not read as a clean bill of health.

use std::path::Path;

use clinic_core::hwhealth::{self, SensorKind, TempSensor, TempState};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct HardwareHeatCheck;

impl Check for HardwareHeatCheck {
    fn id(&self) -> &'static str {
        "hardware-heat"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let thermals = hwhealth::collect_thermals(Path::new("/sys"));
        evaluate(&thermals.sensors)
    }
}

/// One scored part class: the processor or the graphics
/// processor.
struct PartClass {
    kind: SensorKind,
    /// Finding id suffix and class key, e.g. "cpu".
    slug: &'static str,
    /// Plain name for titles, e.g. "Processor".
    name: &'static str,
}

const CLASSES: [PartClass; 2] = [
    PartClass {
        kind: SensorKind::Cpu,
        slug: "cpu",
        name: "Processor",
    },
    PartClass {
        kind: SensorKind::Gpu,
        slug: "gpu",
        name: "Graphics processor",
    },
];

fn evaluate(sensors: &[TempSensor]) -> CheckOutcome {
    let relevant: Vec<&TempSensor> = sensors
        .iter()
        .filter(|s| matches!(s.kind, SensorKind::Cpu | SensorKind::Gpu))
        .collect();
    if relevant.is_empty() {
        return CheckOutcome::skipped("no processor or graphics temperature sensors were readable");
    }
    let findings: Vec<Finding> = CLASSES
        .iter()
        .filter_map(|class| finding_for(class, sensors))
        .collect();
    if findings.is_empty() {
        CheckOutcome::clean()
    } else {
        CheckOutcome::findings(findings)
    }
}

/// The worst sensor of one class, when it runs warm or hot.
fn finding_for(class: &PartClass, sensors: &[TempSensor]) -> Option<Finding> {
    let class_sensors: Vec<&TempSensor> = sensors
        .iter()
        .filter(|s| s.kind == class.kind && s.celsius.is_finite())
        .collect();
    let worst = class_sensors.iter().max_by(|a, b| {
        a.state.rank().cmp(&b.state.rank()).then_with(|| {
            a.celsius
                .partial_cmp(&b.celsius)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    })?;
    if worst.state == TempState::Normal {
        return None;
    }

    let (severity, points, state_word) = match worst.state {
        TempState::Hot => (Severity::Medium, 3.0, "hot"),
        _ => (Severity::Low, 1.0, "warm"),
    };
    let temp = format!("{:.0}°C", worst.celsius);
    let title = format!("{} is running {} at {}", class.name, state_word, temp);

    let of_note = if class_sensors.len() > 1 {
        format!(
            " It is the hottest of {} {} sensors the kernel reports.",
            class_sensors.len(),
            class.name.to_lowercase()
        )
    } else {
        String::new()
    };
    let crit_note = match worst.crit_celsius.filter(|c| c.is_finite() && *c > 0.0) {
        Some(crit) => format!(
            " The maker sets this sensor's critical limit at {:.0}°C.",
            crit
        ),
        None => String::new(),
    };
    let meaning = match worst.state {
        TempState::Hot => {
            "At this temperature the part protects itself by slowing down, so the \
             machine feels slower than its hardware should, and heat sustained \
             over months shortens the life of the part and the parts around it."
        }
        _ => {
            "This is not an emergency, but the cooling has little headroom left: \
             a hotter room, a heavier workload, or more dust can push it into \
             the range where the part slows itself down to stay safe."
        }
    };

    let explanation = format!(
        "The {} sensor \"{}\" reads {}.{}{}\n\n\
         {}\n\n\
         Start with the physical side: check that vents are not blocked by a \
         wall, a bed, or dust, and that air can move through the case. Clean \
         dust from vents and fans with the machine off (a soft brush or short \
         bursts of compressed air), and confirm the fans actually spin up \
         under load. Replacing dried-out thermal paste between the part and \
         its heatsink helps on older machines, but that is a workshop job: \
         it means opening the machine and removing the heatsink. `clinic \
         hardware` lists every sensor and fan, and `clinic vitals` shows \
         temperatures live while you work.\n\n\
         Drive temperatures are not scored here: the drive health check \
         already weighs them alongside wear and defects, so one hot drive is \
         never counted twice.\n\n\
         The clinic offers no automatic fix for this: cooling is physical \
         work, and no software setting cools a part safely.",
        class.name.to_lowercase(),
        worst.label,
        temp,
        of_note,
        crit_note,
        meaning
    );

    Some(
        Finding::new(
            format!("hardware-heat-{}", class.slug),
            "hardware-heat",
            Family::Hygiene,
            title,
            explanation,
            severity,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::Hygiene,
            points,
            format!("{} running {} at {}", class.name, state_word, temp),
        )),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sensor(label: &str, celsius: f64, kind: SensorKind) -> TempSensor {
        TempSensor {
            label: label.to_string(),
            celsius,
            crit_celsius: None,
            kind,
            state: hwhealth::sensor_state(celsius, None, kind),
        }
    }

    fn sensor_with_crit(label: &str, celsius: f64, crit: f64, kind: SensorKind) -> TempSensor {
        TempSensor {
            label: label.to_string(),
            celsius,
            crit_celsius: Some(crit),
            kind,
            state: hwhealth::sensor_state(celsius, Some(crit), kind),
        }
    }

    #[test]
    fn a_hot_processor_scores_medium() {
        let sensors = vec![sensor("Package id 0", 94.0, SensorKind::Cpu)];
        let outcome = evaluate(&sensors);
        assert!(outcome.skipped.is_none());
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.id, "hardware-heat-cpu");
        assert_eq!(finding.check_id, "hardware-heat");
        assert_eq!(finding.family, Family::Hygiene);
        assert_eq!(finding.severity, Severity::Medium);
        assert!(
            finding.title.contains("running hot at 94°C"),
            "{}",
            finding.title
        );
        assert!(finding.explanation.contains("slowing down"));
        assert!(finding.explanation.contains("thermal paste"));
        assert!(finding.explanation.contains("workshop job"));
        assert!(finding.explanation.contains("no automatic fix"));
        assert!(finding.explanation.contains("drive health check"));
        assert!(finding.fix.is_none(), "report only");
        let deduction = finding.deduction.as_ref().unwrap();
        assert_eq!(deduction.category, ScoreCategory::Hygiene);
        assert_eq!(deduction.points, 3.0);
    }

    #[test]
    fn a_warm_graphics_processor_scores_low() {
        let sensors = vec![sensor("edge", 80.0, SensorKind::Gpu)];
        let outcome = evaluate(&sensors);
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.id, "hardware-heat-gpu");
        assert_eq!(finding.severity, Severity::Low);
        assert!(
            finding
                .title
                .contains("Graphics processor is running warm at 80°C"),
            "{}",
            finding.title
        );
        assert!(finding.explanation.contains("little headroom"));
        assert_eq!(finding.deduction.as_ref().unwrap().points, 1.0);
    }

    #[test]
    fn comfortable_sensors_are_clean() {
        let sensors = vec![
            sensor("Package id 0", 55.0, SensorKind::Cpu),
            sensor("edge", 48.0, SensorKind::Gpu),
        ];
        let outcome = evaluate(&sensors);
        assert!(outcome.skipped.is_none());
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn the_worst_sensor_drives_one_finding_per_class() {
        let sensors = vec![
            sensor("Core 0", 60.0, SensorKind::Cpu),
            sensor("Core 1", 96.0, SensorKind::Cpu),
            sensor("Core 2", 92.0, SensorKind::Cpu),
            sensor("edge", 91.0, SensorKind::Gpu),
            sensor("junction", 88.0, SensorKind::Gpu),
        ];
        let outcome = evaluate(&sensors);
        assert_eq!(outcome.findings.len(), 2, "one per class at most");
        let cpu = &outcome.findings[0];
        assert!(cpu.title.contains("96°C"), "{}", cpu.title);
        assert!(
            cpu.explanation.contains("hottest of 3"),
            "{}",
            cpu.explanation
        );
        assert!(cpu.explanation.contains("Core 1"), "{}", cpu.explanation);
        let gpu = &outcome.findings[1];
        assert!(gpu.title.contains("91°C"), "{}", gpu.title);
        // Points stay capped by construction: 3 + 3 at most.
        let total: f32 = outcome
            .findings
            .iter()
            .map(|f| f.deduction.as_ref().unwrap().points)
            .sum();
        assert_eq!(total, 6.0);
    }

    #[test]
    fn a_maker_critical_limit_sets_the_lines_and_is_named() {
        // 86 with a 100 limit is warm (20 under), not hot.
        let sensors = vec![sensor_with_crit("Tctl", 86.0, 100.0, SensorKind::Cpu)];
        let outcome = evaluate(&sensors);
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.severity, Severity::Low);
        assert!(
            finding.explanation.contains("critical limit at 100°C"),
            "{}",
            finding.explanation
        );
    }

    #[test]
    fn drive_sensors_alone_skip_instead_of_scoring_twice() {
        let sensors = vec![sensor("Composite", 70.0, SensorKind::Drive)];
        let outcome = evaluate(&sensors);
        assert_eq!(
            outcome.skipped.as_deref(),
            Some("no processor or graphics temperature sensors were readable")
        );
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn no_sensors_at_all_skips_with_the_exact_reason() {
        let outcome = evaluate(&[]);
        assert_eq!(
            outcome.skipped.as_deref(),
            Some("no processor or graphics temperature sensors were readable")
        );
    }

    #[test]
    fn other_sensors_do_not_score_or_block_the_skip() {
        let sensors = vec![
            sensor("Board", 95.0, SensorKind::Other),
            sensor("Package id 0", 50.0, SensorKind::Cpu),
        ];
        let outcome = evaluate(&sensors);
        assert!(outcome.skipped.is_none());
        assert!(
            outcome.findings.is_empty(),
            "a hot board sensor alone scores nothing"
        );
    }

    #[test]
    fn a_hot_drive_next_to_a_hot_processor_scores_only_the_processor() {
        let sensors = vec![
            sensor("Composite", 70.0, SensorKind::Drive),
            sensor("Package id 0", 95.0, SensorKind::Cpu),
        ];
        let outcome = evaluate(&sensors);
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].id, "hardware-heat-cpu");
    }
}
