//! Boot blame: which services slow your boot, and which are safe to disable.
//!
//! This is the diagnosis cleaners do not do: `systemd-analyze blame` output
//! translated into plain verdicts with reasons.

use clinic_core::boot::{parse_blame, parse_boot_total_seconds, unit_verdict};
use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Impact,
    Safety, ScoreCategory, Severity,
};

pub struct BootBlameCheck;

impl Check for BootBlameCheck {
    fn id(&self) -> &'static str {
        "boot-blame"
    }

    fn family(&self) -> Family {
        Family::Boot
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let blame_out = match sys::run_capture("systemd-analyze", &["blame"]) {
            Some(o) if o.success => o,
            _ => return CheckOutcome::skipped("systemd-analyze unavailable"),
        };
        let blame = parse_blame(&blame_out.stdout);
        if blame.is_empty() {
            return CheckOutcome::skipped("no boot timing data (container or non-systemd init?)");
        }

        let mut findings = Vec::new();

        // Verdict findings for known units.
        for (unit, secs) in &blame {
            if *secs < 1.0 {
                continue;
            }
            if let Some(v) = unit_verdict(unit) {
                let points = (*secs * 0.4).clamp(0.5, 5.0) as f32;
                // Only enabled units can be disabled. Static and
                // socket-activated units make `systemctl disable` fail
                // (and the promised undo with it), so they get the
                // diagnosis without a fix that cannot work.
                let state = unit_enablement(unit);
                let mut finding = Finding::new(
                    format!("boot-blame-{}", unit),
                    self.id(),
                    Family::Boot,
                    format!("{} adds {} to boot", unit, sys::human_seconds(*secs)),
                    format!(
                        "{} is {}. It is safe to disable if {}.{}",
                        unit,
                        v.what,
                        v.safe_if,
                        match state.as_str() {
                            "enabled" => {
                                " Disabling is fully reversible: `clinic undo` re-enables it."
                            }
                            "static" => {
                                " This unit is static (started by other units, not enabled directly), so the clinic offers no disable fix for it."
                            }
                            _ => {
                                " This unit is not currently enabled, so there is no disable fix to offer."
                            }
                        }
                    ),
                    if *secs >= 5.0 {
                        Severity::Medium
                    } else {
                        Severity::Low
                    },
                )
                .with_impact(Impact::seconds(*secs))
                .with_deduction(Deduction::new(
                    ScoreCategory::Boot,
                    points,
                    format!("{} adds {} to boot", unit, sys::human_seconds(*secs)),
                ));
                if state == "enabled" {
                    finding = finding.with_fix(FixPlan::new(
                        format!("Disable {}", unit),
                        Safety::Confirm,
                        vec![FixStep::Command {
                            program: "systemctl".into(),
                            args: vec!["disable".into(), "--now".into(), unit.clone()],
                            sudo: true,
                            description: format!("Disable and stop {}", unit),
                            undo: Some(Box::new(FixStep::Command {
                                program: "systemctl".into(),
                                args: vec!["enable".into(), "--now".into(), unit.clone()],
                                sudo: true,
                                description: format!("Re-enable {}", unit),
                                undo: None,
                            })),
                        }],
                    ));
                }
                findings.push(finding);
            }
        }

        // Total boot time finding.
        if let Some(total) = boot_total_seconds() {
            if total > 45.0 {
                let points = ((total - 45.0) * 0.15).clamp(1.0, 6.0) as f32;
                let top: Vec<String> = blame
                    .iter()
                    .take(5)
                    .map(|(u, s)| format!("{} ({})", u, sys::human_seconds(*s)))
                    .collect();
                findings.push(
                    Finding::new(
                        "boot-total",
                        self.id(),
                        Family::Boot,
                        format!("Boot takes {}", sys::human_seconds(total)),
                        format!(
                            "Your system needs {} to finish booting. The slowest units \
                             are: {}. The clinic flags the ones that are safe to disable; \
                             the rest are usually doing real work (disk encryption, \
                             network, display manager).",
                            sys::human_seconds(total),
                            top.join(", ")
                        ),
                        Severity::Medium,
                    )
                    .with_impact(Impact::seconds(total))
                    .with_deduction(Deduction::new(
                        ScoreCategory::Boot,
                        points,
                        format!("Boot takes {}", sys::human_seconds(total)),
                    )),
                );
            }
        }

        if findings.is_empty() {
            CheckOutcome::clean()
        } else {
            CheckOutcome::findings(findings)
        }
    }
}

/// `systemctl is-enabled` state: enabled, disabled, static, masked...
fn unit_enablement(unit: &str) -> String {
    match sys::run_capture("systemctl", &["is-enabled", unit]) {
        Some(out) => out.stdout.trim().to_string(),
        None => String::new(),
    }
}

fn boot_total_seconds() -> Option<f64> {
    let out = sys::run_capture("systemd-analyze", &["time"])?;
    if !out.success {
        return None;
    }
    parse_boot_total_seconds(&out.stdout)
}

#[cfg(test)]
mod tests {
    use clinic_core::boot::{parse_blame, parse_boot_total_seconds, parse_systemd_duration};

    #[test]
    fn blame_and_total_parse_through_core() {
        // The parsers live in clinic-core now, shared with the
        // `clinic boot` tool; this pins the shapes the check
        // relies on.
        let s = "  6.123s cups.service\n  1min 2.345s snapd.service\n    500ms dbus.service\n  12.0s NetworkManager-wait-online.service\n";
        let b = parse_blame(s);
        assert_eq!(b.len(), 4);
        assert_eq!(b[0].0, "snapd.service");
        assert!((b[0].1 - 62.345).abs() < 0.001);
        let t = "Startup finished in 3.112s (firmware) + 2.001s (loader) + 4.5s (kernel) + 14.9s (userspace) = 24.513s\n";
        assert!((parse_boot_total_seconds(t).unwrap() - 24.513).abs() < 0.001);
        assert!((parse_systemd_duration("1h 2min 3s").unwrap() - 3723.0).abs() < 0.001);
    }
}
