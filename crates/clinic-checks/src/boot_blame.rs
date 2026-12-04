//! Boot blame: which services slow your boot, and which are safe to disable.
//!
//! This is the diagnosis cleaners do not do: `systemd-analyze blame` output
//! translated into plain verdicts with reasons.

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Impact,
    Safety, ScoreCategory, Severity,
};

pub struct BootBlameCheck;

/// Knowledge base entry: (unit, what it does, when it is safe to disable).
struct Verdict {
    unit: &'static str,
    what: &'static str,
    safe_if: &'static str,
}

const KNOWLEDGE_BASE: &[Verdict] = &[
    Verdict {
        unit: "cups.service",
        what: "the printing system",
        safe_if: "you have no printer",
    },
    Verdict {
        unit: "cups-browsed.service",
        what: "network printer discovery",
        safe_if: "you have no network printer",
    },
    Verdict {
        unit: "bluetooth.service",
        what: "Bluetooth support",
        safe_if: "you never pair Bluetooth devices",
    },
    Verdict {
        unit: "ModemManager.service",
        what: "mobile broadband modem support",
        safe_if: "you have no 3G/4G modem (most desktops and laptops)",
    },
    Verdict {
        unit: "avahi-daemon.service",
        what: "local network service discovery (mDNS)",
        safe_if: "you do not use AirPrint, Chromecast discovery or .local names",
    },
    Verdict {
        unit: "NetworkManager-wait-online.service",
        what: "waiting for the network before finishing boot",
        safe_if: "nothing at boot needs the network immediately (true for most desktops)",
    },
    Verdict {
        unit: "snapd.service",
        what: "the Snap package daemon",
        safe_if: "you do not use Snap packages",
    },
    Verdict {
        unit: "plymouth-quit-wait.service",
        what: "waiting for the boot splash screen to finish",
        safe_if: "you do not use the Plymouth splash screen",
    },
    Verdict {
        unit: "accounts-daemon.service",
        what: "the user account service for login screens",
        safe_if: "you log in on a TTY or a minimal window manager without a display manager",
    },
    Verdict {
        unit: "thermald.service",
        what: "Intel thermal management",
        safe_if: "your machine is not an Intel laptop that runs hot (keep it if unsure)",
    },
    Verdict {
        unit: "wpa_supplicant.service",
        what: "Wi-Fi authentication",
        safe_if: "this machine never uses Wi-Fi (wired desktops)",
    },
    Verdict {
        unit: "systemd-networkd-wait-online.service",
        what: "waiting for networkd interfaces to come up",
        safe_if: "nothing at boot needs the network immediately",
    },
];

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
            if let Some(v) = KNOWLEDGE_BASE.iter().find(|v| v.unit == unit) {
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
    parse_boot_time(&out.stdout)
}

/// Parse "Startup finished in 3.1s (firmware) + 2.0s (loader) + ... = 24.5s".
fn parse_boot_time(stdout: &str) -> Option<f64> {
    let line = stdout.lines().next()?;
    let (_, total) = line.rsplit_once('=')?;
    parse_duration(total.trim())
}

/// Parse blame lines: "  6.123s cups.service" / "1min 2.345s foo.service".
fn parse_blame(stdout: &str) -> Vec<(String, f64)> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // Unit is the last whitespace-separated token.
        let (dur_part, unit) = match line.rsplit_once(char::is_whitespace) {
            Some((d, u)) => (d.trim(), u.trim()),
            None => continue,
        };
        if !unit.contains('.') {
            continue;
        }
        if let Some(secs) = parse_duration(dur_part) {
            out.push((unit.to_string(), secs));
        }
    }
    out
}

/// Parse systemd durations: "6.123s", "1min 2.345s", "500ms", "1h 2min".
fn parse_duration(s: &str) -> Option<f64> {
    let mut total = 0.0f64;
    let mut any = false;
    for part in s.split_whitespace() {
        let (v, mult) = if let Some(v) = part.strip_suffix("min") {
            (v, 60.0)
        } else if let Some(v) = part.strip_suffix("ms") {
            (v, 0.001)
        } else if let Some(v) = part.strip_suffix("us") {
            (v, 0.000_001)
        } else if let Some(v) = part.strip_suffix('h') {
            (v, 3600.0)
        } else {
            (part.strip_suffix('s')?, 1.0)
        };
        total += v.parse::<f64>().ok()? * mult;
        any = true;
    }
    if any {
        Some(total)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_blame_lines() {
        let s = "  6.123s cups.service\n  1min 2.345s snapd.service\n    500ms dbus.service\n  12.0s NetworkManager-wait-online.service\n";
        let b = parse_blame(s);
        assert_eq!(b.len(), 4);
        assert_eq!(b[0], ("cups.service".to_string(), 6.123));
        assert!((b[1].1 - 62.345).abs() < 0.001);
        assert!((b[2].1 - 0.5).abs() < 0.001);
    }

    #[test]
    fn parses_boot_time() {
        let s = "Startup finished in 3.112s (firmware) + 2.001s (loader) + 4.5s (kernel) + 14.9s (userspace) = 24.513s\n";
        assert!((parse_boot_time(s).unwrap() - 24.513).abs() < 0.001);
        assert!((parse_duration("1h 2min 3s").unwrap() - 3723.0).abs() < 0.001);
    }
}
