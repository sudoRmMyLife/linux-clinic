//! Disk pressure: filesystem fullness and inode exhaustion.

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct DiskPressureCheck;

impl Check for DiskPressureCheck {
    fn id(&self) -> &'static str {
        "disk-pressure"
    }

    fn family(&self) -> Family {
        Family::Disk
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let mut findings = Vec::new();
        let mut seen: Vec<(u64, u64)> = Vec::new();

        for (label, path) in [
            ("root filesystem", std::path::Path::new("/")),
            ("home filesystem", ctx.home.as_path()),
        ] {
            let (total, used, pct) = match sys::fs_usage(path) {
                Some(v) => v,
                None => continue,
            };
            if seen.contains(&(total, used)) {
                continue; // same filesystem as before
            }
            seen.push((total, used));
            if pct < 70.0 {
                continue;
            }
            let points = points_for_pct(pct);
            let severity = if pct >= 95.0 {
                Severity::Critical
            } else if pct >= 90.0 {
                Severity::High
            } else if pct >= 85.0 {
                Severity::Medium
            } else {
                Severity::Low
            };
            findings.push(
                Finding::new(
                    format!("disk-pressure-{}", label.replace(' ', "-")),
                    self.id(),
                    Family::Disk,
                    format!("{} is {:.0}% full", label, pct),
                    format!(
                        "{} of {} used. Filesystems get slower and more fragile as they \
                         fill; past 90% many programs start failing in odd ways. The \
                         disk findings in this report (journal, caches, artifacts, \
                         Docker) are the fastest way back to breathing room.",
                        sys::human_bytes(used),
                        sys::human_bytes(total)
                    ),
                    severity,
                )
                .with_deduction(Deduction::new(
                    ScoreCategory::DiskPressure,
                    points,
                    format!("{} {:.0}% full", label, pct),
                )),
            );

            if let Some(ipct) = sys::inode_usage(path) {
                if ipct >= 80.0 {
                    findings.push(
                        Finding::new(
                            format!("inode-pressure-{}", label.replace(' ', "-")),
                            self.id(),
                            Family::Disk,
                            format!("{} inodes are {:.0}% used", label, ipct),
                            "Inodes are the filesystem's file slots. Running out of inodes \
                             means \"no space left\" errors even with gigabytes free. The \
                             usual culprit is millions of tiny files (caches, node_modules, \
                             mail spools)."
                                .to_string(),
                            if ipct >= 95.0 {
                                Severity::High
                            } else {
                                Severity::Medium
                            },
                        )
                        .with_deduction(Deduction::new(
                            ScoreCategory::DiskPressure,
                            if ipct >= 95.0 { 8.0 } else { 4.0 },
                            format!("{} inodes {:.0}% used", label, ipct),
                        )),
                    );
                }
            }
        }

        if findings.is_empty() {
            CheckOutcome::clean()
        } else {
            CheckOutcome::findings(findings)
        }
    }
}

fn points_for_pct(pct: f64) -> f32 {
    if pct >= 95.0 {
        20.0
    } else if pct >= 90.0 {
        15.0
    } else if pct >= 85.0 {
        10.0
    } else if pct >= 80.0 {
        6.0
    } else if pct >= 75.0 {
        3.0
    } else {
        1.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn points_scale() {
        assert_eq!(points_for_pct(96.0), 20.0);
        assert_eq!(points_for_pct(91.0), 15.0);
        assert_eq!(points_for_pct(86.0), 10.0);
        assert_eq!(points_for_pct(81.0), 6.0);
        assert_eq!(points_for_pct(76.0), 3.0);
        assert_eq!(points_for_pct(71.0), 1.0);
    }
}
