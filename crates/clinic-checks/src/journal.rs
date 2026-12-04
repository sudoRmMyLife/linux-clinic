//! systemd journal size check.

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Impact,
    Safety, ScoreCategory, Severity,
};

pub struct JournalCheck;

impl Check for JournalCheck {
    fn id(&self) -> &'static str {
        "journal-size"
    }

    fn family(&self) -> Family {
        Family::Disk
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let size = match journal_size() {
            Some(s) => s,
            None => {
                return CheckOutcome::skipped("systemd journal not found (journalctl unavailable)")
            }
        };
        let t = &ctx.config.thresholds;
        if size < t.journal_min_report_bytes {
            return CheckOutcome::clean();
        }
        let cap_bytes = t.journal_cap_mb * 1024 * 1024;
        if size <= cap_bytes {
            // Under the cap the journal is healthy. Say so plainly, with
            // no deduction and no fix: nothing needs doing.
            return CheckOutcome::findings(vec![Finding::new(
                "journal-size",
                self.id(),
                Family::Disk,
                format!("System journal is {}", sys::human_bytes(size)),
                format!(
                    "systemd keeps logs of everything your system does. Yours is {}, within the {} cap, so it needs no treatment. The cap can be changed in the config file.",
                    sys::human_bytes(size),
                    sys::human_bytes(cap_bytes)
                ),
                Severity::Info,
            )]);
        }
        let excess_gb = size.saturating_sub(cap_bytes) as f64 / (1024.0 * 1024.0 * 1024.0);
        let points = (1.0 + excess_gb * 1.5).clamp(1.0, 6.0) as f32;

        let mut finding = Finding::new(
            "journal-size",
            self.id(),
            Family::Disk,
            format!("System journal is {}", sys::human_bytes(size)),
            format!(
                "systemd keeps logs of everything your system does. Yours has grown to {}, past the {} cap. \
                 Old logs are rarely useful; vacuuming to {} keeps recent history and frees the rest.",
                sys::human_bytes(size),
                sys::human_bytes(cap_bytes),
                sys::human_bytes(cap_bytes)
            ),
            if size > 2 * 1024 * 1024 * 1024 {
                Severity::Medium
            } else {
                Severity::Low
            },
        )
        .with_impact(Impact::bytes(size.saturating_sub(cap_bytes)))
        .with_deduction(Deduction::new(
            ScoreCategory::ReclaimableJunk,
            points,
            format!(
                "Journal is {} (cap {})",
                sys::human_bytes(size),
                sys::human_bytes(cap_bytes)
            ),
        ));

        finding = finding.with_fix(
            FixPlan::new(
                format!("Vacuum journal to {}", sys::human_bytes(cap_bytes)),
                Safety::Confirm,
                vec![FixStep::Command {
                    program: "journalctl".into(),
                    args: vec![format!("--vacuum-size={}M", t.journal_cap_mb)],
                    sudo: true,
                    description: "Delete archived journal entries beyond the cap".into(),
                    undo: None,
                }],
            )
            .with_warning("Vacuuming deletes archived logs permanently. Recent logs are kept."),
        );
        CheckOutcome::findings(vec![finding])
    }
}

/// Journal size via journalctl, falling back to measuring /var/log/journal.
fn journal_size() -> Option<u64> {
    if let Some(out) = sys::run_capture("journalctl", &["--disk-usage"]) {
        if out.success {
            if let Some(s) = parse_disk_usage(&out.stdout) {
                return Some(s);
            }
        }
    }
    let dir = std::path::Path::new("/var/log/journal");
    if dir.is_dir() {
        return Some(sys::dir_size(dir));
    }
    None
}

/// Parse "Archived and active journals take up 4.2G in the file system."
fn parse_disk_usage(stdout: &str) -> Option<u64> {
    for token in stdout.split_whitespace() {
        if let Some(s) = sys::parse_size(token) {
            // Journal sizes are at least kilobytes; ignore stray numbers.
            if s >= 1024 {
                return Some(s);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_journalctl_output() {
        let s = "Archived and active journals take up 4.2G in the file system.\n";
        let v = parse_disk_usage(s).unwrap();
        assert!(v > 4_000_000_000 && v < 4_600_000_000);
    }

    #[test]
    fn parses_megabytes() {
        let s = "Archived and active journals take up 512.0M in the file system.";
        assert_eq!(parse_disk_usage(s), Some(512 * 1024 * 1024));
    }
}
