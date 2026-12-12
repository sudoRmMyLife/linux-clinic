//! Log rotation: will the logs the machine promises
//! to rotate actually rotate?
//!
//! The journal check weighs the journal the machine
//! keeps; this check judges the rotation rules for
//! the plain log files beside it. /etc/logrotate.conf
//! and the snippets it includes from /etc/logrotate.d
//! name the logs to rotate and how, and they go stale
//! quietly: a service is removed or its log moves and
//! the snippet still names the old path, an include
//! or an `olddir` folder is deleted, two snippets
//! claim the same log, a rotate script names a helper
//! that was uninstalled. Without `missingok`,
//! logrotate errors on the stale path at every run
//! and the rotation does not happen, so the log that
//! replaced it grows without bound until the disk
//! complains. clinic-core's logrotate module reads
//! the configuration the way logrotate reads it and
//! judges every named path against the files that
//! exist; this check scores the provable faults in
//! the Disk category, because an unrotated log lands
//! on the disk.
//!
//! Report only, on purpose. The repairs are small
//! edits to files packages own, or restoring a folder
//! or helper, and which side is wrong (the rule or
//! the missing path) is the owner's call: a log that
//! moved wants the rule repointed, a log that is
//! legitimately sometimes absent wants `missingok`,
//! and a service that is gone wants its snippet
//! removed. The clinic names each fault and the exact
//! routes, and changes nothing. Log contents are
//! never read.

use clinic_core::logrotate::{collect_logrotate, LogrotateState, LogrotateSummary};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct LogrotateCheck;

impl Check for LogrotateCheck {
    fn id(&self) -> &'static str {
        "logrotate"
    }

    fn family(&self) -> Family {
        Family::Disk
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        self.run_with(&collect_logrotate())
    }
}

impl LogrotateCheck {
    fn run_with(&self, summary: &LogrotateSummary) -> CheckOutcome {
        match summary.state {
            LogrotateState::Unknown => CheckOutcome::skipped(summary.detail.clone()),
            LogrotateState::Healthy if summary.files_total == 0 => {
                CheckOutcome::skipped(summary.detail.clone())
            }
            LogrotateState::Healthy => CheckOutcome::clean(),
            LogrotateState::Broken => {
                let count = summary.fault_count();
                let points = (2.5 + 0.5 * (count.saturating_sub(1) as f32)).min(4.5);
                let title = format!(
                    "Logs that are not rotating as written: {} logrotate {}",
                    count,
                    if count == 1 { "fault" } else { "faults" }
                );
                let mut lines: Vec<String> =
                    summary.faults.iter().map(|f| f.detail.clone()).collect();
                if summary.hidden_faults > 0 {
                    lines.push(format!(
                        "...and {} more in the same state.",
                        summary.hidden_faults
                    ));
                }
                let explanation = format!(
                    "{}\n{}\n\
                     Repair routes, by kind: for a missing log path, find where the log lives now (the service's own configuration names it) and point the block at that path; if the log is legitimately sometimes absent, add `missingok` to the block so logrotate stops erroring on it; if the service is gone for good, remove its snippet so the rule stops promising a rotation nobody needs. For a missing include, restore the file or folder it names, or delete the include line if the rules it loaded are no longer wanted. For a missing olddir folder, create the folder with the ownership the log itself carries, or point `olddir` at a folder that exists. For a duplicate log path, keep the block whose rules you want and remove the path from the other, because logrotate refuses the duplicate and one rule silently does not apply. For a rotate script program that is missing or cannot run, restore or reinstall the helper, point the script at its new path, or make it executable with `sudo chmod +x`. For snippets with no main configuration, restore /etc/logrotate.conf (reinstalling the logrotate package brings the stock one back, with its `include /etc/logrotate.d` line). For a block or script that was never closed, open the file at that line and give it the closing brace or `endscript` it is missing. After editing, `sudo logrotate --debug /etc/logrotate.conf` shows what logrotate would do without rotating anything, and `sudo logrotate --force /etc/logrotate.conf` runs one rotation now to prove the rules work.\n\
                     These rules run on a schedule, usually daily, so each fault above is a rotation that fails in silence however long the file has sat there looking right, and the log it names grows until something else complains. This is report only: the clinic does not edit the logrotate configuration itself, because whether the rule or the missing path is the wrong side is your call, so it names each fault and the exact route and changes nothing. Run the repair above, then run the checkup again to confirm every named log path, include, and script program exists.",
                    summary.detail,
                    lines.join("\n")
                );
                let reason = if count == 1 {
                    "1 log that is not rotating as written".to_string()
                } else {
                    format!("{} logrotate faults", count)
                };
                let finding = Finding::new(
                    "logrotate",
                    self.id(),
                    Family::Disk,
                    title,
                    explanation,
                    Severity::Medium,
                )
                .with_deduction(Deduction::new(
                    ScoreCategory::DiskPressure,
                    points,
                    reason,
                ));
                CheckOutcome::findings(vec![finding])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::logrotate::{LogrotateFault, LogrotateFaultKind};

    fn summary(state: LogrotateState, faults: Vec<LogrotateFault>) -> LogrotateSummary {
        LogrotateSummary {
            state,
            faults,
            hidden_faults: 0,
            files_total: 2,
            blocks_total: 1,
            paths_total: 1,
            paths_checked: 1,
            paths_may_be_absent: 0,
            unjudgeable: 0,
            detail: "detail".to_string(),
        }
    }

    fn fault(kind: LogrotateFaultKind) -> LogrotateFault {
        LogrotateFault {
            kind,
            file: "/etc/logrotate.d/app".to_string(),
            line: Some(1),
            subject: Some("/var/log/gone.log".to_string()),
            detail:
                "Line 1 of /etc/logrotate.d/app rotates /var/log/gone.log, which does not exist."
                    .to_string(),
        }
    }

    #[test]
    fn healthy_configuration_is_clean_and_none_skips() {
        let check = LogrotateCheck;
        let out = check.run_with(&summary(LogrotateState::Healthy, vec![]));
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_none());

        let mut none = summary(LogrotateState::Healthy, vec![]);
        none.files_total = 0;
        let out = check.run_with(&none);
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_some());
    }

    #[test]
    fn unknown_skips_with_the_reason() {
        let out = LogrotateCheck.run_with(&summary(LogrotateState::Unknown, vec![]));
        assert!(out.findings.is_empty());
        assert_eq!(out.skipped.as_deref(), Some("detail"));
    }

    #[test]
    fn missing_log_is_medium_disk_report_only() {
        let out = LogrotateCheck.run_with(&summary(
            LogrotateState::Broken,
            vec![fault(LogrotateFaultKind::MissingLogPath)],
        ));
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.family, Family::Disk);
        assert!(f.fix.is_none(), "report only, no fix plan");
        assert!(f.explanation.contains("missingok"));
        assert!(f.explanation.contains("logrotate --debug"));
        assert!(f
            .explanation
            .contains("does not edit the logrotate configuration"));
        let deduction = f.deduction.as_ref().unwrap();
        assert_eq!(deduction.category, ScoreCategory::DiskPressure);
        assert_eq!(deduction.points, 2.5);
    }

    #[test]
    fn points_grow_capped() {
        let faults: Vec<LogrotateFault> = (0..12)
            .map(|_| fault(LogrotateFaultKind::MissingLogPath))
            .collect();
        let out = LogrotateCheck.run_with(&summary(LogrotateState::Broken, faults));
        assert_eq!(out.findings[0].deduction.as_ref().unwrap().points, 4.5);
    }
}
