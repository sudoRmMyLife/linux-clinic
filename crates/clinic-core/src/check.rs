//! The check trait and the checkup report.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::distro::DistroInfo;
use crate::finding::{Family, Finding};
use crate::scoring::ScoreReport;
use crate::sys;

/// Everything a check needs to examine the machine. Checks are read-only:
/// they inspect and diagnose; only the executor mutates.
pub struct CheckContext {
    pub home: PathBuf,
    pub config: Config,
    pub distro: DistroInfo,
    pub now_unix: u64,
}

impl CheckContext {
    pub fn system(config: Config) -> Self {
        CheckContext {
            home: sys::home_dir(),
            config,
            distro: DistroInfo::detect(),
            now_unix: sys::now_unix(),
        }
    }
}

/// What a check found, or why it could not run.
#[derive(Debug, Default)]
pub struct CheckOutcome {
    pub findings: Vec<Finding>,
    /// Set when the check could not run (missing tool, wrong distro...).
    /// Skipping is normal and never an error.
    pub skipped: Option<String>,
}

impl CheckOutcome {
    pub fn findings(findings: Vec<Finding>) -> Self {
        CheckOutcome {
            findings,
            skipped: None,
        }
    }

    pub fn skipped(reason: impl Into<String>) -> Self {
        CheckOutcome {
            findings: Vec::new(),
            skipped: Some(reason.into()),
        }
    }

    pub fn clean() -> Self {
        CheckOutcome::default()
    }
}

/// A single diagnostic check. One module per check in clinic-checks.
pub trait Check: Send + Sync {
    /// Stable id, e.g. "journal-size". Used in config ignore lists.
    fn id(&self) -> &'static str;
    fn family(&self) -> Family;
    /// Examine the machine. Must never panic on missing tools or odd
    /// environments: return `CheckOutcome::skipped` instead.
    fn run(&self, ctx: &CheckContext) -> CheckOutcome;
}

/// A check that was skipped, with the reason.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedCheck {
    pub check_id: String,
    pub reason: String,
}

/// The full checkup report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// JSON schema version for scripts and CI.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub generated_at: String,
    pub distro: DistroInfo,
    pub score: ScoreReport,
    pub findings: Vec<Finding>,
    pub skipped: Vec<SkippedCheck>,
    /// "What changed since last checkup" lines (empty on first run).
    #[serde(default)]
    pub changes: Vec<String>,
}

impl Report {
    pub fn findings_in_family(&self, family: Family) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|f| f.family == family)
            .collect()
    }

    pub fn finding(&self, id: &str) -> Option<&Finding> {
        self.findings.iter().find(|f| f.id == id)
    }

    /// Bytes that an offered fix can reclaim. Report-only findings are
    /// excluded so the headline number never promises space no treatment
    /// can free.
    pub fn reclaimable_bytes(&self) -> u64 {
        self.findings
            .iter()
            .filter(|f| f.fix.is_some())
            .filter_map(|f| f.impact.bytes)
            .sum()
    }

    /// Bytes mentioned by findings, including report-only observations.
    pub fn flagged_bytes(&self) -> u64 {
        self.findings.iter().filter_map(|f| f.impact.bytes).sum()
    }

    /// Total boot seconds flagged across findings.
    pub fn flagged_seconds(&self) -> f64 {
        self.findings.iter().filter_map(|f| f.impact.seconds).sum()
    }
}

/// Run all checks (minus config-ignored ones) and build the report.
/// Findings are sorted: severity descending, then impact descending.
pub fn run_checks(checks: &[Box<dyn Check>], ctx: &CheckContext) -> Report {
    let mut findings: Vec<Finding> = Vec::new();
    let mut skipped: Vec<SkippedCheck> = Vec::new();

    let outcomes: Vec<CheckOutcome> = std::thread::scope(|scope| {
        let handles: Vec<_> = checks
            .iter()
            .map(|check| {
                scope.spawn(move || {
                    if ctx.config.is_ignored(check.id()) {
                        return CheckOutcome::skipped("ignored in config");
                    }
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check.run(ctx)))
                        .unwrap_or_else(|_| {
                            CheckOutcome::skipped(
                                "check stopped unexpectedly; the rest of the checkup continued",
                            )
                        })
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle.join().unwrap_or_else(|_| {
                    CheckOutcome::skipped(
                        "check stopped unexpectedly; the rest of the checkup continued",
                    )
                })
            })
            .collect()
    });

    for (check, outcome) in checks.iter().zip(outcomes) {
        if let Some(reason) = outcome.skipped {
            skipped.push(SkippedCheck {
                check_id: check.id().to_string(),
                reason,
            });
        }
        findings.extend(outcome.findings);
    }

    // A fix whose paths are not valid UTF-8 cannot be recorded in the
    // undo log or the JSON report. Drop the fix, keep the finding, and
    // say why in plain words.
    for finding in &mut findings {
        if let Some(plan) = &finding.fix {
            if !plan.paths_are_utf8() {
                finding.fix = None;
                finding.explanation.push_str(
                    " No automatic fix is offered here because a path involved is not valid UTF-8, so the clinic could not record the fix safely for undo. The path can still be handled by hand.",
                );
            }
        }
    }

    dedup_finding_ids(&mut findings);

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| {
                b.impact
                    .bytes
                    .unwrap_or(0)
                    .cmp(&a.impact.bytes.unwrap_or(0))
            })
            .then_with(|| {
                b.impact
                    .seconds
                    .unwrap_or(0.0)
                    .partial_cmp(&a.impact.seconds.unwrap_or(0.0))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });

    let score = ScoreReport::compute_with_weights(&findings, &|c| ctx.config.weight_for(c));
    Report {
        schema_version: default_schema_version(),
        generated_at_unix: ctx.now_unix,
        generated_at: sys::format_datetime_z(ctx.now_unix),
        distro: ctx.distro.clone(),
        score,
        findings,
        skipped,
        changes: Vec::new(),
    }
}

fn default_schema_version() -> u32 {
    1
}

/// Finding ids are lookup keys for `clinic fix <id>` and must be unique.
/// Checks can collide (the same port on IPv4 and IPv6, slug truncation),
/// so later duplicates get a numeric suffix.
fn dedup_finding_ids(findings: &mut [Finding]) {
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for f in findings.iter_mut() {
        let count = seen.entry(f.id.clone()).or_insert(0);
        *count += 1;
        if *count > 1 {
            f.id = format!("{}-{}", f.id, count);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Family, Impact, Severity};
    use crate::fix::{FixPlan, Safety};

    struct PanicCheck;

    impl Check for PanicCheck {
        fn id(&self) -> &'static str {
            "panic-check"
        }

        fn family(&self) -> Family {
            Family::Disk
        }

        fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
            panic!("test panic");
        }
    }

    #[test]
    fn duplicate_finding_ids_get_suffixes() {
        let mk = |id: &str| {
            Finding::new(
                id.to_string(),
                "test",
                Family::Hygiene,
                "t".to_string(),
                "e".to_string(),
                Severity::Info,
            )
        };
        let mut findings = vec![mk("risky-port-6379"), mk("risky-port-6379"), mk("other")];
        dedup_finding_ids(&mut findings);
        assert_eq!(findings[0].id, "risky-port-6379");
        assert_eq!(findings[1].id, "risky-port-6379-2");
        assert_eq!(findings[2].id, "other");
    }

    #[test]
    fn panicking_check_is_skipped() {
        let ctx = CheckContext {
            home: PathBuf::from("/tmp"),
            config: Config::default(),
            distro: DistroInfo::detect(),
            now_unix: 1_700_000_000,
        };
        let checks: Vec<Box<dyn Check>> = vec![Box::new(PanicCheck)];
        let report = run_checks(&checks, &ctx);
        assert_eq!(report.schema_version, 1);
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(report.skipped[0].check_id, "panic-check");
    }

    #[test]
    fn reclaimable_counts_only_fixable_findings() {
        let report = Report {
            schema_version: 1,
            generated_at_unix: 0,
            generated_at: String::new(),
            distro: DistroInfo::detect(),
            score: ScoreReport::compute(&[]),
            findings: vec![
                Finding::new("report-only", "x", Family::Disk, "t", "e", Severity::Low)
                    .with_impact(Impact::bytes(100)),
                Finding::new("fixable", "x", Family::Disk, "t", "e", Severity::Low)
                    .with_impact(Impact::bytes(40))
                    .with_fix(FixPlan::new("Fix", Safety::Safe, vec![])),
            ],
            skipped: vec![],
            changes: vec![],
        };
        assert_eq!(report.reclaimable_bytes(), 40);
        assert_eq!(report.flagged_bytes(), 140);
    }
}
