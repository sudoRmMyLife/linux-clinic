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

    /// Total reclaimable bytes across findings.
    pub fn reclaimable_bytes(&self) -> u64 {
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

    for check in checks {
        if ctx.config.is_ignored(check.id()) {
            skipped.push(SkippedCheck {
                check_id: check.id().to_string(),
                reason: "ignored in config".to_string(),
            });
            continue;
        }
        let outcome = check.run(ctx);
        if let Some(reason) = outcome.skipped {
            skipped.push(SkippedCheck {
                check_id: check.id().to_string(),
                reason,
            });
        }
        findings.extend(outcome.findings);
    }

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

    let score = ScoreReport::compute(&findings);
    Report {
        generated_at_unix: ctx.now_unix,
        generated_at: sys::format_datetime(ctx.now_unix),
        distro: ctx.distro.clone(),
        score,
        findings,
        skipped,
        changes: Vec::new(),
    }
}
