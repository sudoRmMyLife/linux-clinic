//! Finding model: the unit of diagnosis.
//!
//! A `Finding` is one thing the doctor noticed: what it is, why it matters,
//! what it costs (bytes or seconds), how many health-score points it deducts
//! (always with a human reason), and optionally a `FixPlan` to treat it.

use serde::{Deserialize, Serialize};

use crate::fix::FixPlan;

/// Which family of checkup a finding belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Family {
    Disk,
    Boot,
    Services,
    Hygiene,
    Packages,
}

impl Family {
    pub fn label(&self) -> &'static str {
        match self {
            Family::Disk => "Disk",
            Family::Boot => "Boot",
            Family::Services => "Services",
            Family::Hygiene => "Hygiene",
            Family::Packages => "Packages",
        }
    }

    pub fn all() -> [Family; 5] {
        [
            Family::Disk,
            Family::Boot,
            Family::Services,
            Family::Hygiene,
            Family::Packages,
        ]
    }
}

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// The measurable cost of a finding.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct Impact {
    /// Bytes that could be reclaimed (or are at risk).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// Seconds of boot / wait time involved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seconds: Option<f64>,
}

impl Impact {
    pub fn bytes(b: u64) -> Self {
        Impact {
            bytes: Some(b),
            seconds: None,
        }
    }

    pub fn seconds(s: f64) -> Self {
        Impact {
            bytes: None,
            seconds: Some(if s.is_finite() && s > 0.0 { s } else { 0.0 }),
        }
    }
}

/// Score categories and their weights. Weights sum to 100.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScoreCategory {
    DiskPressure,
    Boot,
    FailedServices,
    ReclaimableJunk,
    Hygiene,
    PackageFreshness,
}

impl ScoreCategory {
    pub fn weight(&self) -> f32 {
        match self {
            ScoreCategory::DiskPressure => 25.0,
            ScoreCategory::Boot => 20.0,
            ScoreCategory::FailedServices => 20.0,
            ScoreCategory::ReclaimableJunk => 15.0,
            ScoreCategory::Hygiene => 10.0,
            ScoreCategory::PackageFreshness => 10.0,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            ScoreCategory::DiskPressure => "Disk pressure",
            ScoreCategory::Boot => "Boot time",
            ScoreCategory::FailedServices => "Failed services",
            ScoreCategory::ReclaimableJunk => "Reclaimable junk",
            ScoreCategory::Hygiene => "Hygiene",
            ScoreCategory::PackageFreshness => "Package freshness",
        }
    }

    /// Stable config key, e.g. `disk-pressure`.
    pub fn key(&self) -> &'static str {
        match self {
            ScoreCategory::DiskPressure => "disk-pressure",
            ScoreCategory::Boot => "boot",
            ScoreCategory::FailedServices => "failed-services",
            ScoreCategory::ReclaimableJunk => "reclaimable-junk",
            ScoreCategory::Hygiene => "hygiene",
            ScoreCategory::PackageFreshness => "package-freshness",
        }
    }

    pub fn all() -> [ScoreCategory; 6] {
        [
            ScoreCategory::DiskPressure,
            ScoreCategory::Boot,
            ScoreCategory::FailedServices,
            ScoreCategory::ReclaimableJunk,
            ScoreCategory::Hygiene,
            ScoreCategory::PackageFreshness,
        ]
    }
}

/// Points deducted from the health score, always with a stated reason.
/// Transparency is the point: no deduction without an explanation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Deduction {
    pub category: ScoreCategory,
    /// Points deducted (positive number, capped at the category weight).
    pub points: f32,
    /// Human-readable reason, e.g. "Journal is 4.2 GB (cap 500 MB)".
    pub reason: String,
}

impl Deduction {
    pub fn new(category: ScoreCategory, points: f32, reason: impl Into<String>) -> Self {
        Deduction {
            category,
            points: if points.is_finite() {
                points.max(0.0)
            } else {
                0.0
            },
            reason: reason.into(),
        }
    }
}

/// One diagnosed issue (or observation).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Stable unique id, e.g. "journal-size" or "boot-blame-cups.service".
    /// Used by `clinic fix <id>`.
    pub id: String,
    /// Id of the check that produced this finding.
    pub check_id: String,
    pub family: Family,
    /// Short headline, e.g. "System journal is 4.2 GB".
    pub title: String,
    /// Plain-language explanation: what it is, why it matters.
    pub explanation: String,
    pub severity: Severity,
    pub impact: Impact,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deduction: Option<Deduction>,
    /// Treatment, if one is safe to offer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<FixPlan>,
}

impl Finding {
    pub fn new(
        id: impl Into<String>,
        check_id: impl Into<String>,
        family: Family,
        title: impl Into<String>,
        explanation: impl Into<String>,
        severity: Severity,
    ) -> Self {
        Finding {
            id: id.into(),
            check_id: check_id.into(),
            family,
            title: title.into(),
            explanation: explanation.into(),
            severity,
            impact: Impact::default(),
            deduction: None,
            fix: None,
        }
    }

    pub fn with_impact(mut self, impact: Impact) -> Self {
        self.impact = impact;
        self
    }

    pub fn with_deduction(mut self, deduction: Deduction) -> Self {
        self.deduction = Some(deduction);
        self
    }

    pub fn with_fix(mut self, fix: FixPlan) -> Self {
        self.fix = Some(fix);
        self
    }
}
