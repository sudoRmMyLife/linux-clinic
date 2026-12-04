//! The health score: 0–100, weighted by category, fully explainable.
//!
//! Every point deducted names its reason. A score the user cannot audit is
//! manufactured urgency; a score that shows its work is a diagnosis.

use serde::{Deserialize, Serialize};

use crate::finding::{Finding, ScoreCategory};

/// Penguin mood bands for the score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mood {
    Thriving,
    Healthy,
    Sluggish,
    Critical,
}

impl Mood {
    pub fn from_score(total: u8) -> Mood {
        match total {
            90..=100 => Mood::Thriving,
            70..=89 => Mood::Healthy,
            45..=69 => Mood::Sluggish,
            _ => Mood::Critical,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Mood::Thriving => "Thriving",
            Mood::Healthy => "Healthy",
            Mood::Sluggish => "Sluggish",
            Mood::Critical => "Critical",
        }
    }

    pub fn blurb(&self) -> &'static str {
        match self {
            Mood::Thriving => "Your penguin is in great shape.",
            Mood::Healthy => "Your penguin is doing well; a few small treatments would help.",
            Mood::Sluggish => "Your penguin is carrying extra weight. Time for treatment.",
            Mood::Critical => "Your penguin needs care now. Start with the top findings.",
        }
    }
}

/// One stated reason for a deduction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeductionReason {
    pub finding_id: String,
    pub points: f32,
    pub reason: String,
}

/// Per-category score breakdown.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryScore {
    pub category: ScoreCategory,
    pub weight: f32,
    pub deducted: f32,
    pub reasons: Vec<DeductionReason>,
}

impl CategoryScore {
    pub fn remaining(&self) -> f32 {
        (self.weight - self.deducted).max(0.0)
    }
}

/// The full score report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreReport {
    pub total: u8,
    pub mood: Mood,
    pub categories: Vec<CategoryScore>,
}

impl ScoreReport {
    /// Compute the score from findings. Deductions are capped per category
    /// at the category weight, so one bad area cannot zero the whole score.
    /// Reason points are allocated against the cap, so the listed reasons
    /// always add up to the category deduction.
    pub fn compute(findings: &[Finding]) -> ScoreReport {
        Self::compute_with_weights(findings, &|c| c.weight())
    }

    pub fn compute_with_weights(
        findings: &[Finding],
        weight_for: &dyn Fn(ScoreCategory) -> f32,
    ) -> ScoreReport {
        let mut categories: Vec<CategoryScore> = ScoreCategory::all()
            .iter()
            .map(|c| CategoryScore {
                category: *c,
                weight: sanitize_weight(weight_for(*c)),
                deducted: 0.0,
                reasons: Vec::new(),
            })
            .collect();

        for f in findings {
            if let Some(d) = &f.deduction {
                if let Some(cat) = categories.iter_mut().find(|c| c.category == d.category) {
                    let raw = if d.points.is_finite() {
                        d.points.max(0.0)
                    } else {
                        0.0
                    };
                    let remaining = (cat.weight - cat.deducted).max(0.0);
                    let allocated = raw.min(remaining);
                    let mut reason = d.reason.clone();
                    if allocated < raw {
                        reason.push_str(" (category cap reached)");
                    }
                    cat.deducted += allocated;
                    cat.reasons.push(DeductionReason {
                        finding_id: f.id.clone(),
                        points: allocated,
                        reason,
                    });
                }
            }
        }

        let total_weight: f32 = categories.iter().map(|c| c.weight).sum();
        let total_deducted: f32 = categories.iter().map(|c| c.deducted).sum();
        let total = if total_weight > 0.0 {
            // Floor, not round: any deduction, however small, must move
            // the score below 100. A perfect score means no deductions.
            ((total_weight - total_deducted) / total_weight * 100.0)
                .floor()
                .clamp(0.0, 100.0) as u8
        } else {
            100
        };
        ScoreReport {
            total,
            mood: Mood::from_score(total),
            categories,
        }
    }

    pub fn category(&self, c: ScoreCategory) -> Option<&CategoryScore> {
        self.categories.iter().find(|x| x.category == c)
    }
}

fn sanitize_weight(weight: f32) -> f32 {
    if weight.is_finite() {
        weight.clamp(0.0, 100.0)
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Deduction, Family, Severity};

    fn finding(id: &str, cat: ScoreCategory, points: f32) -> Finding {
        Finding::new(id, "test", Family::Disk, "t", "e", Severity::Low)
            .with_deduction(Deduction::new(cat, points, format!("reason for {}", id)))
    }

    #[test]
    fn perfect_score_when_no_findings() {
        let s = ScoreReport::compute(&[]);
        assert_eq!(s.total, 100);
        assert_eq!(s.mood, Mood::Thriving);
    }

    #[test]
    fn small_deduction_moves_score_below_100() {
        let findings = vec![finding("a", ScoreCategory::ReclaimableJunk, 0.5)];
        let s = ScoreReport::compute(&findings);
        assert_eq!(s.total, 99);
    }

    #[test]
    fn deductions_capped_at_category_weight() {
        let findings = vec![
            finding("a", ScoreCategory::Hygiene, 8.0),
            finding("b", ScoreCategory::Hygiene, 8.0),
        ];
        let s = ScoreReport::compute(&findings);
        // Hygiene weight is 10, so 16 raw points cap at 10.
        assert_eq!(s.total, 90);
        let cat = s.category(ScoreCategory::Hygiene).unwrap();
        assert_eq!(cat.deducted, 10.0);
        assert_eq!(cat.reasons.len(), 2);
        let listed: f32 = cat.reasons.iter().map(|r| r.points).sum();
        assert_eq!(listed, cat.deducted);
        assert!(cat.reasons[1].reason.contains("category cap reached"));
    }

    #[test]
    fn custom_weights_scale_to_100() {
        let findings = vec![finding("a", ScoreCategory::Boot, 5.0)];
        let s = ScoreReport::compute_with_weights(&findings, &|c| match c {
            ScoreCategory::Boot => 50.0,
            _ => 0.0,
        });
        assert_eq!(s.total, 90);
    }

    #[test]
    fn every_deduction_carries_a_reason() {
        let findings = vec![finding("a", ScoreCategory::Boot, 5.0)];
        let s = ScoreReport::compute(&findings);
        assert_eq!(s.total, 95);
        let cat = s.category(ScoreCategory::Boot).unwrap();
        assert_eq!(cat.reasons[0].reason, "reason for a");
        assert_eq!(cat.reasons[0].finding_id, "a");
    }

    #[test]
    fn mood_bands() {
        assert_eq!(Mood::from_score(100), Mood::Thriving);
        assert_eq!(Mood::from_score(90), Mood::Thriving);
        assert_eq!(Mood::from_score(89), Mood::Healthy);
        assert_eq!(Mood::from_score(70), Mood::Healthy);
        assert_eq!(Mood::from_score(69), Mood::Sluggish);
        assert_eq!(Mood::from_score(45), Mood::Sluggish);
        assert_eq!(Mood::from_score(44), Mood::Critical);
        assert_eq!(Mood::from_score(0), Mood::Critical);
    }
}
