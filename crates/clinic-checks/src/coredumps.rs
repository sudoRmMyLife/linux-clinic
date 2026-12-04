//! Core dumps: crash leftovers that quietly eat disk.

use std::path::PathBuf;

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Impact,
    Safety, ScoreCategory, Severity,
};

const COREDUMP_DIR: &str = "/var/lib/systemd/coredump";
const REPORT_BYTES: u64 = 100 * 1024 * 1024;
const MAX_PATHS: usize = 50;

pub struct CoredumpsCheck;

impl Check for CoredumpsCheck {
    fn id(&self) -> &'static str {
        "core-dumps"
    }

    fn family(&self) -> Family {
        Family::Disk
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let dir = std::path::Path::new(COREDUMP_DIR);
        if !dir.is_dir() {
            return CheckOutcome::skipped("no systemd coredump directory");
        }
        let mut files: Vec<(PathBuf, u64)> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_file() {
                    files.push((p.clone(), sys::dir_size(&p)));
                }
            }
        }
        let total: u64 = files.iter().map(|(_, b)| *b).sum();
        if total < REPORT_BYTES && files.len() <= 5 {
            return CheckOutcome::clean();
        }

        // Only offer to trash dumps older than 7 days; fresh ones may still
        // be wanted for debugging.
        let old: Vec<PathBuf> = files
            .iter()
            .filter(|(p, _)| {
                sys::age_days(p, ctx.now_unix)
                    .map(|d| d >= 7)
                    .unwrap_or(false)
            })
            .map(|(p, _)| p.clone())
            .take(MAX_PATHS)
            .collect();
        let old_bytes: u64 = files
            .iter()
            .filter(|(p, _)| old.contains(p))
            .map(|(_, b)| *b)
            .sum();

        let mut finding = Finding::new(
            "core-dumps",
            self.id(),
            Family::Disk,
            format!(
                "{} core dumps taking {}",
                files.len(),
                sys::human_bytes(total)
            ),
            format!(
                "When a program crashes, systemd saves a memory snapshot in {}. \
                 You have {} of them ({}). Dumps older than a week are almost never \
                 useful; the fix sends those to the trash (restorable).",
                COREDUMP_DIR,
                files.len(),
                sys::human_bytes(total)
            ),
            if old.is_empty() {
                Severity::Info
            } else {
                Severity::Low
            },
        )
        .with_impact(Impact::bytes(old_bytes));

        // Fresh dumps may still be wanted for debugging, so only the
        // old, fixable bytes cost score points.
        if !old.is_empty() {
            let gb = old_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            let points = (gb * 0.8).clamp(0.5, 3.0) as f32;
            finding = finding.with_deduction(Deduction::new(
                ScoreCategory::ReclaimableJunk,
                points,
                format!(
                    "Core dumps older than 7 days: {}",
                    sys::human_bytes(old_bytes)
                ),
            ));
        }

        if !old.is_empty() {
            finding = finding.with_fix(FixPlan::new(
                format!("Trash {} core dumps older than 7 days", old.len()),
                Safety::Safe,
                vec![FixStep::Trash {
                    paths: old,
                    sudo: true,
                    description: "Move old core dumps to trash".into(),
                }],
            ));
        }
        CheckOutcome::findings(vec![finding])
    }
}
