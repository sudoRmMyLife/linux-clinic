//! Linux Clinic core engine.
//!
//! The clinic diagnoses first and treats second:
//! - `finding`: the diagnosis model (what, why, cost, score deduction).
//! - `fix`: treatments as auditable, previewable step plans.
//! - `executor`: the only code that mutates the system; trash-based
//!   deletion, undo log, per-command sudo, rollback on failure.
//! - `scoring`: the transparent 0–100 health score.
//! - `check`: the check trait and report runner.
//! - `snapshot`: change tracking between checkups.
//! - `config`, `distro`, `sys`: configuration, distro detection, helpers.

pub mod check;
pub mod config;
pub mod distro;
pub mod executor;
pub mod finding;
pub mod fix;
pub mod scoring;
pub mod snapshot;
pub mod sys;

pub use check::{run_checks, Check, CheckContext, CheckOutcome, Report, SkippedCheck};
pub use config::Config;
pub use distro::{DistroFamily, DistroInfo, PackageManager};
pub use executor::{
    ApplyReport, CommandRunner, ExecError, Executor, SystemRunner, UndoRecord, UndoReport,
};
pub use finding::{Deduction, Family, Finding, Impact, ScoreCategory, Severity};
pub use fix::{FixPlan, FixStep, Safety};
pub use scoring::{Mood, ScoreReport};
pub use snapshot::{Snapshot, SnapshotStore};
