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
//! - `vitals`, `logdigest`, `net`, `space`, `boot`, `services`:
//!   read-only system tools behind the `clinic vitals`, `clinic logs`,
//!   `clinic net`, `clinic space`, `clinic boot`, and `clinic
//!   services` commands. They only read local system state (procfs,
//!   sysfs, the journal, log files, folder sizes, boot timing,
//!   service records) and never make network calls. `boot` also
//!   carries the unit knowledge base the boot-blame check judges
//!   with and the services tool explains with.

pub mod boot;
pub mod check;
pub mod config;
pub mod distro;
pub mod executor;
pub mod finding;
pub mod fix;
#[cfg(test)]
mod json_contract;
pub mod logdigest;
pub mod net;
pub mod scoring;
pub mod services;
pub mod snapshot;
pub mod space;
pub mod sys;
pub mod vitals;

pub use boot::{collect_boot, BootOptions, BootReport};
pub use check::{run_checks, Check, CheckContext, CheckOutcome, Report, SkippedCheck};
pub use config::Config;
pub use distro::{DistroFamily, DistroInfo, PackageManager};
pub use executor::{
    ApplyReport, CommandRunner, ExecError, Executor, SystemRunner, UndoRecord, UndoReport,
};
pub use finding::{Deduction, Family, Finding, Impact, ScoreCategory, Severity};
pub use fix::{FixPlan, FixStep, Safety};
pub use logdigest::{collect_logs, LogDigest, LogOptions};
pub use net::{collect_net, NetOptions, NetReport};
pub use scoring::{Mood, ScoreReport};
pub use services::{collect_services, ServicesOptions, ServicesReport};
pub use snapshot::{Snapshot, SnapshotStore};
pub use space::{collect_space, SpaceOptions, SpaceReport};
pub use vitals::{collect_vitals, VitalsOptions, VitalsReport};
