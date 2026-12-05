//! Linux Clinic diagnostic checks.
//!
//! One module per check. Every check is read-only: it examines and
//! diagnoses, returning findings with optional fix plans. Only the executor
//! in clinic-core mutates the system. Checks degrade gracefully: a missing
//! tool means "skipped with a note", never a crash.
//!
//! Adding a check: see CHECKS.md in the repository root.

pub mod app_packages;
pub mod artifacts;
pub mod battery;
pub mod boot_blame;
pub mod cache_hogs;
pub mod coredumps;
pub mod disk_pressure;
pub mod distro_eol;
pub mod docker;
pub mod failed_units;
pub mod giant_files;
pub mod journal;
pub mod kernels;
pub mod packages;
pub mod ports;
pub mod reboot_required;
pub mod smart;
pub mod ssh_perms;
pub mod time_locale;
pub mod timers;
pub mod trash_check;
pub mod world_writable;

use clinic_core::Check;

/// All built-in checks, in report order.
pub fn all_checks() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(disk_pressure::DiskPressureCheck),
        Box::new(journal::JournalCheck),
        Box::new(docker::DockerCheck),
        Box::new(artifacts::ArtifactsCheck),
        Box::new(cache_hogs::CacheHogsCheck),
        Box::new(kernels::KernelsCheck),
        Box::new(smart::SmartHealthCheck),
        Box::new(packages::PackagesCheck),
        Box::new(app_packages::AppPackagesCheck),
        Box::new(distro_eol::DistroEolCheck),
        Box::new(trash_check::TrashCheck),
        Box::new(coredumps::CoredumpsCheck),
        Box::new(giant_files::GiantFilesCheck),
        Box::new(boot_blame::BootBlameCheck),
        Box::new(failed_units::FailedUnitsCheck),
        Box::new(timers::TimersCheck),
        Box::new(reboot_required::RebootRequiredCheck),
        Box::new(battery::BatteryHealthCheck),
        Box::new(time_locale::TimeLocaleCheck),
        Box::new(ssh_perms::SshPermsCheck),
        Box::new(world_writable::WorldWritableCheck),
        Box::new(ports::PortsCheck),
    ]
}
