//! Linux Clinic diagnostic checks.
//!
//! One module per check. Every check is read-only: it examines and
//! diagnoses, returning findings with optional fix plans. Only the executor
//! in clinic-core mutates the system. Checks degrade gracefully: a missing
//! tool means "skipped with a note", never a crash.
//!
//! Adding a check: see CHECKS.md in the repository root.

pub mod accounts;
pub mod app_packages;
pub mod artifacts;
pub mod autostart;
pub mod battery;
pub mod boot_blame;
pub mod boot_entries;
pub mod cache_hogs;
pub mod cert_expiry;
pub mod coredumps;
pub mod credential_perms;
pub mod crypttab;
pub mod dead_jobs;
pub mod deleted_open;
pub mod disk_encryption;
pub mod disk_pressure;
pub mod distro_eol;
pub mod docker;
pub mod env_path;
pub mod failed_units;
pub mod firewall;
pub mod fs_errors;
pub mod fstab;
pub mod giant_files;
pub mod gnupg_perms;
pub mod hardware_heat;
pub mod initramfs;
pub mod journal;
pub mod kernel_modules;
pub mod kernel_settings;
pub(crate) mod kernel_versions;
pub mod kernels;
pub mod login_config;
pub mod logrotate;
pub mod memory_errors;
pub mod modules_load;
pub mod name_lookups;
pub mod oom_kills;
pub mod package_state;
pub mod package_trust;
pub mod packages;
pub mod pam_config;
pub mod ports;
pub mod raid_health;
pub mod reboot_required;
pub mod root_jobs;
pub mod secure_boot;
pub mod smart;
pub mod ssh_perms;
pub mod ssh_server;
pub mod sudo_config;
pub mod suid;
pub mod swap_perms;
pub mod sysctl_config;
pub mod system_files;
pub mod sysusers;
pub mod temp_folders;
pub mod time_locale;
pub mod timers;
pub mod tmpfiles;
pub mod trash_check;
pub mod udev_rules;
pub mod unit_programs;
pub mod world_writable;

use clinic_core::Check;

/// Whether a systemd unit name is safe to pass as a command
/// argument in a fix. Unit names reach the checks from systemctl
/// output, which is parsed text, not a trusted source: a name that
/// starts with a dash could be read as an option by systemctl,
/// and characters outside the unit-name set mean the token was
/// misparsed. Findings still report such units; only the
/// automatic fix is withheld. Mount units for paths ("-.mount")
/// start with a dash and therefore get no automatic fix, which is
/// the honest outcome: restarting a mount is a deliberate act.
pub(crate) fn unit_arg_safe(unit: &str) -> bool {
    !unit.is_empty()
        && unit.len() <= 255
        && unit
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && unit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '.' | '@' | '-' | '\\'))
}

/// All built-in checks, in report order.
pub fn all_checks() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(disk_pressure::DiskPressureCheck),
        Box::new(deleted_open::DeletedOpenCheck),
        Box::new(journal::JournalCheck),
        Box::new(logrotate::LogrotateCheck),
        Box::new(docker::DockerCheck),
        Box::new(artifacts::ArtifactsCheck),
        Box::new(cache_hogs::CacheHogsCheck),
        Box::new(kernels::KernelsCheck),
        Box::new(smart::SmartHealthCheck),
        Box::new(raid_health::RaidHealthCheck),
        Box::new(fs_errors::FsErrorsCheck),
        Box::new(packages::PackagesCheck),
        Box::new(package_trust::PackageTrustCheck),
        Box::new(package_state::PackageStateCheck),
        Box::new(app_packages::AppPackagesCheck),
        Box::new(distro_eol::DistroEolCheck),
        Box::new(trash_check::TrashCheck),
        Box::new(coredumps::CoredumpsCheck),
        Box::new(giant_files::GiantFilesCheck),
        Box::new(boot_blame::BootBlameCheck),
        Box::new(boot_entries::BootEntriesCheck),
        Box::new(kernel_modules::KernelModulesCheck),
        Box::new(initramfs::InitramfsCheck),
        Box::new(modules_load::ModulesLoadCheck),
        Box::new(tmpfiles::TmpfilesCheck),
        Box::new(fstab::FstabCheck),
        Box::new(crypttab::CrypttabCheck),
        Box::new(failed_units::FailedUnitsCheck),
        Box::new(unit_programs::UnitProgramsCheck),
        Box::new(timers::TimersCheck),
        Box::new(autostart::AutostartCheck),
        Box::new(dead_jobs::DeadJobsCheck),
        Box::new(oom_kills::OomKillsCheck),
        Box::new(reboot_required::RebootRequiredCheck),
        Box::new(battery::BatteryHealthCheck),
        Box::new(hardware_heat::HardwareHeatCheck),
        Box::new(memory_errors::MemoryErrorsCheck),
        Box::new(udev_rules::UdevRulesCheck),
        Box::new(time_locale::TimeLocaleCheck),
        Box::new(ssh_perms::SshPermsCheck),
        Box::new(gnupg_perms::GnupgPermsCheck),
        Box::new(credential_perms::CredentialPermsCheck),
        Box::new(swap_perms::SwapPermsCheck),
        Box::new(world_writable::WorldWritableCheck),
        Box::new(ports::PortsCheck),
        Box::new(firewall::FirewallCheck),
        Box::new(env_path::EnvPathCheck),
        Box::new(name_lookups::NameLookupsCheck),
        Box::new(accounts::AccountsCheck),
        Box::new(sudo_config::SudoConfigCheck),
        Box::new(pam_config::PamConfigCheck),
        Box::new(sysusers::SysusersCheck),
        Box::new(login_config::LoginConfigCheck),
        Box::new(ssh_server::SshServerCheck),
        Box::new(suid::SuidBinariesCheck),
        Box::new(system_files::SystemFilesCheck),
        Box::new(root_jobs::RootJobsCheck),
        Box::new(kernel_settings::KernelSettingsCheck),
        Box::new(sysctl_config::SysctlConfigCheck),
        Box::new(secure_boot::SecureBootCheck),
        Box::new(disk_encryption::DiskEncryptionCheck),
        Box::new(temp_folders::TempFoldersCheck),
        Box::new(cert_expiry::CertExpiryCheck),
    ]
}

#[cfg(test)]
mod tests {
    use super::unit_arg_safe;

    #[test]
    fn unit_arg_safe_accepts_ordinary_unit_names() {
        assert!(unit_arg_safe("sshd.service"));
        assert!(unit_arg_safe("apt-daily.timer"));
        assert!(unit_arg_safe("getty@tty1.service"));
        assert!(unit_arg_safe("dev-disk-by\\x2duuid-1234.device"));
        assert!(unit_arg_safe("systemd-tmpfiles-clean.timer"));
    }

    #[test]
    fn unit_arg_safe_rejects_option_like_and_misparsed_names() {
        // A leading dash reads as an option cluster to systemctl.
        assert!(!unit_arg_safe("-.mount"));
        assert!(!unit_arg_safe("--force.service"));
        assert!(!unit_arg_safe("-home.mount"));
        // Misparsed tokens: spaces, slashes, empty, overlong.
        assert!(!unit_arg_safe("foo bar.service"));
        assert!(!unit_arg_safe("etc/foo.service"));
        assert!(!unit_arg_safe(""));
        assert!(!unit_arg_safe(&format!("{}.service", "a".repeat(300))));
    }
}
