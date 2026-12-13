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
//! - `vitals`, `logdigest`, `net`, `space`, `boot`, `services`,
//!   `packages`, `users`, `hardware`, `history`, `jobs`,
//!   `env`, `startup`, `bundle`: read-only system tools behind
//!   the `clinic vitals`, `clinic logs`, `clinic net`, `clinic
//!   space`, `clinic boot`, `clinic services`, `clinic
//!   packages`, `clinic users`, `clinic hardware`, `clinic
//!   history`, `clinic jobs`, `clinic env`, `clinic startup`,
//!   and `clinic bundle` commands. They only read local system
//!   state (procfs, sysfs, the journal, log files, folder
//!   sizes, boot timing, service records, package records,
//!   account files, hardware records, the clinic's own checkup
//!   snapshots, schedule records, the starting environment,
//!   autostart entry files) and never make network calls.
//!   `name_lookups` reads the name lookup
//!   settings the name-lookups check scores and the net tool
//!   carries, without sending test queries. `env` also carries the
//!   PATH analysis the env-path check scores with, and shows
//!   only a fixed list of standard variables: the full
//!   environment is never dumped. `bundle` summarizes the
//!   checkup and the other tools into one paste-ready
//!   support report with private details left out.
//!   `boot` also carries the unit knowledge base the boot-blame
//!   check judges with and the services tool explains with.
//!   `mount_table` reads the startup mount list (/etc/fstab)
//!   the fstab check scores and the boot tool carries, judging
//!   every line against the devices and folders that exist.
//!   `boot_entries` reads the firmware boot entries the
//!   boot-entries check scores and the boot tool carries,
//!   judging each entry the firmware would try against the
//!   loader files on its mounted EFI system partition.
//!   `packages` carries the orphan and update parsers the
//!   packages check counts with. `sudo_config` reads
//!   visudo's verdict on the sudo rules the sudo-config
//!   check scores and the users tool carries.
//!   `initramfs` reads the kernel and early-boot
//!   image pairing in /boot the initramfs check
//!   scores and the boot tool carries, judging only
//!   machines that provably boot with an image.
//!   `pam_config` reads the sign-in stacks the
//!   pam-config check scores and the users tool
//!   carries, judging each named module and included
//!   file against the files that exist.
//!   `sysctl_config` reads the kernel settings
//!   written for boot the sysctl-config check scores
//!   and the boot tool carries, judging each named
//!   setting against the keys under /proc/sys.
//!   `modules_load` reads the kernel modules
//!   requested at boot the modules-load check scores
//!   and the boot tool carries, judging each named
//!   module against the running kernel's index.
//!   `crypttab` reads the encrypted-drive unlock
//!   list (/etc/crypttab) the crypttab check scores
//!   and the boot tool carries, judging each line
//!   against the devices and key paths that exist
//!   and the permission bits that keep a key file
//!   private.
//!   `tmpfiles` reads the temporary file rules
//!   the tmpfiles check scores and the boot tool
//!   carries, judging each line against the types,
//!   modes, ages, and accounts that exist.
//!   `sysusers` reads the system account rules
//!   the sysusers check scores and the users tool
//!   carries, judging each line against the types,
//!   names, ids, and accounts that exist.
//!   `login_config` reads the account lookup sources
//!   and new-account defaults the login-config check
//!   scores and the users tool carries, judging each
//!   source against the module files that exist and
//!   each default against the values its reader can
//!   apply.
//!   `logrotate` reads the log rotation rules the
//!   logrotate check scores and the logs tool
//!   carries, judging each named log path, include,
//!   and rotate script program against the files
//!   that exist.
//!   `udev_rules` reads the admin-written device
//!   rules the udev-rules check scores and the
//!   hardware tool carries, judging each named
//!   helper program against the files that exist.
//!   `unit_programs` reads the enabled services the
//!   unit-programs check scores and the services tool
//!   carries, judging each command against the
//!   program files that exist. `package_trust` reads the
//!   package source settings the package-trust check scores
//!   and the packages tool carries. `hwhealth` reads how the
//!   parts are holding up (drive wear, battery health,
//!   temperatures, memory errors, graphics load) for the
//!   hardware report, and the drive and battery checks score
//!   from the same facts so the two never disagree.

pub mod boot;
pub mod boot_entries;
pub mod bundle;
pub mod check;
pub mod config;
pub mod crypttab;
pub mod disk_encryption;
pub mod distro;
pub mod env;
pub mod executor;
pub mod finding;
pub mod firewall;
pub mod fix;
pub mod hardware;
pub mod history;
pub mod hwhealth;
pub mod initramfs;
pub mod jobs;
#[cfg(test)]
mod json_contract;
pub mod logdigest;
pub mod login_config;
pub mod logrotate;
pub mod modules_load;
pub mod mount_table;
pub mod name_lookups;
pub mod net;
pub mod package_state;
pub mod package_trust;
pub mod packages;
pub mod pam_config;
pub mod scoring;
pub mod secure_boot;
pub mod services;
pub mod snapshot;
pub mod space;
pub mod ssh_server;
pub mod startup;
pub mod sudo_config;
pub mod sys;
pub mod sysctl_config;
pub mod sysusers;
pub mod tmpfiles;
pub mod udev_rules;
pub mod unit_programs;
pub mod users;
pub mod vitals;

pub use boot::{collect_boot, BootOptions, BootReport};
pub use bundle::{
    build_bundle, collect_bundle, BundleInput, BundleOptions, BundleReport, Redaction,
};
pub use check::{run_checks, Check, CheckContext, CheckOutcome, Report, SkippedCheck};
pub use config::Config;
pub use crypttab::{
    collect_crypttab, CrypttabFaultKind, CrypttabKeyExposure, CrypttabState, CrypttabSummary,
};
pub use distro::{DistroFamily, DistroInfo, PackageManager};
pub use env::{collect_env, EnvOptions, EnvReport};
pub use executor::{
    ApplyReport, CommandRunner, ExecError, Executor, SystemRunner, UndoRecord, UndoReport,
};
pub use finding::{Deduction, Family, Finding, Impact, ScoreCategory, Severity};
pub use firewall::{collect_firewall, FirewallState, FirewallSummary};
pub use fix::{FixPlan, FixStep, Safety};
pub use hardware::{collect_hardware, DiskKind, HardwareReport};
pub use history::{collect_history, sparkline, HistoryOptions, HistoryReport};
pub use hwhealth::{
    collect_health, BatteryHealth, DriveHealthReport, GpuHealth, HardwareHealth, HealthVerdict,
    MemoryHealth, TempState, ThermalHealth,
};
pub use initramfs::{collect_initramfs, InitramfsFaultKind, InitramfsState, InitramfsSummary};
pub use jobs::{collect_jobs, JobsOptions, JobsReport};
pub use logdigest::{collect_logs, LogDigest, LogOptions};
pub use login_config::{
    collect_login_config, LoginConfigFaultKind, LoginConfigState, LoginConfigSummary,
};
pub use logrotate::{collect_logrotate, LogrotateFaultKind, LogrotateState, LogrotateSummary};
pub use modules_load::{
    collect_modules_load, ModulesLoadFaultKind, ModulesLoadState, ModulesLoadSummary,
};
pub use name_lookups::{collect_name_lookups, LookupState, NameLookupSummary};
pub use net::{collect_net, NetOptions, NetReport};
pub use package_trust::{collect_package_trust, PackageTrustSummary, TrustOffense, TrustState};
pub use packages::{collect_packages, PackagesOptions, PackagesReport};
pub use pam_config::{collect_pam_config, PamConfigState, PamConfigSummary, PamFaultKind};
pub use scoring::{Mood, ScoreReport};
pub use services::{collect_services, ServicesOptions, ServicesReport};
pub use snapshot::{score_trend, ScoreTrend, Snapshot, SnapshotStore};
pub use space::{collect_space, SpaceOptions, SpaceReport};
pub use ssh_server::{collect_ssh_server, RootLogin, SshServerState, SshServerSummary};
pub use startup::{collect_startup, StartupOptions, StartupReport};
pub use sudo_config::{collect_sudo_config, SudoConfigState, SudoConfigSummary, SudoErrorKind};
pub use sysctl_config::{
    collect_sysctl_config, SysctlConfigState, SysctlConfigSummary, SysctlFaultKind,
};
pub use sysusers::{collect_sysusers, SysusersFaultKind, SysusersState, SysusersSummary};
pub use tmpfiles::{collect_tmpfiles, TmpfilesFaultKind, TmpfilesState, TmpfilesSummary};
pub use udev_rules::{collect_udev_rules, UdevRulesFaultKind, UdevRulesState, UdevRulesSummary};
pub use unit_programs::{
    collect_unit_programs, UnitProgramFaultKind, UnitProgramScope, UnitProgramsState,
    UnitProgramsSummary,
};
pub use users::{collect_users, AccountFault, AccountFaultKind, PasswordStatus, UsersReport};
pub use vitals::{collect_vitals, VitalsOptions, VitalsReport};
