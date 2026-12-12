//! `clinic boot`: how this boot went, explained in plain language.
//!
//! The checkup's boot-blame check flags the units that are safe to
//! disable and scores a slow boot. This tool answers the wider
//! question that comes first: how long did booting take, where did
//! the time go (firmware, kernel, or services), which units took
//! the longest, what chain of units the boot waited on, and whether
//! the boot finished cleanly. It reads `systemd-analyze` and
//! `systemctl` output only, changes nothing, and makes no network
//! calls.
//!
//! Times come from systemd's own accounting. Blame times overlap
//! (units start in parallel), so the slowest list is a ranking of
//! how long each unit took to start, not slices of the total. The
//! report says so instead of letting the numbers imply a sum.

use serde::{Deserialize, Serialize};

use crate::boot_entries::{BootEntriesState, BootEntriesSummary};
use crate::crypttab::{CrypttabState, CrypttabSummary};
use crate::initramfs::{InitramfsState, InitramfsSummary};
use crate::modules_load::{ModulesLoadState, ModulesLoadSummary};
use crate::mount_table::{MountTableState, MountTableSummary};
use crate::sys;
use crate::sysctl_config::{SysctlConfigState, SysctlConfigSummary};
use crate::tmpfiles::{TmpfilesState, TmpfilesSummary};
use crate::vitals::{Note, NoteLevel};

/// Critical-chain steps kept in the report. Chains longer than
/// this are cut at the end; the head of the chain (the target the
/// boot waited for) is the part that explains the wait.
const MAX_CHAIN_STEPS: usize = 15;
/// Failed units named in the report.
const MAX_FAILED_UNITS: usize = 20;

#[derive(Debug, Clone, Copy)]
pub struct BootOptions {
    /// How many slowest units to list.
    pub top: usize,
}

impl Default for BootOptions {
    fn default() -> Self {
        BootOptions { top: 10 }
    }
}

/// One phase of the boot, as `systemd-analyze time` splits it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BootPhaseKind {
    Firmware,
    Loader,
    Kernel,
    Initrd,
    Userspace,
}

impl BootPhaseKind {
    pub fn label(&self) -> &'static str {
        match self {
            BootPhaseKind::Firmware => "Firmware",
            BootPhaseKind::Loader => "Boot loader",
            BootPhaseKind::Kernel => "Kernel",
            BootPhaseKind::Initrd => "Early boot (initrd)",
            BootPhaseKind::Userspace => "Services (userspace)",
        }
    }

    pub fn explanation(&self) -> &'static str {
        match self {
            BootPhaseKind::Firmware => {
                "The machine's own startup checks, before Linux loads. The clinic cannot shorten this part; firmware settings such as fast boot can."
            }
            BootPhaseKind::Loader => {
                "The boot loader (GRUB or systemd-boot) loading the kernel. A long wait here is often a menu timeout set in the loader's configuration."
            }
            BootPhaseKind::Kernel => {
                "The Linux kernel starting and finding the hardware. Slow storage or a driver waiting on hardware shows up here."
            }
            BootPhaseKind::Initrd => {
                "The early boot image that unlocks disks and mounts the real root filesystem. Disk encryption prompts wait here."
            }
            BootPhaseKind::Userspace => {
                "System services starting: networking, login, printing, and the rest. This is the part the slowest-units list breaks down."
            }
        }
    }

    fn from_name(name: &str) -> Option<BootPhaseKind> {
        match name {
            "firmware" => Some(BootPhaseKind::Firmware),
            "loader" => Some(BootPhaseKind::Loader),
            "kernel" => Some(BootPhaseKind::Kernel),
            "initrd" => Some(BootPhaseKind::Initrd),
            "userspace" => Some(BootPhaseKind::Userspace),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootPhase {
    pub phase: BootPhaseKind,
    pub seconds: f64,
    /// Share of the reported total (or of the summed phases when
    /// systemd reported no total).
    pub percent_of_total: f64,
    pub explanation: String,
}

/// One unit from the blame ranking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootUnit {
    pub unit: String,
    /// How long the unit took to start. Units start in parallel,
    /// so these times overlap and do not add up to the boot total.
    pub seconds: f64,
    /// Share of the userspace phase, for scale. 0 when the
    /// userspace time is unknown.
    pub percent_of_userspace: f64,
    /// Plain-language note on what the unit does, when the clinic
    /// knows the unit. Null for units it does not recognize.
    pub note: Option<String>,
}

/// One step of the critical chain: a unit the boot waited on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainStep {
    pub unit: String,
    /// When the unit became active, seconds after userspace start.
    pub active_at_seconds: f64,
    /// How long the unit took to start, when systemd reported it.
    pub start_seconds: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootReport {
    /// JSON schema version for scripts and CI. Bumped only when a
    /// change breaks existing consumers; see docs/JSON.md.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub generated_at: String,
    /// One-line summary: "Fast boot", "Normal boot", "Slow boot",
    /// "Worth a look", or "No boot timing data".
    pub verdict: String,
    pub notes: Vec<Note>,
    /// Total boot time when systemd reported one (firmware to
    /// finished). Null when only some phases were reported, as in
    /// containers and virtual machines.
    pub total_seconds: Option<f64>,
    /// Boot phases in boot order. Empty when systemd reported no
    /// phase split.
    pub phases: Vec<BootPhase>,
    /// The target systemd says was reached, such as
    /// `graphical.target`. Null when not reported.
    pub target: Option<String>,
    /// When that target was reached, seconds into userspace.
    pub target_reached_seconds: Option<f64>,
    /// `systemctl is-system-running` state (running, degraded,
    /// starting, ...). Null when it cannot be read.
    pub system_state: Option<String>,
    /// Slowest-starting units, slowest first.
    pub slowest: Vec<BootUnit>,
    /// Units beyond the top limit.
    pub hidden_units: usize,
    /// Units with timing data in total.
    pub units_measured: usize,
    /// The chain of units the boot waited on, target first.
    pub critical_chain: Vec<ChainStep>,
    /// Units in a failed state right now.
    pub failed_units: Vec<String>,
    /// The startup mount list (/etc/fstab) judged against the
    /// devices and folders that exist: the next boot is where
    /// a stale line lands. Additive in schema version 1;
    /// older boot JSON loads with the not-collected summary.
    #[serde(default)]
    pub mount_table: MountTableSummary,
    /// The firmware boot entries judged against the
    /// loader files on their mounted EFI system
    /// partitions: the next power-on is where a dead
    /// entry lands. Additive in schema version 1;
    /// older boot JSON loads with the not-collected
    /// summary.
    #[serde(default)]
    pub boot_entries: BootEntriesSummary,
    /// The kernel and early-boot image pairing in
    /// /boot: the next reboot is where a missing
    /// image lands. Additive in schema version 1;
    /// older boot JSON loads with the not-collected
    /// summary.
    #[serde(default)]
    pub initramfs: InitramfsSummary,
    /// The kernel settings written for boot, judged
    /// against the keys under /proc/sys: boot is when
    /// they are applied, and a line the loader skips
    /// never takes effect. Additive in schema version
    /// 1; older boot JSON loads with the not-collected
    /// summary.
    #[serde(default)]
    pub sysctl_config: SysctlConfigSummary,
    /// The kernel modules requested at boot, judged
    /// against the running kernel's module index:
    /// boot is when they are loaded, and a request
    /// naming a module this kernel does not have
    /// fails at every boot. Additive in schema
    /// version 1; older boot JSON loads with the
    /// not-collected summary.
    #[serde(default)]
    pub modules_load: ModulesLoadSummary,
    /// The encrypted drives set to unlock at boot,
    /// judged against the devices and key paths
    /// that exist: boot is when they unlock, and a
    /// stale line stalls or fails there. Additive
    /// in schema version 1; older boot JSON loads
    /// with the not-collected summary.
    #[serde(default)]
    pub crypttab: CrypttabSummary,
    /// The temporary file rules that create and
    /// clean the runtime folders at boot and on a
    /// cleanup timer, judged against the types,
    /// modes, ages, and accounts that exist: a line
    /// systemd skips leaves a folder a service needs
    /// missing or wrongly owned. Additive in schema
    /// version 1; older boot JSON loads with the
    /// not-collected summary.
    #[serde(default)]
    pub tmpfiles: TmpfilesSummary,
    /// Parts that could not be read on this system, with the reason.
    pub unavailable: Vec<String>,
}

fn default_schema_version() -> u32 {
    1
}

/// Knowledge base entry for a unit the boot-blame check knows how
/// to judge: what it does, and when disabling it is safe. Shared
/// by the check (which offers the disable fix) and this tool
/// (which only explains).
pub struct UnitVerdict {
    pub unit: &'static str,
    pub what: &'static str,
    pub safe_if: &'static str,
}

pub const UNIT_VERDICTS: &[UnitVerdict] = &[
    UnitVerdict {
        unit: "cups.service",
        what: "the printing system",
        safe_if: "you have no printer",
    },
    UnitVerdict {
        unit: "cups-browsed.service",
        what: "network printer discovery",
        safe_if: "you have no network printer",
    },
    UnitVerdict {
        unit: "bluetooth.service",
        what: "Bluetooth support",
        safe_if: "you never pair Bluetooth devices",
    },
    UnitVerdict {
        unit: "ModemManager.service",
        what: "mobile broadband modem support",
        safe_if: "you have no 3G/4G modem (most desktops and laptops)",
    },
    UnitVerdict {
        unit: "avahi-daemon.service",
        what: "local network service discovery (mDNS)",
        safe_if: "you do not use AirPrint, Chromecast discovery or .local names",
    },
    UnitVerdict {
        unit: "NetworkManager-wait-online.service",
        what: "waiting for the network before finishing boot",
        safe_if: "nothing at boot needs the network immediately (true for most desktops)",
    },
    UnitVerdict {
        unit: "snapd.service",
        what: "the Snap package daemon",
        safe_if: "you do not use Snap packages",
    },
    UnitVerdict {
        unit: "plymouth-quit-wait.service",
        what: "waiting for the boot splash screen to finish",
        safe_if: "you do not use the Plymouth splash screen",
    },
    UnitVerdict {
        unit: "accounts-daemon.service",
        what: "the user account service for login screens",
        safe_if: "you log in on a TTY or a minimal window manager without a display manager",
    },
    UnitVerdict {
        unit: "thermald.service",
        what: "Intel thermal management",
        safe_if: "your machine is not an Intel laptop that runs hot (keep it if unsure)",
    },
    UnitVerdict {
        unit: "wpa_supplicant.service",
        what: "Wi-Fi authentication",
        safe_if: "this machine never uses Wi-Fi (wired desktops)",
    },
    UnitVerdict {
        unit: "systemd-networkd-wait-online.service",
        what: "waiting for networkd interfaces to come up",
        safe_if: "nothing at boot needs the network immediately",
    },
];

pub fn unit_verdict(unit: &str) -> Option<&'static UnitVerdict> {
    UNIT_VERDICTS.iter().find(|v| v.unit == unit)
}

/// Plain notes for units that are normal parts of a boot: the
/// clinic explains them but never suggests disabling them.
const UNIT_NOTES: &[(&str, &str)] = &[
    (
        "NetworkManager.service",
        "network connections (Wi-Fi and wired)",
    ),
    ("systemd-networkd.service", "network connections"),
    ("systemd-resolved.service", "name lookups (DNS)"),
    ("systemd-journald.service", "the system log"),
    (
        "systemd-udevd.service",
        "hardware detection as devices appear",
    ),
    ("systemd-logind.service", "logins and sessions"),
    (
        "dbus.service",
        "the message bus programs use to talk to each other",
    ),
    ("polkit.service", "permission prompts for system actions"),
    ("udisks2.service", "disk mounting for the desktop"),
    ("gdm.service", "the login screen"),
    ("gdm3.service", "the login screen"),
    ("sddm.service", "the login screen"),
    ("lightdm.service", "the login screen"),
    ("docker.service", "containers"),
    ("containerd.service", "containers"),
    ("fwupd.service", "firmware updates"),
    ("packagekit.service", "software updates in the background"),
    ("ldconfig.service", "refreshing the shared library cache"),
    (
        "systemd-tmpfiles-setup.service",
        "creating temporary files and folders programs expect",
    ),
    ("systemd-modules-load.service", "loading kernel modules"),
    ("systemd-sysctl.service", "applying kernel settings"),
    (
        "systemd-remount-fs.service",
        "remounting the root filesystem",
    ),
    ("systemd-fsck-root.service", "checking the root filesystem"),
    ("plymouth-start.service", "the boot splash screen"),
    ("plymouth-read-write.service", "the boot splash screen"),
    ("keyboard-setup.service", "keyboard layout setup"),
    ("console-setup.service", "console font and keyboard setup"),
    ("ssh.service", "remote login (SSH)"),
    ("sshd.service", "remote login (SSH)"),
    ("cron.service", "scheduled jobs"),
    ("crond.service", "scheduled jobs"),
    ("rsyslog.service", "the system log"),
    ("systemd-timesyncd.service", "keeping the clock in sync"),
    ("chronyd.service", "keeping the clock in sync"),
    (
        "systemd-rfkill.service",
        "radio kill switches (Wi-Fi and Bluetooth toggles)",
    ),
    ("systemd-backlight@.service", "restoring screen brightness"),
    ("snapd.socket", "the Snap package daemon, started on demand"),
    (
        "systemd-journal-flush.service",
        "moving the early boot log to disk",
    ),
    ("systemd-random-seed.service", "loading the random seed"),
    ("systemd-update-utmp.service", "login records"),
    ("systemd-user-sessions.service", "allowing user logins"),
    ("getty@tty1.service", "the text login prompt"),
    ("fstrim.service", "trimming SSD storage"),
    ("e2scrub_reap.service", "filesystem checking housekeeping"),
    ("systemd-hostnamed.service", "the machine hostname"),
    ("systemd-localed.service", "language and keyboard settings"),
    ("systemd-timedated.service", "time and timezone settings"),
    (
        "systemd-oomd.service",
        "the memory pressure watchdog (stops runaway programs before the machine locks up)",
    ),
    ("systemd-homed.service", "home directories"),
    ("systemd-portabled.service", "portable service images"),
    ("systemd-userdbd.service", "user account records"),
    (
        "systemd-machined.service",
        "tracking virtual machines and containers",
    ),
    ("systemd-importd.service", "downloading machine images"),
    (
        "systemd-sysusers.service",
        "creating system users and groups",
    ),
    (
        "systemd-tmpfiles-setup-dev.service",
        "creating device nodes in /dev",
    ),
    (
        "systemd-machine-id-commit.service",
        "committing the machine ID",
    ),
    ("plymouth-quit.service", "ending the boot splash screen"),
    ("upower.service", "battery and power information"),
    ("rtkit-daemon.service", "realtime scheduling for audio"),
    ("colord.service", "color profiles for screens and printers"),
    (
        "power-profiles-daemon.service",
        "power profiles (balanced, performance, power saver)",
    ),
    ("switcheroo-control.service", "dual graphics card switching"),
    ("pipewire.service", "audio (PipeWire)"),
    (
        "wireplumber.service",
        "audio session management (WirePlumber)",
    ),
    ("pulseaudio.service", "audio (PulseAudio)"),
    (
        "dbus-broker.service",
        "the message bus programs use to talk to each other",
    ),
    (
        "xdg-desktop-portal.service",
        "desktop portals (file dialogs and screen sharing for sandboxed apps)",
    ),
    (
        "xdg-document-portal.service",
        "document access for sandboxed apps",
    ),
    (
        "xdg-permission-store.service",
        "app permissions for sandboxed apps",
    ),
    (
        "gnome-keyring-daemon.service",
        "passwords and secrets storage",
    ),
    (
        "gvfs-daemon.service",
        "virtual filesystems (trash and network shares in the file manager)",
    ),
    ("gvfs-metadata.service", "file manager metadata"),
    ("at-spi-dbus-bus.service", "accessibility support"),
    (
        "evolution-source-registry.service",
        "calendar and contacts accounts",
    ),
];

/// Plain-language note on what a unit does, when known. Exact
/// matches first, then the templated units systemd generates per
/// user, disk, and network device.
pub fn unit_note(unit: &str) -> Option<String> {
    if let Some(v) = unit_verdict(unit) {
        return Some(v.what.to_string());
    }
    if let Some((_, note)) = UNIT_NOTES.iter().find(|(u, _)| *u == unit) {
        return Some(note.to_string());
    }
    if unit.starts_with("user@") && unit.ends_with(".service") {
        return Some("a user session (the programs that start at login)".to_string());
    }
    if unit.starts_with("systemd-fsck@") {
        return Some("checking a filesystem before mounting it".to_string());
    }
    if unit.starts_with("systemd-backlight@") {
        return Some("restoring screen brightness".to_string());
    }
    if unit.starts_with("getty@") {
        return Some("the text login prompt on a console".to_string());
    }
    if unit.starts_with("user-runtime-dir@") {
        return Some("a user session runtime folder".to_string());
    }
    if unit.ends_with(".mount") {
        return Some("mounting a filesystem".to_string());
    }
    if unit.ends_with(".device") {
        return Some("a hardware device becoming ready".to_string());
    }
    if unit.ends_with(".socket") {
        return Some("a socket that starts its service on demand".to_string());
    }
    if unit.ends_with(".timer") {
        return Some("a scheduled job".to_string());
    }
    None
}

/// Parse a systemd duration: "6.123s", "1min 2.345s", "500ms",
/// "1h 2min". Non-finite and negative values are rejected so a
/// malformed reading can never reach the JSON output.
pub fn parse_systemd_duration(s: &str) -> Option<f64> {
    let mut total = 0.0f64;
    let mut any = false;
    for part in s.split_whitespace() {
        let (v, mult) = if let Some(v) = part.strip_suffix("min") {
            (v, 60.0)
        } else if let Some(v) = part.strip_suffix("ms") {
            (v, 0.001)
        } else if let Some(v) = part.strip_suffix("us") {
            (v, 0.000_001)
        } else if let Some(v) = part.strip_suffix('h') {
            (v, 3600.0)
        } else {
            (part.strip_suffix('s')?, 1.0)
        };
        let value: f64 = v.parse().ok()?;
        if !value.is_finite() || value < 0.0 {
            return None;
        }
        total += value * mult;
        any = true;
    }
    if any && total.is_finite() {
        Some(total)
    } else {
        None
    }
}

/// The parsed `systemd-analyze time` output.
pub struct BootTime {
    pub phases: Vec<(BootPhaseKind, f64)>,
    pub total_seconds: Option<f64>,
    pub target: Option<String>,
    pub target_reached_seconds: Option<f64>,
}

/// Parse `systemd-analyze time`:
/// "Startup finished in 3.1s (firmware) + 2.0s (loader) + 4.5s
/// (kernel) + 14.9s (userspace) = 24.5s" followed by
/// "graphical.target reached after 14.2s in userspace."
/// A userspace-only line ("Startup finished in 1.7s (userspace)")
/// parses with no total: systemd did not measure the rest.
pub fn parse_boot_time(stdout: &str) -> BootTime {
    let mut parsed = BootTime {
        phases: Vec::new(),
        total_seconds: None,
        target: None,
        target_reached_seconds: None,
    };
    let mut lines = stdout.lines();
    if let Some(first) = lines.next() {
        if let Some(rest) = first.trim().strip_prefix("Startup finished in ") {
            let (phases_part, total_part) = match rest.rsplit_once('=') {
                Some((p, t)) => (p, Some(t.trim())),
                None => (rest, None),
            };
            parsed.total_seconds = total_part.and_then(parse_systemd_duration);
            for segment in phases_part.split('+') {
                let segment = segment.trim();
                // "3.112s (firmware)"
                if let Some((dur, name)) = segment.rsplit_once('(') {
                    let name = name.trim_end_matches(')').trim();
                    if let (Some(kind), Some(secs)) = (
                        BootPhaseKind::from_name(name),
                        parse_systemd_duration(dur.trim()),
                    ) {
                        parsed.phases.push((kind, secs));
                    }
                }
            }
        }
    }
    for line in lines {
        // "graphical.target reached after 14.213s in userspace."
        let line = line.trim();
        if let Some((target, rest)) = line.split_once(" reached after ") {
            let target = target.trim();
            if target.contains('.') && !target.contains(char::is_whitespace) {
                let dur = rest.trim().trim_end_matches('.');
                let dur = dur.strip_suffix(" in userspace").unwrap_or(dur);
                parsed.target = Some(sys::sanitize_display(target));
                parsed.target_reached_seconds = parse_systemd_duration(dur.trim());
            }
        }
    }
    parsed
}

/// The total from `systemd-analyze time`, when systemd reported
/// one. The boot-blame check uses this for its slow-boot finding.
pub fn parse_boot_total_seconds(stdout: &str) -> Option<f64> {
    parse_boot_time(stdout).total_seconds
}

/// Parse blame lines: "  6.123s cups.service" / "1min 2.345s
/// foo.service". Sorted slowest first, ties by unit name, so the
/// order is a contract rather than systemd's print order.
pub fn parse_blame(stdout: &str) -> Vec<(String, f64)> {
    let mut out: Vec<(String, f64)> = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // Unit is the last whitespace-separated token.
        let (dur_part, unit) = match line.rsplit_once(char::is_whitespace) {
            Some((d, u)) => (d.trim(), u.trim()),
            None => continue,
        };
        if !unit.contains('.') || unit.contains(char::is_whitespace) {
            continue;
        }
        if let Some(secs) = parse_systemd_duration(dur_part) {
            out.push((sys::sanitize_display(unit), secs));
        }
    }
    out.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    out
}

/// Parse `systemd-analyze critical-chain`:
/// "graphical.target @5.123s" and tree lines such as
/// "└─multi-user.target @5.100s +23ms". The two explanation lines
/// at the top mention "@" in quotes and are rejected because no
/// unit name or duration parses out of them.
pub fn parse_critical_chain(stdout: &str) -> Vec<ChainStep> {
    let mut steps = Vec::new();
    for line in stdout.lines() {
        let Some((left, right)) = line.split_once('@') else {
            continue;
        };
        // The unit is the last token before the @, minus tree art.
        let unit = left
            .trim()
            .trim_start_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .trim();
        let unit = unit.rsplit(char::is_whitespace).next().unwrap_or("");
        let unit =
            unit.trim_start_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_');
        if !unit.contains('.') || unit.contains('"') || unit.contains(char::is_whitespace) {
            continue;
        }
        let mut tokens = right.split_whitespace();
        let Some(active) = tokens.next().and_then(parse_systemd_duration) else {
            continue;
        };
        let start_seconds = tokens
            .next()
            .and_then(|t| t.strip_prefix('+'))
            .and_then(parse_systemd_duration);
        steps.push(ChainStep {
            unit: sys::sanitize_display(unit),
            active_at_seconds: active,
            start_seconds,
        });
        if steps.len() >= MAX_CHAIN_STEPS {
            break;
        }
    }
    steps
}

/// Parse `systemctl --failed --no-legend --plain`: the unit name
/// is the first field of each line.
pub fn parse_failed_units(stdout: &str) -> Vec<String> {
    let mut units = Vec::new();
    for line in stdout.lines() {
        // With --plain the unit is the first field. Without it a
        // bullet comes first, so scan the first two fields for the
        // first token shaped like a unit name.
        let unit = line.split_whitespace().take(2).find(|t| {
            t.contains('.') && t.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        });
        let Some(unit) = unit else {
            continue;
        };
        if !units.iter().any(|u: &String| u == unit) {
            units.push(sys::sanitize_display(unit));
        }
        if units.len() >= MAX_FAILED_UNITS {
            break;
        }
    }
    units
}

/// Collect a boot report for the real system.
pub fn collect_boot(options: &BootOptions) -> BootReport {
    let time_out = run_ok("systemd-analyze", &["time"]);
    let blame_out = run_ok("systemd-analyze", &["blame"]);
    let chain_out = run_ok("systemd-analyze", &["critical-chain"]);
    let state_out = sys::run_capture("systemctl", &["is-system-running"])
        .map(|o| o.stdout.trim().to_string())
        .filter(|s| !s.is_empty());
    let failed_out =
        sys::run_capture("systemctl", &["--failed", "--no-legend", "--plain"]).map(|o| o.stdout);
    collect_from(
        time_out.as_deref(),
        blame_out.as_deref(),
        chain_out.as_deref(),
        state_out.as_deref(),
        failed_out.as_deref(),
        crate::mount_table::collect_mount_table(),
        crate::boot_entries::collect_boot_entries(),
        crate::initramfs::collect_initramfs(),
        crate::sysctl_config::collect_sysctl_config(),
        crate::modules_load::collect_modules_load(),
        crate::crypttab::collect_crypttab(),
        crate::tmpfiles::collect_tmpfiles(),
        options,
    )
}

fn run_ok(program: &str, args: &[&str]) -> Option<String> {
    match sys::run_capture(program, args) {
        Some(out) if out.success => Some(out.stdout),
        _ => None,
    }
}

/// Build a boot report from command outputs. Tests pass fixture
/// text so the verdict math is deterministic on any machine.
#[allow(clippy::too_many_arguments)]
pub fn collect_from(
    time_out: Option<&str>,
    blame_out: Option<&str>,
    chain_out: Option<&str>,
    system_state: Option<&str>,
    failed_out: Option<&str>,
    mount_table: MountTableSummary,
    boot_entries: BootEntriesSummary,
    initramfs: InitramfsSummary,
    sysctl_config: SysctlConfigSummary,
    modules_load: ModulesLoadSummary,
    crypttab: CrypttabSummary,
    tmpfiles: TmpfilesSummary,
    options: &BootOptions,
) -> BootReport {
    let top = options.top.clamp(1, 100);
    let mut unavailable: Vec<String> = Vec::new();

    let boot_time = time_out.map(parse_boot_time);
    let phases_raw: Vec<(BootPhaseKind, f64)> = boot_time
        .as_ref()
        .map(|t| t.phases.clone())
        .unwrap_or_default();
    let total_seconds = boot_time.as_ref().and_then(|t| t.total_seconds);
    let phase_sum: f64 = phases_raw.iter().map(|(_, s)| *s).sum();
    let percent_base = total_seconds.unwrap_or(phase_sum);
    let phases: Vec<BootPhase> = phases_raw
        .iter()
        .map(|(kind, secs)| BootPhase {
            phase: *kind,
            seconds: *secs,
            percent_of_total: percent(*secs, percent_base),
            explanation: kind.explanation().to_string(),
        })
        .collect();
    let userspace_seconds = phases_raw
        .iter()
        .find(|(k, _)| *k == BootPhaseKind::Userspace)
        .map(|(_, s)| *s);

    if time_out.is_none() {
        unavailable.push(
            "Boot timing (systemd-analyze time) could not be read. This happens in containers and on systems without systemd."
                .to_string(),
        );
    }

    let blame = blame_out.map(parse_blame).unwrap_or_default();
    if blame_out.is_none() {
        unavailable.push(
            "Per-unit timing (systemd-analyze blame) could not be read, so the slowest units cannot be ranked."
                .to_string(),
        );
    } else if blame.is_empty() {
        unavailable.push(
            "Per-unit timing came back empty (container or non-systemd init?), so the slowest units cannot be ranked."
                .to_string(),
        );
    }
    let units_measured = blame.len();
    let hidden_units = units_measured.saturating_sub(top);
    let slowest: Vec<BootUnit> = blame
        .iter()
        .take(top)
        .map(|(unit, secs)| BootUnit {
            unit: unit.clone(),
            seconds: *secs,
            percent_of_userspace: percent(*secs, userspace_seconds.unwrap_or(0.0)),
            note: unit_note(unit),
        })
        .collect();

    let critical_chain = chain_out.map(parse_critical_chain).unwrap_or_default();
    if chain_out.is_none() {
        unavailable.push(
            "The critical chain (systemd-analyze critical-chain) could not be read.".to_string(),
        );
    }

    let failed_units = failed_out.map(parse_failed_units).unwrap_or_default();
    let system_state = system_state.map(|s| sys::sanitize_display(s.trim()));

    let (verdict, mut notes) = assess(
        total_seconds,
        userspace_seconds,
        &phases,
        &blame,
        &failed_units,
        system_state.as_deref(),
    );

    match mount_table.state {
        MountTableState::Broken => notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "The startup mount list (/etc/fstab) names a drive that is not on this machine, so the next boot can stall waiting for it or drop to emergency mode. {}",
                mount_table.detail
            ),
        }),
        MountTableState::Degraded => notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "The startup mount list (/etc/fstab) has {} problem(s) worth fixing before they surprise a boot: a mount or swap the list promises will not happen.",
                mount_table.problems.len() + mount_table.problems_hidden
            ),
        }),
        MountTableState::Sound => notes.push(Note {
            level: NoteLevel::Good,
            text: "Every judged line in the startup mount list (/etc/fstab) names a device and a folder that exist, so the mounts the next boot promises are mounts it can keep.".to_string(),
        }),
        MountTableState::Unknown => {
            if mount_table.detail != crate::mount_table::NOT_COLLECTED {
                unavailable.push(format!("Startup mount list: {}", mount_table.detail));
            }
        }
    }

    match boot_entries.state {
        BootEntriesState::Broken => notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "No firmware boot entry points at a boot loader that exists, so the next power-on can land in the firmware setup. {}",
                boot_entries.detail
            ),
        }),
        BootEntriesState::Degraded => notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "The firmware boot entries have a fault worth fixing before it surprises a power-on: {}.",
                boot_entries.detail
            ),
        }),
        BootEntriesState::Sound => notes.push(Note {
            level: NoteLevel::Good,
            text: "Every judged firmware boot entry points at a boot loader file that exists, so the next power-on starts the system the boot order names.".to_string(),
        }),
        BootEntriesState::Unknown => {
            if boot_entries.detail != crate::boot_entries::NOT_COLLECTED {
                unavailable.push(format!("Firmware boot entries: {}", boot_entries.detail));
            }
        }
        // Not a UEFI machine: boot entries do not apply,
        // so there is nothing to note.
        BootEntriesState::NotUefi => {}
    }

    match initramfs.state {
        InitramfsState::Broken => notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "A kernel in /boot has no working early-boot image beside it, so the next reboot can stop before the root disk is found. {}",
                initramfs.detail
            ),
        }),
        InitramfsState::Degraded => notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "An older kernel in /boot has no working early-boot image beside it, so the fallback boot is broken: {}.",
                initramfs.detail
            ),
        }),
        InitramfsState::Sound => notes.push(Note {
            level: NoteLevel::Good,
            text: "Every kernel in /boot has its early-boot image beside it, so the next reboot starts with the pair it needs to mount the root disk.".to_string(),
        }),
        InitramfsState::Unknown => {
            if initramfs.detail != crate::initramfs::NOT_COLLECTED {
                unavailable.push(format!("Early-boot images: {}", initramfs.detail));
            }
        }
    }

    match sysctl_config.state {
        SysctlConfigState::Broken => notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "Kernel settings written for boot never take effect: {}.",
                sysctl_config.detail
            ),
        }),
        SysctlConfigState::Healthy => notes.push(Note {
            level: NoteLevel::Good,
            text: format!("Kernel settings (sysctl): {}", sysctl_config.detail),
        }),
        SysctlConfigState::Unknown => {
            if sysctl_config.detail != crate::sysctl_config::NOT_COLLECTED {
                unavailable.push(format!("Kernel settings: {}", sysctl_config.detail));
            }
        }
    }

    match modules_load.state {
        ModulesLoadState::Broken => notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "Kernel modules requested at boot never load: {}.",
                modules_load.detail
            ),
        }),
        ModulesLoadState::Healthy => notes.push(Note {
            level: NoteLevel::Good,
            text: format!("Boot module requests: {}", modules_load.detail),
        }),
        ModulesLoadState::Unknown => {
            if modules_load.detail != crate::modules_load::NOT_COLLECTED {
                unavailable.push(format!("Boot module requests: {}", modules_load.detail));
            }
        }
    }

    match crypttab.state {
        CrypttabState::Broken => notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "An encrypted drive set to unlock at boot will not unlock as written, so the next boot can stall at a passphrase prompt or drop to an emergency shell. {}",
                crypttab.detail
            ),
        }),
        CrypttabState::Degraded => notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "The encrypted-drive unlock list (/etc/crypttab) has {} problem(s) worth fixing before they surprise a boot: an unlock the list promises will not happen as written.",
                crypttab.fault_count()
            ),
        }),
        CrypttabState::Healthy => {
            // No drives listed means nothing to note:
            // most machines have no crypttab at all.
            if crypttab.entries_total > 0 {
                notes.push(Note {
                    level: NoteLevel::Good,
                    text: "Every judged encrypted drive in /etc/crypttab names a device and key paths that exist, so the unlocks the next boot promises are unlocks it can keep.".to_string(),
                });
            }
        }
        CrypttabState::Unknown => {
            if crypttab.detail != crate::crypttab::NOT_COLLECTED {
                unavailable.push(format!("Encrypted-drive unlock list: {}", crypttab.detail));
            }
        }
    }

    match tmpfiles.state {
        TmpfilesState::Broken => notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "Temporary file rules systemd should apply never run: {}.",
                tmpfiles.detail
            ),
        }),
        TmpfilesState::Healthy => {
            // No configuration at all means nothing
            // to note: most machines without systemd
            // have no tmpfiles.d folders.
            if tmpfiles.files_checked > 0 {
                notes.push(Note {
                    level: NoteLevel::Good,
                    text: format!("Temporary files (tmpfiles): {}", tmpfiles.detail),
                });
            }
        }
        TmpfilesState::Unknown => {
            if tmpfiles.detail != crate::tmpfiles::NOT_COLLECTED {
                unavailable.push(format!("Temporary files (tmpfiles): {}", tmpfiles.detail));
            }
        }
    }

    let now = sys::now_unix();
    BootReport {
        schema_version: default_schema_version(),
        generated_at_unix: now,
        generated_at: sys::format_datetime_z(now),
        verdict,
        notes,
        total_seconds,
        phases,
        target: boot_time.as_ref().and_then(|t| t.target.clone()),
        target_reached_seconds: boot_time.as_ref().and_then(|t| t.target_reached_seconds),
        system_state,
        slowest,
        hidden_units,
        units_measured,
        critical_chain,
        failed_units,
        mount_table,
        boot_entries,
        initramfs,
        sysctl_config,
        modules_load,
        crypttab,
        tmpfiles,
        unavailable,
    }
}

fn percent(part: f64, whole: f64) -> f64 {
    if whole <= 0.0 || !part.is_finite() {
        0.0
    } else {
        (part / whole * 100.0).min(100.0)
    }
}

fn phase_seconds(phases: &[BootPhase], kind: BootPhaseKind) -> f64 {
    phases
        .iter()
        .filter(|p| p.phase == kind)
        .map(|p| p.seconds)
        .sum()
}

fn assess(
    total_seconds: Option<f64>,
    userspace_seconds: Option<f64>,
    phases: &[BootPhase],
    blame: &[(String, f64)],
    failed_units: &[String],
    system_state: Option<&str>,
) -> (String, Vec<Note>) {
    let mut notes: Vec<Note> = Vec::new();
    let effective = total_seconds.or(userspace_seconds);
    let degraded = system_state == Some("degraded") || !failed_units.is_empty();

    if effective.is_none() && blame.is_empty() {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: "No boot timing data is available on this system, so there is nothing to explain. Boot timing needs systemd running as the init system.".to_string(),
        });
        return ("No boot timing data".to_string(), notes);
    }

    if let Some(total) = total_seconds {
        let parts: Vec<String> = phases
            .iter()
            .map(|p| {
                format!(
                    "{} {}",
                    p.phase.label().to_lowercase(),
                    sys::human_seconds(p.seconds)
                )
            })
            .collect();
        notes.push(Note {
            level: if total > 45.0 {
                NoteLevel::Look
            } else if total > 20.0 {
                NoteLevel::Watch
            } else {
                NoteLevel::Good
            },
            text: format!(
                "Boot finished in {}: {}.",
                sys::human_seconds(total),
                parts.join(", ")
            ),
        });
    } else if let Some(userspace) = userspace_seconds {
        notes.push(Note {
            level: if userspace > 45.0 {
                NoteLevel::Look
            } else {
                NoteLevel::Good
            },
            text: format!(
                "Services took {} to start. systemd reported no firmware or kernel time, which is normal in a virtual machine or container, so this is not the full power-on time.",
                sys::human_seconds(userspace)
            ),
        });
    }

    // Where the time sits before services start.
    if let Some(total) = total_seconds {
        let pre_linux = phase_seconds(phases, BootPhaseKind::Firmware)
            + phase_seconds(phases, BootPhaseKind::Loader);
        if total > 0.0 && pre_linux / total >= 0.4 && pre_linux >= 5.0 {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "{} of the boot happens before Linux starts (firmware and boot loader). No service tuning can shorten that part; firmware settings such as fast boot, or a shorter boot menu timeout, can.",
                    sys::human_seconds(pre_linux)
                ),
            });
        }
        let kernel_side = phase_seconds(phases, BootPhaseKind::Kernel)
            + phase_seconds(phases, BootPhaseKind::Initrd);
        if total > 0.0 && kernel_side / total >= 0.3 && kernel_side >= 5.0 {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "The kernel and early boot take {} of the boot. Slow storage, a driver waiting on hardware, or a disk encryption prompt usually sits in this part.",
                    sys::human_seconds(kernel_side)
                ),
            });
        }
    }

    // The slowest unit, when it stands out.
    if let Some((unit, secs)) = blame.first() {
        let share = percent(*secs, userspace_seconds.unwrap_or(0.0));
        // The share test needs an absolute floor: on a two-second
        // boot every unit is a large share, and none of them is a
        // problem worth naming.
        if *secs >= 3.0 || (*secs >= 2.0 && share >= 20.0) {
            let note_text = match unit_note(unit) {
                Some(what) => format!(" It is {}.", what),
                None => String::new(),
            };
            let fix_text = if unit_verdict(unit).is_some() {
                " `clinic check` judges whether disabling it is safe and offers the fix with a preview and undo."
            } else {
                " Units start in parallel, so this time overlaps with the others; it marks where to look, not a slice to subtract."
            };
            notes.push(Note {
                level: if *secs >= 5.0 {
                    NoteLevel::Look
                } else {
                    NoteLevel::Watch
                },
                text: format!(
                    "The slowest unit is {} at {}.{}{}",
                    unit,
                    sys::human_seconds(*secs),
                    note_text,
                    fix_text
                ),
            });
        }
    }

    // Waiting for the network is the classic self-inflicted wait.
    for (unit, secs) in blame {
        if unit.contains("wait-online") && *secs >= 1.0 {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "{} spends {} waiting for the network before boot is allowed to finish. On most desktops nothing needs the network that early; `clinic check` offers to disable it when that is safe.",
                    unit,
                    sys::human_seconds(*secs)
                ),
            });
            break;
        }
    }

    if !failed_units.is_empty() {
        let shown: Vec<&str> = failed_units.iter().take(5).map(|u| u.as_str()).collect();
        notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "This boot did not finish cleanly: {} unit(s) are in a failed state ({}). `clinic check` and `clinic logs` explain what failed.",
                failed_units.len(),
                shown.join(", ")
            ),
        });
    } else if system_state == Some("degraded") {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: "systemd reports the system as degraded, which means something failed during boot even though no failed unit is listed now. `clinic logs` shows recent errors.".to_string(),
        });
    }

    if notes.iter().all(|n| n.level == NoteLevel::Good) {
        notes.push(Note {
            level: NoteLevel::Good,
            text: "Nothing in this boot stands out: no unit dominates, nothing failed, and the total is in the normal range.".to_string(),
        });
    }

    let verdict = if degraded {
        "Worth a look"
    } else {
        match effective {
            Some(t) if t > 45.0 => "Slow boot",
            Some(t) if t > 20.0 => "Normal boot",
            Some(_) => "Fast boot",
            None => "Worth a look",
        }
    };
    (verdict.to_string(), notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIME_FULL: &str = "Startup finished in 3.112s (firmware) + 2.001s (loader) + 4.5s (kernel) + 2.25s (initrd) + 14.9s (userspace) = 26.763s\ngraphical.target reached after 14.213s in userspace.\n";
    const BLAME: &str = "  6.123s cups.service\n  1min 2.345s snapd.service\n    500ms dbus.service\n  12.0s NetworkManager-wait-online.service\n   2.0s NetworkManager.service\n";
    const CHAIN: &str = "The time when unit became active or started is printed after the \"@\" character.\nThe time the unit took to start is printed after the \"+\" character.\n\ngraphical.target @14.213s\n\u{2514}\u{2500}multi-user.target @14.100s\n  \u{2514}\u{2500}NetworkManager-wait-online.service @12.000s +11.900s\n    \u{2514}\u{2500}NetworkManager.service @2.100s +2.000s\n";

    #[test]
    fn parses_full_boot_time() {
        let t = parse_boot_time(TIME_FULL);
        assert_eq!(t.phases.len(), 5);
        assert_eq!(t.phases[0], (BootPhaseKind::Firmware, 3.112));
        assert!((t.total_seconds.unwrap() - 26.763).abs() < 0.001);
        assert_eq!(t.target.as_deref(), Some("graphical.target"));
        assert!((t.target_reached_seconds.unwrap() - 14.213).abs() < 0.001);
        assert!((parse_boot_total_seconds(TIME_FULL).unwrap() - 26.763).abs() < 0.001);
    }

    #[test]
    fn parses_userspace_only_boot_time() {
        let t = parse_boot_time(
            "Startup finished in 1.759s (userspace) \ndefault.target reached after 111ms in userspace.\n",
        );
        assert_eq!(t.phases, vec![(BootPhaseKind::Userspace, 1.759)]);
        assert!(t.total_seconds.is_none());
        assert_eq!(t.target.as_deref(), Some("default.target"));
        assert!((t.target_reached_seconds.unwrap() - 0.111).abs() < 0.001);
    }

    #[test]
    fn parses_blame_sorted() {
        let b = parse_blame(BLAME);
        assert_eq!(b.len(), 5);
        assert_eq!(b[0].0, "snapd.service");
        assert!((b[0].1 - 62.345).abs() < 0.001);
        assert_eq!(b[1].0, "NetworkManager-wait-online.service");
        assert!((b[4].1 - 0.5).abs() < 0.001);
    }

    #[test]
    fn durations_reject_junk() {
        assert!((parse_systemd_duration("1h 2min 3s").unwrap() - 3723.0).abs() < 0.001);
        assert!(parse_systemd_duration("inf s").is_none());
        assert!(parse_systemd_duration("-3s").is_none());
        assert!(parse_systemd_duration("NaNs").is_none());
        assert!(parse_systemd_duration("").is_none());
        assert!(parse_systemd_duration("12").is_none());
    }

    #[test]
    fn parses_critical_chain() {
        let chain = parse_critical_chain(CHAIN);
        assert_eq!(chain.len(), 4);
        assert_eq!(chain[0].unit, "graphical.target");
        assert!((chain[0].active_at_seconds - 14.213).abs() < 0.001);
        assert!(chain[0].start_seconds.is_none());
        assert_eq!(chain[2].unit, "NetworkManager-wait-online.service");
        assert!((chain[2].start_seconds.unwrap() - 11.9).abs() < 0.001);
    }

    #[test]
    fn parses_failed_units() {
        let units = parse_failed_units(
            "● sshd.service loaded failed failed OpenSSH server\n● cups.service loaded failed failed CUPS\n",
        );
        // The bullet is not a unit; the unit is the second field on
        // bulleted lines. The clinic passes --plain, which drops
        // the bullet, but both shapes parse.
        assert_eq!(units, vec!["sshd.service", "cups.service"]);
        let plain = parse_failed_units(
            "sshd.service loaded failed failed OpenSSH server\ncups.service loaded failed failed CUPS\nsshd.service loaded failed failed dup\n",
        );
        assert_eq!(plain, vec!["sshd.service", "cups.service"]);
    }

    #[test]
    fn unit_notes_cover_known_and_templated() {
        assert_eq!(
            unit_note("cups.service").as_deref(),
            Some("the printing system")
        );
        assert_eq!(
            unit_note("NetworkManager.service").as_deref(),
            Some("network connections (Wi-Fi and wired)")
        );
        assert!(unit_note("user@1000.service")
            .unwrap()
            .contains("user session"));
        assert!(unit_note("systemd-fsck@dev-sda1.service")
            .unwrap()
            .contains("checking a filesystem"));
        assert!(unit_note("home.mount").unwrap().contains("mounting"));
        assert!(unit_note("some-random.service").is_none());
    }

    #[test]
    fn report_from_fixtures() {
        let report = collect_from(
            Some(TIME_FULL),
            Some(BLAME),
            Some(CHAIN),
            Some("running"),
            Some(""),
            MountTableSummary::default(),
            BootEntriesSummary::default(),
            InitramfsSummary::default(),
            SysctlConfigSummary::default(),
            ModulesLoadSummary::default(),
            CrypttabSummary::default(),
            TmpfilesSummary::default(),
            &BootOptions { top: 2 },
        );
        assert_eq!(report.verdict, "Normal boot");
        assert!((report.total_seconds.unwrap() - 26.763).abs() < 0.001);
        assert_eq!(report.phases.len(), 5);
        let userspace = report
            .phases
            .iter()
            .find(|p| p.phase == BootPhaseKind::Userspace)
            .unwrap();
        assert!((userspace.percent_of_total - 55.7).abs() < 0.2);
        assert_eq!(report.units_measured, 5);
        assert_eq!(report.slowest.len(), 2);
        assert_eq!(report.hidden_units, 3);
        assert_eq!(report.slowest[0].unit, "snapd.service");
        assert_eq!(
            report.slowest[0].note.as_deref(),
            Some("the Snap package daemon")
        );
        assert_eq!(report.critical_chain.len(), 4);
        assert!(report.failed_units.is_empty());
        assert!(report.unavailable.is_empty());
        // The wait-online unit earns its own note.
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("waiting for the network")));
        // Snapd is in the verdict table, so the note points at check.
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("clinic check") && n.text.contains("snapd")));
    }

    #[test]
    fn degraded_boot_is_worth_a_look() {
        let report = collect_from(
            Some(TIME_FULL),
            Some(BLAME),
            Some(CHAIN),
            Some("degraded"),
            Some("sshd.service loaded failed failed OpenSSH server\n"),
            MountTableSummary::default(),
            BootEntriesSummary::default(),
            InitramfsSummary::default(),
            SysctlConfigSummary::default(),
            ModulesLoadSummary::default(),
            CrypttabSummary::default(),
            TmpfilesSummary::default(),
            &BootOptions::default(),
        );
        assert_eq!(report.verdict, "Worth a look");
        assert_eq!(report.failed_units, vec!["sshd.service"]);
        assert!(report
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Look && n.text.contains("did not finish cleanly")));
    }

    #[test]
    fn slow_firmware_heavy_boot() {
        let time = "Startup finished in 20.0s (firmware) + 5.0s (loader) + 3.0s (kernel) + 10.0s (userspace) = 38.0s\nmulti-user.target reached after 9.5s in userspace.\n";
        let report = collect_from(
            Some(time),
            Some(" 1.0s dbus.service\n"),
            Some("multi-user.target @9.5s\n"),
            Some("running"),
            Some(""),
            MountTableSummary::default(),
            BootEntriesSummary::default(),
            InitramfsSummary::default(),
            SysctlConfigSummary::default(),
            ModulesLoadSummary::default(),
            CrypttabSummary::default(),
            TmpfilesSummary::default(),
            &BootOptions::default(),
        );
        assert_eq!(report.verdict, "Normal boot");
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("before Linux starts")));
    }

    #[test]
    fn no_data_anywhere() {
        let report = collect_from(
            None,
            None,
            None,
            None,
            None,
            MountTableSummary::default(),
            BootEntriesSummary::default(),
            InitramfsSummary::default(),
            SysctlConfigSummary::default(),
            ModulesLoadSummary::default(),
            CrypttabSummary::default(),
            TmpfilesSummary::default(),
            &BootOptions::default(),
        );
        assert_eq!(report.verdict, "No boot timing data");
        assert!(report.total_seconds.is_none());
        assert!(report.phases.is_empty());
        assert!(report.slowest.is_empty());
        assert_eq!(report.unavailable.len(), 3);
    }

    #[test]
    fn userspace_only_vm_boot() {
        let report = collect_from(
            Some("Startup finished in 1.759s (userspace) \ndefault.target reached after 111ms in userspace.\n"),
            Some("1.445s hatch-ca-trust.service\n 911ms ldconfig.service\n"),
            Some("default.target @111ms\n"),
            Some("running"),
            Some(""),
            MountTableSummary::default(),
            BootEntriesSummary::default(),
            InitramfsSummary::default(),
            SysctlConfigSummary::default(),
            ModulesLoadSummary::default(),
            CrypttabSummary::default(),
            TmpfilesSummary::default(),
            &BootOptions::default(),
        );
        assert_eq!(report.verdict, "Fast boot");
        assert!(report.total_seconds.is_none());
        assert_eq!(report.phases.len(), 1);
        assert!((report.phases[0].percent_of_total - 100.0).abs() < 0.001);
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("virtual machine or container")));
        assert_eq!(
            report.slowest[1].note.as_deref(),
            Some("refreshing the shared library cache")
        );
    }
}
