//! Kernel safety settings: are the kernel's own locks on?
//!
//! The kernel carries a small set of switches that decide
//! what an ordinary local account may learn or do: who may
//! read the kernel log, whether kernel memory addresses are
//! shown to everyone, whether one program may attach to
//! another program of the same user, whether a privileged
//! program may leave a core dump behind, and two network
//! guards. Distributions ship them on, but a tuning guide,
//! a container host setup, or an old configuration file can
//! switch one off, and nothing in the clinic read them, so
//! a machine with every lock open scored clean.
//!
//! Only provable states score. Each judged setting is read
//! from its file under /proc/sys, and a setting scores only
//! when its current value is the open one. A missing file
//! (a kernel built without that switch, such as Yama) is
//! simply not judged, and a value that does not parse as a
//! number proves nothing and stays quiet. The redirect
//! setting is judged only when the machine provably does
//! not forward packets, because a router is a deliberate
//! setup. Settings whose right value depends on the
//! workload, such as unprivileged user namespaces (web
//! browsers sandbox with them) or the magic SysRq key, are
//! not judged at all.
//!
//! The fix writes the safe value with sysctl, one step per
//! setting, each with an undo restoring the value that was
//! there. The executor accepts only those six settings
//! written to a plain number, so a buggy check cannot turn
//! this route into a general kernel tuner. A sysctl write
//! lasts until the next reboot, so the finding also prints
//! the exact lines to put in /etc/sysctl.d to make the
//! change stick; the clinic does not write that file
//! itself. In a container the host owns the kernel
//! settings, so the check skips there.

use std::path::{Path, PathBuf};

use clinic_core::firewall::in_container;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Safety,
    ScoreCategory, Severity,
};

pub struct KernelSettingsCheck;

/// One judged kernel setting.
struct Setting {
    /// The sysctl name, as sysctl -w takes it.
    key: &'static str,
    /// The file under /proc/sys that carries the value.
    proc_path: &'static str,
    /// The value the fix writes.
    safe_value: i64,
    /// Hygiene points when the setting is open.
    points: f32,
    severity: Severity,
    /// Plain words: what the open value allows.
    open_meaning: &'static str,
}

/// Whether a value is the open (risky) one. Every judged
/// setting is open at exactly one end: the restrict and
/// guard switches are open at 0 (the guard is off), while
/// suid_dumpable and accept_redirects are open at any
/// nonzero value (the risky behaviour is allowed).
fn is_open(setting: &Setting, value: i64) -> bool {
    match setting.key {
        "fs.suid_dumpable" | "net.ipv4.conf.all.accept_redirects" => value != 0,
        _ => value == 0,
    }
}

const SETTINGS: &[Setting] = &[
    Setting {
        key: "kernel.dmesg_restrict",
        proc_path: "kernel/dmesg_restrict",
        safe_value: 1,
        points: 1.5,
        severity: Severity::Low,
        open_meaning: "every local account can read the kernel log, which names \
                       hardware, addresses, and errors that help plan an attack",
    },
    Setting {
        key: "kernel.kptr_restrict",
        proc_path: "kernel/kptr_restrict",
        safe_value: 1,
        points: 1.5,
        severity: Severity::Low,
        open_meaning: "kernel memory addresses are printed for everyone, which \
                       removes a layer an attacker must guess past",
    },
    Setting {
        key: "kernel.yama.ptrace_scope",
        proc_path: "kernel/yama/ptrace_scope",
        safe_value: 1,
        points: 1.5,
        severity: Severity::Low,
        open_meaning: "any program can attach to another program of the same \
                       user and read its memory, so one compromised program \
                       can steal from its neighbours",
    },
    Setting {
        key: "fs.suid_dumpable",
        proc_path: "fs/suid_dumpable",
        safe_value: 0,
        points: 2.5,
        severity: Severity::Medium,
        open_meaning: "a privileged program that crashes can leave a core dump \
                       behind, and the dump can carry secrets the program \
                       held in memory",
    },
    Setting {
        key: "net.ipv4.tcp_syncookies",
        proc_path: "net/ipv4/tcp_syncookies",
        safe_value: 1,
        points: 1.0,
        severity: Severity::Low,
        open_meaning: "the machine can be tied up by a flood of half-open \
                       connections, because the kernel's overflow guard is off",
    },
    Setting {
        key: "net.ipv4.conf.all.accept_redirects",
        proc_path: "net/ipv4/conf/all/accept_redirects",
        safe_value: 0,
        points: 1.0,
        severity: Severity::Low,
        open_meaning: "the machine accepts routing redirects from the network, \
                       so a hostile device on the local network can steer \
                       its traffic through itself",
    },
];

/// Most hygiene points this check can take. The settings
/// are independent locks, so their points add, but one
/// check should not be able to spend the whole category.
const MAX_POINTS: f32 = 6.0;

/// One setting found open, with the value it holds now.
struct OpenSetting {
    setting: &'static Setting,
    value: i64,
}

/// Read one setting's value under `root`. A missing file or
/// a value that is not a plain number reads as None: the
/// setting is not judged.
fn read_value(root: &Path, proc_path: &str) -> Option<i64> {
    let path: PathBuf = root.join("proc/sys").join(proc_path);
    let text = std::fs::read_to_string(path).ok()?;
    text.trim().parse::<i64>().ok()
}

impl Check for KernelSettingsCheck {
    fn id(&self) -> &'static str {
        "kernel-settings"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        self.run_with_root(ctx, Path::new("/"), in_container())
    }
}

impl KernelSettingsCheck {
    fn run_with_root(&self, _ctx: &CheckContext, root: &Path, container: bool) -> CheckOutcome {
        if container {
            return CheckOutcome::skipped(
                "running in a container; the host owns the kernel settings",
            );
        }
        // Redirects are judged only on a machine that
        // provably does not forward packets. An unreadable
        // forwarding value proves nothing either way.
        let forwarding = read_value(root, "net/ipv4/ip_forward");
        let mut judged = 0usize;
        let mut open: Vec<OpenSetting> = Vec::new();
        for setting in SETTINGS {
            if setting.key == "net.ipv4.conf.all.accept_redirects" && forwarding != Some(0) {
                continue;
            }
            let Some(value) = read_value(root, setting.proc_path) else {
                continue;
            };
            judged += 1;
            if is_open(setting, value) {
                open.push(OpenSetting { setting, value });
            }
        }
        if judged == 0 {
            return CheckOutcome::skipped(
                "none of the kernel settings this check judges could be read on this machine",
            );
        }
        if open.is_empty() {
            return CheckOutcome::clean();
        }
        CheckOutcome::findings(vec![build_finding(&open)])
    }
}

fn build_finding(open: &[OpenSetting]) -> Finding {
    let severity = open
        .iter()
        .map(|o| o.setting.severity)
        .max()
        .unwrap_or(Severity::Low);
    let raw_points: f32 = open.iter().map(|o| o.setting.points).sum();
    let points = raw_points.min(MAX_POINTS);

    let names: Vec<&str> = open.iter().map(|o| o.setting.key).collect();
    let title = if open.len() == 1 {
        format!("A kernel safety setting is switched off: {}", names[0])
    } else {
        format!("{} kernel safety settings are switched off", open.len())
    };

    let mut lines = String::new();
    for o in open {
        lines.push_str(&format!(
            "- {} is {} (safe: {}): {}.\n",
            o.setting.key, o.value, o.setting.safe_value, o.setting.open_meaning
        ));
    }
    let persist: Vec<String> = open
        .iter()
        .map(|o| format!("{} = {}", o.setting.key, o.setting.safe_value))
        .collect();
    let explanation = format!(
        "The kernel has switches that decide what an ordinary local account \
         may learn or do. Distributions ship them on, but a tuning guide or \
         an old configuration file can switch one off. These are open now:\n\
         {}\n\
         The fix writes the safe value for each one. A sysctl write lasts \
         until the next reboot, so to make the change stick, put these \
         lines in a file under /etc/sysctl.d (for example \
         /etc/sysctl.d/99-linux-clinic.conf) and they will be applied at \
         every boot:\n{}\n\
         Two honest tradeoffs: restricting the kernel log also stops \
         unprivileged tools from reading it, and the ptrace setting at 1 \
         still lets a debugger follow the program it started, but not \
         attach to unrelated programs of the same user.",
        lines.trim_end(),
        persist.join("\n")
    );

    let reason = if raw_points > MAX_POINTS {
        format!(
            "Kernel safety settings open: {} ({:.1} points, capped at {:.1})",
            names.join(", "),
            raw_points,
            MAX_POINTS
        )
    } else {
        format!(
            "Kernel safety settings open: {} ({:.1} points)",
            names.join(", "),
            points
        )
    };

    let steps: Vec<FixStep> = open
        .iter()
        .map(|o| FixStep::Command {
            program: "sysctl".into(),
            args: vec![
                "-w".into(),
                format!("{}={}", o.setting.key, o.setting.safe_value),
            ],
            sudo: true,
            description: format!("Set {} to {}", o.setting.key, o.setting.safe_value),
            undo: Some(Box::new(FixStep::Command {
                program: "sysctl".into(),
                args: vec!["-w".into(), format!("{}={}", o.setting.key, o.value)],
                sudo: true,
                description: format!("Set {} back to {}", o.setting.key, o.value),
                undo: None,
            })),
        })
        .collect();
    let fix = FixPlan::new(
        "Switch the open kernel safety settings back on",
        Safety::Confirm,
        steps,
    )
    .with_warning(
        "These writes take effect at once and last until the next reboot; \
         the finding lists the lines that make them permanent. Undo \
         restores each setting's old value. If you switched one of these \
         off on purpose, for example to debug with a tool that attaches \
         to running programs, leave it and ignore this check instead.",
    );

    Finding::new(
        "kernel-settings-open",
        "kernel-settings",
        Family::Hygiene,
        title,
        explanation,
        severity,
    )
    .with_deduction(Deduction::new(ScoreCategory::Hygiene, points, reason))
    .with_fix(fix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::config::Config;
    use clinic_core::distro::DistroInfo;

    fn ctx() -> CheckContext {
        CheckContext {
            home: PathBuf::from("/home/test"),
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: 1_700_000_000,
        }
    }

    fn write_setting(root: &Path, proc_path: &str, value: &str) {
        let path = root.join("proc/sys").join(proc_path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, format!("{}\n", value)).unwrap();
    }

    /// A machine with every judged setting at its safe value.
    fn safe_machine(root: &Path) {
        write_setting(root, "kernel/dmesg_restrict", "1");
        write_setting(root, "kernel/kptr_restrict", "1");
        write_setting(root, "kernel/yama/ptrace_scope", "1");
        write_setting(root, "fs/suid_dumpable", "0");
        write_setting(root, "net/ipv4/tcp_syncookies", "1");
        write_setting(root, "net/ipv4/conf/all/accept_redirects", "0");
        write_setting(root, "net/ipv4/ip_forward", "0");
    }

    #[test]
    fn safe_machine_is_clean() {
        let tmp = tempfile::tempdir().unwrap();
        safe_machine(tmp.path());
        let out = KernelSettingsCheck.run_with_root(&ctx(), tmp.path(), false);
        assert!(out.skipped.is_none());
        assert!(out.findings.is_empty());
    }

    #[test]
    fn open_settings_score_with_reasons_and_undo() {
        let tmp = tempfile::tempdir().unwrap();
        safe_machine(tmp.path());
        write_setting(tmp.path(), "kernel/dmesg_restrict", "0");
        write_setting(tmp.path(), "fs/suid_dumpable", "2");
        let out = KernelSettingsCheck.run_with_root(&ctx(), tmp.path(), false);
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.id, "kernel-settings-open");
        // suid_dumpable is the Medium one, so it sets severity.
        assert_eq!(f.severity, Severity::Medium);
        let d = f.deduction.as_ref().unwrap();
        assert_eq!(d.points, 4.0);
        assert!(d.reason.contains("kernel.dmesg_restrict"));
        assert!(d.reason.contains("fs.suid_dumpable"));
        assert!(f.explanation.contains("kernel.dmesg_restrict = 1"));
        assert!(f.explanation.contains("fs.suid_dumpable = 0"));
        let fix = f.fix.as_ref().unwrap();
        assert_eq!(fix.safety, Safety::Confirm);
        assert_eq!(fix.steps.len(), 2);
        let preview = fix.preview();
        assert!(preview.contains(&"sudo sysctl -w kernel.dmesg_restrict=1".to_string()));
        assert!(preview.contains(&"sudo sysctl -w fs.suid_dumpable=0".to_string()));
        // Undo restores the exact old values.
        for step in &fix.steps {
            let FixStep::Command { undo, .. } = step else {
                panic!("fix steps must be commands");
            };
            let Some(undo) = undo else {
                panic!("every sysctl step carries an undo");
            };
            let FixStep::Command { args, .. } = undo.as_ref() else {
                panic!("undo must be a command");
            };
            assert!(args[1].ends_with("=0") || args[1].ends_with("=2"));
        }
    }

    #[test]
    fn points_are_capped_with_all_settings_open() {
        let tmp = tempfile::tempdir().unwrap();
        safe_machine(tmp.path());
        write_setting(tmp.path(), "kernel/dmesg_restrict", "0");
        write_setting(tmp.path(), "kernel/kptr_restrict", "0");
        write_setting(tmp.path(), "kernel/yama/ptrace_scope", "0");
        write_setting(tmp.path(), "fs/suid_dumpable", "1");
        write_setting(tmp.path(), "net/ipv4/tcp_syncookies", "0");
        write_setting(tmp.path(), "net/ipv4/conf/all/accept_redirects", "1");
        let out = KernelSettingsCheck.run_with_root(&ctx(), tmp.path(), false);
        let f = &out.findings[0];
        let d = f.deduction.as_ref().unwrap();
        assert_eq!(d.points, MAX_POINTS);
        assert!(d.reason.contains("capped"));
        assert_eq!(f.fix.as_ref().unwrap().steps.len(), 6);
    }

    #[test]
    fn redirects_are_quiet_on_a_forwarding_machine() {
        let tmp = tempfile::tempdir().unwrap();
        safe_machine(tmp.path());
        write_setting(tmp.path(), "net/ipv4/conf/all/accept_redirects", "1");
        write_setting(tmp.path(), "net/ipv4/ip_forward", "1");
        let out = KernelSettingsCheck.run_with_root(&ctx(), tmp.path(), false);
        assert!(out.findings.is_empty());
    }

    #[test]
    fn missing_and_unreadable_settings_are_not_judged() {
        let tmp = tempfile::tempdir().unwrap();
        // No yama file (kernel without Yama), a garbled value,
        // and one readable safe setting: clean, not skipped.
        write_setting(tmp.path(), "kernel/dmesg_restrict", "1");
        write_setting(tmp.path(), "kernel/kptr_restrict", "soon");
        let out = KernelSettingsCheck.run_with_root(&ctx(), tmp.path(), false);
        assert!(out.skipped.is_none());
        assert!(out.findings.is_empty());
    }

    #[test]
    fn nothing_readable_skips() {
        let tmp = tempfile::tempdir().unwrap();
        let out = KernelSettingsCheck.run_with_root(&ctx(), tmp.path(), false);
        assert!(out.skipped.is_some());
        assert!(out.findings.is_empty());
    }

    #[test]
    fn container_skips() {
        let tmp = tempfile::tempdir().unwrap();
        safe_machine(tmp.path());
        write_setting(tmp.path(), "kernel/dmesg_restrict", "0");
        let out = KernelSettingsCheck.run_with_root(&ctx(), tmp.path(), true);
        assert!(out.skipped.is_some());
        assert!(out.findings.is_empty());
    }

    #[test]
    fn stricter_values_stay_quiet() {
        let tmp = tempfile::tempdir().unwrap();
        safe_machine(tmp.path());
        // kptr_restrict 2 and ptrace_scope 3 are stricter
        // than the fix values and must not score.
        write_setting(tmp.path(), "kernel/kptr_restrict", "2");
        write_setting(tmp.path(), "kernel/yama/ptrace_scope", "3");
        let out = KernelSettingsCheck.run_with_root(&ctx(), tmp.path(), false);
        assert!(out.findings.is_empty());
    }
}
