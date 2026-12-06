//! Failed systemd units: what failed, why, and the likely fix.

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Safety,
    ScoreCategory, Severity,
};

const MAX_UNITS: usize = 10;

pub struct FailedUnitsCheck;

impl Check for FailedUnitsCheck {
    fn id(&self) -> &'static str {
        "failed-units"
    }

    fn family(&self) -> Family {
        Family::Services
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        // System units and user units: a failed user service (syncthing,
        // a backup timer) matters as much as a system one.
        let system = failed_units(false);
        let user = failed_units(true);
        if system.is_none() && user.is_none() {
            return CheckOutcome::skipped("systemctl unavailable");
        }
        let mut units: Vec<(String, bool)> = Vec::new();
        if let Some(list) = system {
            units.extend(list.into_iter().map(|u| (u, false)));
        }
        if let Some(list) = user {
            units.extend(list.into_iter().map(|u| (u, true)));
        }
        if units.is_empty() {
            return CheckOutcome::clean();
        }

        let findings = units
            .into_iter()
            .take(MAX_UNITS)
            .map(|(unit, is_user)| {
                let error_line = last_error_line(&unit, is_user);
                let hint = hint_for(&unit, error_line.as_deref());
                let scope = if is_user { " (user service)" } else { "" };
                let explanation = match &error_line {
                    Some(e) => format!(
                        "{}{} is in a failed state. Its last log line: \"{}\". {}",
                        unit, scope, e, hint
                    ),
                    None => format!("{}{} is in a failed state. {}", unit, scope, hint),
                };
                let mut finding = Finding::new(
                    format!("failed-{}{}", if is_user { "user-" } else { "" }, unit),
                    self.id(),
                    Family::Services,
                    format!("{} has failed", unit),
                    explanation,
                    Severity::High,
                )
                .with_deduction(Deduction::new(
                    ScoreCategory::FailedServices,
                    4.0,
                    format!("{} is in a failed state", unit),
                ));
                // Restart only makes sense for units systemctl can
                // restart. Device and target units fail as a symptom;
                // offering a restart that errors helps nobody. The
                // unit name must also be safe to pass as a command
                // argument; a name systemctl would read as an option
                // gets the finding without the fix.
                if restart_fix_offered(&unit) {
                    let mut args = Vec::new();
                    if is_user {
                        args.push("--user".into());
                    }
                    args.push("restart".into());
                    args.push(unit.clone());
                    finding = finding.with_fix(FixPlan::new(
                        format!("Restart {}", unit),
                        Safety::Confirm,
                        vec![FixStep::Command {
                            program: "systemctl".into(),
                            args,
                            sudo: !is_user,
                            description: format!("Restart {}", unit),
                            undo: None,
                        }],
                    ));
                }
                finding
            })
            .collect();
        CheckOutcome::findings(findings)
    }
}

/// Parse `systemctl --failed` lines: "● foo.service loaded failed failed Desc".
fn parse_failed(stdout: &str) -> Vec<String> {
    let mut units = Vec::new();
    for line in stdout.lines() {
        for tok in line.split_whitespace() {
            if tok.contains('.')
                && (tok.ends_with(".service")
                    || tok.ends_with(".mount")
                    || tok.ends_with(".timer")
                    || tok.ends_with(".socket")
                    || tok.ends_with(".target")
                    || tok.ends_with(".device"))
            {
                units.push(tok.to_string());
                break;
            }
        }
    }
    units
}

fn failed_units(user: bool) -> Option<Vec<String>> {
    let mut args = Vec::new();
    if user {
        args.push("--user");
    }
    args.extend(["--failed", "--no-legend", "--no-pager"]);
    let out = sys::run_capture("systemctl", &args)?;
    if !out.success {
        return None;
    }
    Some(parse_failed(&out.stdout))
}

fn restartable(unit: &str) -> bool {
    unit.ends_with(".service")
        || unit.ends_with(".timer")
        || unit.ends_with(".socket")
        || unit.ends_with(".mount")
        || unit.ends_with(".path")
}

/// A restart fix is offered only for restartable unit types whose
/// name is safe as a systemctl argument (see unit_arg_safe).
fn restart_fix_offered(unit: &str) -> bool {
    restartable(unit) && crate::unit_arg_safe(unit)
}

fn last_error_line(unit: &str, user: bool) -> Option<String> {
    let mut args = Vec::new();
    if user {
        args.push("--user");
    }
    args.extend(["-u", unit, "-n", "8", "--no-pager", "-o", "cat"]);
    let out = sys::run_capture("journalctl", &args)?;
    if !out.success {
        return None;
    }
    out.stdout
        .lines()
        .map(|l| l.trim())
        .rfind(|l| !l.is_empty())
        // Log lines are untrusted text headed for a terminal: strip
        // control characters so a crafted log cannot inject escapes.
        .map(|l| sys::sanitize_display(&l.chars().take(220).collect::<String>()))
}

/// Plain-language likely-cause hints from the unit name and last log line.
fn hint_for(unit: &str, error: Option<&str>) -> String {
    let e = error.unwrap_or("").to_lowercase();
    if unit.ends_with(".mount") || e.contains("failed to mount") {
        return "Mount failures usually mean a drive in /etc/fstab is missing, \
                renamed, or not unlocked yet. Check the device exists (`lsblk`) and \
                that the fstab entry still matches it."
            .to_string();
    }
    if e.contains("permission denied") {
        return "The service hit a permission wall. Check the ownership and modes of \
                the files it touches, and whether SELinux/AppArmor is denying it \
                (`ausearch -m avc` or `journalctl -k`)."
            .to_string();
    }
    if e.contains("no such file or directory") {
        return "Something the service needs is missing: a binary, a config file, or \
                a directory. Compare the paths in its unit file \
                (`systemctl cat <unit>`) with what exists on disk."
            .to_string();
    }
    if e.contains("connection refused") || e.contains("could not connect") {
        return "It could not reach something it depends on (a database, a socket, \
                the network). Check the dependency is running, then restart this unit."
            .to_string();
    }
    if e.contains("address already in use") {
        return "Its port is taken by another process. `ss -tlnp` shows who holds the \
                port; stop the squatter or move this service to a free port."
            .to_string();
    }
    if e.contains("exit-code") || e.contains("exited") {
        return "The process exited with an error. The full story is in \
                `journalctl -u <unit> -n 50`; a restart often clears transient \
                failures, but if it fails again the log will say why."
            .to_string();
    }
    "A restart clears many transient failures. If it fails again, \
     `journalctl -u <unit> -n 50` shows the full error trail."
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_failed_units() {
        let s = "● foo.service loaded failed failed Foo Service\n  bar.mount loaded failed failed /mnt/bar\n\n2 loaded units listed.\n";
        let u = parse_failed(s);
        assert_eq!(u, vec!["foo.service", "bar.mount"]);
    }

    #[test]
    fn hint_for_mount() {
        assert!(hint_for("mnt-data.mount", None).contains("fstab"));
    }

    #[test]
    fn restart_fix_needs_a_safe_unit_name() {
        assert!(restart_fix_offered("foo.service"));
        assert!(restart_fix_offered("mnt-data.mount"));
        // Names systemctl could read as options get no fix; the
        // finding still reports the failed unit.
        assert!(!restart_fix_offered("-.mount"));
        assert!(!restart_fix_offered("--force.service"));
        // Non-restartable types never get the fix either.
        assert!(!restart_fix_offered("foo.device"));
        assert!(!restart_fix_offered("multi-user.target"));
    }
}
