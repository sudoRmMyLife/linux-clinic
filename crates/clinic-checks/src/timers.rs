//! Timers that will never fire: scheduled jobs silently not happening.
//!
//! The failed-units check catches a timer that is itself in a failed
//! state, and a service that fails when its timer fires. What it
//! cannot see is a timer that looks fine on paper but will never run
//! its job:
//!
//! - The timer unit file has a bad setting, so systemd refuses to
//!   load it. The timer stays inactive even though it is enabled.
//! - The timer is enabled but not running, so nothing is scheduled
//!   until the next boot (or until someone starts it).
//! - The timer is waiting but has no next run scheduled and has
//!   never fired, so the job has silently never happened.
//! - The timer fires a service that does not exist, or one that is
//!   masked. The schedule looks alive; the job never runs.
//!
//! Deliberate states stay quiet: disabled and static timers are not
//! flagged for being inactive, a masked timer is an admin decision,
//! and a one-shot timer that already elapsed did its job. A timer in
//! a failed state belongs to the failed-units check and is not
//! reported twice.

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Safety,
    ScoreCategory, Severity,
};

/// Timers examined per scope. Real machines have a few dozen at most;
/// the cap keeps a pathological unit list from stalling the checkup.
const MAX_TIMERS: usize = 40;
const MAX_FINDINGS: usize = 10;

pub struct TimersCheck;

impl Check for TimersCheck {
    fn id(&self) -> &'static str {
        "timers"
    }

    fn family(&self) -> Family {
        Family::Services
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let system = examine_scope(false);
        let user = examine_scope(true);
        if system.is_none() && user.is_none() {
            return CheckOutcome::skipped("systemctl unavailable");
        }
        let mut findings = Vec::new();
        for scope in [system, user].into_iter().flatten() {
            findings.extend(scope);
        }
        if findings.is_empty() {
            return CheckOutcome::clean();
        }
        findings.truncate(MAX_FINDINGS);
        CheckOutcome::findings(findings)
    }
}

/// Everything the classifier needs to know about one timer.
struct TimerInfo {
    unit: String,
    is_user: bool,
    load_state: String,
    active_state: String,
    sub_state: String,
    unit_file_state: String,
    has_next: bool,
    ever_fired: bool,
    /// The unit this timer activates, when systemd reports one.
    triggers: Option<String>,
    /// Load state of the triggered unit ("loaded", "not-found", ...).
    trigger_load_state: Option<String>,
    description: Option<String>,
}

/// Why a timer will never fire its job.
#[derive(Debug, PartialEq)]
enum Problem {
    /// systemd refused the unit file (bad setting or load error).
    BrokenUnitFile,
    /// Enabled but not running; nothing is scheduled.
    EnabledNotRunning,
    /// Waiting, but no next run and no past run.
    NoNextRun,
    /// Fires a unit that does not exist.
    MissingTarget(String),
    /// Fires a unit that is masked, so the job is refused.
    MaskedTarget(String),
}

fn classify(info: &TimerInfo) -> Option<Problem> {
    // A failed timer is the failed-units check's finding, not ours.
    if info.active_state == "failed" {
        return None;
    }
    // A masked timer is an admin decision, not an accident.
    if info.load_state == "masked" || info.unit_file_state == "masked" {
        return None;
    }
    if info.load_state == "bad-setting" || info.load_state == "error" {
        return Some(Problem::BrokenUnitFile);
    }
    // A one-shot timer that already elapsed did its job.
    if info.sub_state == "elapsed" {
        return None;
    }
    let enabled = matches!(info.unit_file_state.as_str(), "enabled" | "enabled-runtime");
    if info.active_state == "inactive" && enabled {
        return Some(Problem::EnabledNotRunning);
    }
    if info.active_state == "active" && info.sub_state == "waiting" {
        if let (Some(target), Some(load)) = (&info.triggers, &info.trigger_load_state) {
            match load.as_str() {
                "not-found" => return Some(Problem::MissingTarget(target.clone())),
                "masked" => return Some(Problem::MaskedTarget(target.clone())),
                _ => {}
            }
        }
        if !info.has_next && !info.ever_fired {
            return Some(Problem::NoNextRun);
        }
    }
    None
}

fn examine_scope(user: bool) -> Option<Vec<Finding>> {
    let rows = list_timers(user)?;
    let mut findings = Vec::new();
    for row in rows.iter().take(MAX_TIMERS) {
        let Some(info) = timer_info(&row.unit, user, row.has_next) else {
            continue;
        };
        if let Some(problem) = classify(&info) {
            findings.push(finding_for(&info, &problem));
        }
    }
    Some(findings)
}

struct TimerRow {
    unit: String,
    has_next: bool,
}

/// Parse `systemctl list-timers --all --no-legend` rows. The NEXT and
/// LAST columns are dates with spaces, or "-" when there is none, so
/// rows are anchored on the unit name instead of column positions.
fn parse_list_timers(stdout: &str) -> Vec<TimerRow> {
    let mut rows = Vec::new();
    for line in stdout.lines() {
        let Some(unit) = line.split_whitespace().find(|tok| tok.ends_with(".timer")) else {
            continue;
        };
        rows.push(TimerRow {
            unit: unit.to_string(),
            has_next: !line.trim_start().starts_with("- "),
        });
    }
    rows
}

fn list_timers(user: bool) -> Option<Vec<TimerRow>> {
    let mut args = Vec::new();
    if user {
        args.push("--user");
    }
    args.extend(["list-timers", "--all", "--no-legend", "--no-pager"]);
    let out = sys::run_capture("systemctl", &args)?;
    if !out.success {
        return None;
    }
    Some(parse_list_timers(&out.stdout))
}

/// Parse `systemctl show` key=value output into a lookup.
fn parse_show(stdout: &str) -> Vec<(String, String)> {
    stdout
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

fn show_value<'a>(props: &'a [(String, String)], key: &str) -> &'a str {
    props
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

fn timer_info(unit: &str, user: bool, has_next: bool) -> Option<TimerInfo> {
    let mut args = Vec::new();
    if user {
        args.push("--user");
    }
    args.extend([
        "show",
        unit,
        "-p",
        "LoadState",
        "-p",
        "ActiveState",
        "-p",
        "SubState",
        "-p",
        "UnitFileState",
        "-p",
        "NextElapseUSecRealtime",
        "-p",
        "NextElapseUSecMonotonic",
        "-p",
        "LastTriggerUSec",
        "-p",
        "Triggers",
        "-p",
        "Description",
    ]);
    let out = sys::run_capture("systemctl", &args)?;
    if !out.success {
        return None;
    }
    let props = parse_show(&out.stdout);
    let triggers = show_value(&props, "Triggers")
        .split_whitespace()
        .next()
        .map(|s| s.to_string());
    let trigger_load_state = triggers
        .as_deref()
        .and_then(|target| unit_load_state(target, user));
    let description = {
        let d = show_value(&props, "Description");
        if d.is_empty() {
            None
        } else {
            // Unit descriptions come from unit files; treat them as
            // untrusted display text.
            Some(sys::sanitize_display(
                &d.chars().take(120).collect::<String>(),
            ))
        }
    };
    Some(TimerInfo {
        unit: unit.to_string(),
        is_user: user,
        load_state: show_value(&props, "LoadState").to_string(),
        active_state: show_value(&props, "ActiveState").to_string(),
        sub_state: show_value(&props, "SubState").to_string(),
        unit_file_state: show_value(&props, "UnitFileState").to_string(),
        has_next: has_next
            || !show_value(&props, "NextElapseUSecRealtime").is_empty()
            || !show_value(&props, "NextElapseUSecMonotonic").is_empty(),
        ever_fired: !show_value(&props, "LastTriggerUSec").is_empty(),
        triggers,
        trigger_load_state,
        description,
    })
}

fn unit_load_state(unit: &str, user: bool) -> Option<String> {
    let mut args = Vec::new();
    if user {
        args.push("--user");
    }
    args.extend(["show", unit, "-p", "LoadState"]);
    let out = sys::run_capture("systemctl", &args)?;
    if !out.success {
        return None;
    }
    let props = parse_show(&out.stdout);
    let state = show_value(&props, "LoadState");
    if state.is_empty() {
        None
    } else {
        Some(state.to_string())
    }
}

fn finding_for(info: &TimerInfo, problem: &Problem) -> Finding {
    let scope = if info.is_user { " (user timer)" } else { "" };
    let job = match &info.description {
        Some(d) => format!(" It schedules: {}.", d),
        None => String::new(),
    };
    let scope_arg: Vec<String> = if info.is_user {
        vec!["--user".into()]
    } else {
        Vec::new()
    };
    let systemctl = |verb: &str| {
        let mut args = scope_arg.clone();
        args.push(verb.into());
        args.push(info.unit.clone());
        args
    };

    let (title, explanation, severity, points, reason, fix) = match problem {
        Problem::BrokenUnitFile => (
            format!("{} will never run: its unit file is broken", info.unit),
            format!(
                "{}{} is enabled, but systemd refused to load its unit file, so the \
                 timer is not running and its job never happens.{} Run \
                 `systemctl{} status {}` to see the exact setting systemd rejected, \
                 fix it in the unit file, then `systemctl{} daemon-reload` and start \
                 the timer. The clinic offers no automatic fix here: editing a unit \
                 file is a deliberate change, and a wrong guess would just break it \
                 differently.",
                info.unit,
                scope,
                job,
                if info.is_user { " --user" } else { "" },
                info.unit,
                if info.is_user { " --user" } else { "" },
            ),
            Severity::Medium,
            3.0,
            format!("{} has a broken unit file and never runs", info.unit),
            None,
        ),
        Problem::EnabledNotRunning => {
            // The start fix passes the unit name to systemctl, so
            // it is offered only when the name is safe as a command
            // argument. An unsafe name keeps the finding and gets
            // the manual command instead.
            let fix = if crate::unit_arg_safe(&info.unit) {
                Some(FixPlan::new(
                    format!("Start {}", info.unit),
                    Safety::Confirm,
                    vec![FixStep::Command {
                        program: "systemctl".into(),
                        args: systemctl("start"),
                        sudo: !info.is_user,
                        description: format!("Start {}", info.unit),
                        undo: Some(Box::new(FixStep::Command {
                            program: "systemctl".into(),
                            args: systemctl("stop"),
                            sudo: !info.is_user,
                            description: format!("Stop {} again", info.unit),
                            undo: None,
                        })),
                    }],
                ))
            } else {
                None
            };
            let closing = if fix.is_some() {
                "The fix is fully reversible: `clinic undo` stops the timer again.".to_string()
            } else {
                format!(
                    "Start it with `systemctl{} start {}` when you are ready.",
                    if info.is_user { " --user" } else { "" },
                    info.unit
                )
            };
            (
                format!("{} is enabled but not running", info.unit),
                format!(
                    "{}{} is enabled, so it starts at boot, but it is not running now: \
                     nothing is scheduled until it starts again.{} Starting it takes \
                     effect immediately. One caution: if the timer is persistent \
                     (Persistent=true), starting it can run a missed job right away. {}",
                    info.unit, scope, job, closing,
                ),
                Severity::Low,
                1.5,
                format!("{} is enabled but not running", info.unit),
                fix,
            )
        }
        Problem::NoNextRun => (
            format!("{} has no next run scheduled", info.unit),
            format!(
                "{}{} is waiting, but systemd has no next run scheduled for it and \
                 it has never fired, so its job has silently never happened.{} This \
                 usually means the schedule only counts from an event that has not \
                 occurred yet, or the calendar entry names a moment that is already \
                 past. `systemctl{} status {}` shows the trigger systemd computed; \
                 the schedule itself lives in the unit file (`systemctl{} cat {}`). \
                 The clinic offers no automatic fix: the right schedule is yours to \
                 choose.",
                info.unit,
                scope,
                job,
                if info.is_user { " --user" } else { "" },
                info.unit,
                if info.is_user { " --user" } else { "" },
                info.unit,
            ),
            Severity::Medium,
            2.0,
            format!("{} has no next run and has never fired", info.unit),
            None,
        ),
        Problem::MissingTarget(target) => (
            format!("{} fires {}, which does not exist", info.unit, target),
            format!(
                "{}{} is scheduled normally, but the unit it activates, {}, does not \
                 exist on this system. Every time the timer fires, the job silently \
                 never runs.{} The service was probably removed or renamed while the \
                 timer stayed behind. Either restore the service, point the timer at \
                 the right unit (`systemctl{} cat {}` shows the current target), or \
                 disable the timer if the job is no longer wanted. The clinic offers \
                 no automatic fix: it cannot invent the missing service.",
                info.unit,
                scope,
                target,
                job,
                if info.is_user { " --user" } else { "" },
                info.unit,
            ),
            Severity::Medium,
            3.0,
            format!("{} fires missing unit {}", info.unit, target),
            None,
        ),
        Problem::MaskedTarget(target) => (
            format!("{} fires {}, which is masked", info.unit, target),
            format!(
                "{}{} is scheduled normally, but the unit it activates, {}, is masked, \
                 so systemd refuses to start it and the job never runs.{} Masking is \
                 usually deliberate. If the job should run again, unmask the service \
                 (`systemctl{} unmask {}`) and start it once to confirm it works. If \
                 the job is retired, disabling the timer keeps the schedule honest. \
                 The clinic offers no automatic fix: unmasking a service someone \
                 masked on purpose would undo their decision.",
                info.unit,
                scope,
                target,
                job,
                if info.is_user { " --user" } else { "" },
                target,
            ),
            Severity::Medium,
            3.0,
            format!("{} fires masked unit {}", info.unit, target),
            None,
        ),
    };

    let mut finding = Finding::new(
        format!(
            "timer-{}{}",
            if info.is_user { "user-" } else { "" },
            info.unit
        ),
        "timers",
        Family::Services,
        title,
        explanation,
        severity,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::FailedServices,
        points,
        reason,
    ));
    if let Some(fix) = fix {
        finding = finding.with_fix(fix);
    }
    finding
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info() -> TimerInfo {
        TimerInfo {
            unit: "backup.timer".into(),
            is_user: false,
            load_state: "loaded".into(),
            active_state: "active".into(),
            sub_state: "waiting".into(),
            unit_file_state: "enabled".into(),
            has_next: true,
            ever_fired: true,
            triggers: Some("backup.service".into()),
            trigger_load_state: Some("loaded".into()),
            description: None,
        }
    }

    #[test]
    fn healthy_timer_is_clean() {
        assert_eq!(classify(&info()), None);
    }

    #[test]
    fn parses_list_timers_rows() {
        let s = "Sat 2026-12-05 07:26:51 UTC  59s Sat 2026-12-05 07:25:50 UTC 693ms ago home.timer  home.service\n-                              - -                                   - apt-daily.timer              apt-daily.service\n";
        let rows = parse_list_timers(s);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].unit, "home.timer");
        assert!(rows[0].has_next);
        assert_eq!(rows[1].unit, "apt-daily.timer");
        assert!(!rows[1].has_next);
    }

    #[test]
    fn parses_show_output() {
        let props =
            parse_show("LoadState=bad-setting\nActiveState=inactive\nTriggers=apt-daily.service\n");
        assert_eq!(show_value(&props, "LoadState"), "bad-setting");
        assert_eq!(show_value(&props, "Triggers"), "apt-daily.service");
        assert_eq!(show_value(&props, "Missing"), "");
    }

    #[test]
    fn broken_unit_file_is_flagged() {
        let mut i = info();
        i.load_state = "bad-setting".into();
        i.active_state = "inactive".into();
        i.sub_state = "dead".into();
        assert_eq!(classify(&i), Some(Problem::BrokenUnitFile));
    }

    #[test]
    fn enabled_but_inactive_is_flagged() {
        let mut i = info();
        i.active_state = "inactive".into();
        i.sub_state = "dead".into();
        i.has_next = false;
        assert_eq!(classify(&i), Some(Problem::EnabledNotRunning));
    }

    #[test]
    fn disabled_or_static_inactive_is_quiet() {
        for state in ["disabled", "static", "indirect"] {
            let mut i = info();
            i.active_state = "inactive".into();
            i.sub_state = "dead".into();
            i.unit_file_state = state.into();
            assert_eq!(classify(&i), None, "state {}", state);
        }
    }

    #[test]
    fn elapsed_one_shot_is_quiet() {
        let mut i = info();
        i.active_state = "inactive".into();
        i.sub_state = "elapsed".into();
        assert_eq!(classify(&i), None);
    }

    #[test]
    fn failed_timer_belongs_to_failed_units() {
        let mut i = info();
        i.active_state = "failed".into();
        i.sub_state = "failed".into();
        assert_eq!(classify(&i), None);
    }

    #[test]
    fn masked_timer_is_quiet() {
        let mut i = info();
        i.load_state = "masked".into();
        i.unit_file_state = "masked".into();
        i.active_state = "inactive".into();
        assert_eq!(classify(&i), None);
    }

    #[test]
    fn waiting_without_next_or_history_is_flagged() {
        let mut i = info();
        i.has_next = false;
        i.ever_fired = false;
        assert_eq!(classify(&i), Some(Problem::NoNextRun));
    }

    #[test]
    fn waiting_without_next_but_with_history_is_quiet() {
        // A monotonic timer between triggers can briefly report no
        // realtime elapse; a past firing proves the schedule works.
        let mut i = info();
        i.has_next = false;
        i.ever_fired = true;
        assert_eq!(classify(&i), None);
    }

    #[test]
    fn missing_target_is_flagged() {
        let mut i = info();
        i.trigger_load_state = Some("not-found".into());
        assert_eq!(
            classify(&i),
            Some(Problem::MissingTarget("backup.service".into()))
        );
    }

    #[test]
    fn masked_target_is_flagged() {
        let mut i = info();
        i.trigger_load_state = Some("masked".into());
        assert_eq!(
            classify(&i),
            Some(Problem::MaskedTarget("backup.service".into()))
        );
    }

    #[test]
    fn start_fix_has_stop_undo() {
        let mut i = info();
        i.active_state = "inactive".into();
        i.sub_state = "dead".into();
        let finding = finding_for(&i, &Problem::EnabledNotRunning);
        let fix = finding.fix.expect("start fix offered");
        assert_eq!(fix.safety, Safety::Confirm);
        match &fix.steps[0] {
            FixStep::Command {
                args, sudo, undo, ..
            } => {
                assert_eq!(args, &vec!["start".to_string(), "backup.timer".to_string()]);
                assert!(*sudo);
                match undo.as_deref() {
                    Some(FixStep::Command { args, .. }) => {
                        assert_eq!(args, &vec!["stop".to_string(), "backup.timer".to_string()]);
                    }
                    _ => panic!("undo must be a stop command"),
                }
            }
            _ => panic!("fix must be a command step"),
        }
    }

    #[test]
    fn user_timer_fix_uses_user_scope_without_sudo() {
        let mut i = info();
        i.is_user = true;
        i.active_state = "inactive".into();
        i.sub_state = "dead".into();
        let finding = finding_for(&i, &Problem::EnabledNotRunning);
        assert_eq!(finding.id, "timer-user-backup.timer");
        let fix = finding.fix.expect("start fix offered");
        match &fix.steps[0] {
            FixStep::Command { args, sudo, .. } => {
                assert_eq!(
                    args,
                    &vec![
                        "--user".to_string(),
                        "start".to_string(),
                        "backup.timer".to_string()
                    ]
                );
                assert!(!*sudo);
            }
            _ => panic!("fix must be a command step"),
        }
    }

    #[test]
    fn unsafe_unit_name_gets_no_start_fix() {
        // A unit name systemctl could read as an option keeps the
        // finding but loses the automatic fix; the manual command
        // takes its place in the explanation.
        let mut i = info();
        i.unit = "--force.timer".into();
        i.active_state = "inactive".into();
        i.sub_state = "dead".into();
        let finding = finding_for(&i, &Problem::EnabledNotRunning);
        assert!(finding.fix.is_none());
        assert!(finding
            .explanation
            .contains("systemctl start --force.timer"));
        assert!(!finding.explanation.contains("clinic undo"));
    }

    #[test]
    fn report_only_problems_offer_no_fix() {
        let i = info();
        for problem in [
            Problem::BrokenUnitFile,
            Problem::NoNextRun,
            Problem::MissingTarget("backup.service".into()),
            Problem::MaskedTarget("backup.service".into()),
        ] {
            let finding = finding_for(&i, &problem);
            assert!(finding.fix.is_none(), "{:?} must be report only", problem);
            assert!(finding.explanation.contains("no automatic fix"));
        }
    }
}
