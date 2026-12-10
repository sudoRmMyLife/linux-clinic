//! Cron and anacron jobs that will never run: schedules
//! pointing at nothing.
//!
//! The timers check scores systemd timers that never fire,
//! but nothing scored the other silent no-show: a cron or
//! anacron job whose program was deleted, or whose line
//! cron cannot read and skips every time. The schedule
//! looks alive, the job's work quietly never happens, and
//! the only trace is a line in the system log or local mail
//! nobody reads. `clinic jobs` already reads the schedule
//! files the way cron does and classifies each job; this
//! check weighs the dead ones, so the tool and the checkup
//! never disagree about what a job does.
//!
//! Only proven dead jobs score. A job counts when its
//! program is an absolute path that does not exist, or when
//! its line is one cron or anacron will skip. Bare program
//! names and compound commands are never guessed at: only
//! an absolute program path proves a dead job. Timer faults
//! stay with the timers check, and run-parts files cron
//! ignores (non-executable scripts, names cron rejects) are
//! deliberate disable switches and stay quiet.
//!
//! This check only reports. The clinic does not edit
//! schedule files, because a wrong edit can break every job
//! in the file, and the choice (reinstall the program,
//! point the line at its new home, or remove the line)
//! belongs to the owner.

use std::collections::HashSet;

use clinic_core::jobs::{collect_jobs, CronSource, DeadJob, DeadJobKind, JobsOptions, JobsReport};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

/// Dead jobs given their own finding at most. Further dead
/// jobs share one summary finding, so a schedule file full
/// of dead lines cannot flood the report.
const MAX_FINDINGS: usize = 10;

pub struct DeadJobsCheck;

impl Check for DeadJobsCheck {
    fn id(&self) -> &'static str {
        "dead-jobs"
    }

    fn family(&self) -> Family {
        Family::Services
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        if clinic_core::firewall::in_container() {
            return CheckOutcome::skipped(
                "running in a container; scheduled jobs belong to the host",
            );
        }
        let report = collect_jobs(&JobsOptions);
        outcome_from_report(&report)
    }
}

fn outcome_from_report(report: &JobsReport) -> CheckOutcome {
    let unreadable = cron_unavailable(report);
    if report.dead_jobs.is_empty() {
        return match unreadable {
            Some(entry) => {
                CheckOutcome::skipped(format!("a schedule source could not be read ({})", entry))
            }
            None => CheckOutcome::clean(),
        };
    }

    let mut used_ids: HashSet<String> = HashSet::new();
    let mut findings: Vec<Finding> = report
        .dead_jobs
        .iter()
        .take(MAX_FINDINGS)
        .map(|job| job_finding(job, &mut used_ids))
        .collect();
    let total = report.dead_jobs.len() + report.hidden_dead_jobs;
    if total > MAX_FINDINGS {
        findings.push(overflow_finding(report, total));
    }
    if let (Some(entry), Some(first)) = (unreadable, findings.first_mut()) {
        first.explanation.push_str(&format!(
            " One schedule source could not be read ({}), so more dead jobs may hide there.",
            entry
        ));
    }
    CheckOutcome::findings(findings)
}

/// The first unavailable entry that concerns a cron or
/// anacron source, when one exists. Timer and at-queue
/// entries say nothing about cron jobs, so they do not
/// count here.
fn cron_unavailable(report: &JobsReport) -> Option<&String> {
    report.unavailable.iter().find(|entry| {
        entry.starts_with("system crontab")
            || entry.starts_with("your crontab")
            || entry.starts_with("anacrontab")
            || entry.starts_with("/etc/cron")
    })
}

fn job_finding(job: &DeadJob, used_ids: &mut HashSet<String>) -> Finding {
    let (severity, points) = match (job.source, job.kind) {
        (CronSource::UserCrontab, _) => (Severity::Low, 1.0),
        (_, DeadJobKind::MissingProgram) => (Severity::Medium, 2.0),
        (_, DeadJobKind::SkippedLine) => (Severity::Medium, 1.5),
    };
    let (title, explanation, reason) = match job.kind {
        DeadJobKind::MissingProgram => missing_program_finding(job),
        DeadJobKind::SkippedLine => skipped_line_finding(job),
    };
    Finding::new(
        unique_id(job, used_ids),
        "dead-jobs",
        Family::Services,
        title,
        explanation,
        severity,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::FailedServices,
        points,
        reason,
    ))
}

fn missing_program_finding(job: &DeadJob) -> (String, String, String) {
    let program = job.program.as_deref().unwrap_or("");
    let runner = if job.source == CronSource::Anacron {
        "anacron"
    } else {
        "cron"
    };
    let schedule = job.schedule_words.as_deref().unwrap_or("on its schedule");
    let mut explanation = format!(
        "The job {} is scheduled {} and runs `{}`. The program {} does not exist, so every run fails at once: {} starts the shell, the shell cannot find the program, and the job's work (a backup, a cleanup, a report) quietly never happens. Nothing on screen says so; the failure lands in the system log or in local mail nobody reads.",
        location(job),
        schedule,
        job.text,
        program,
        runner
    );
    if let Some(user) = &job.user {
        explanation.push_str(&format!(" It runs as {}.", user));
    }
    explanation.push_str(&format!(
        " To fix it, reinstall the program, point the line at the program's new home, or remove the line. {} {}",
        edit_route(job),
        report_only_rationale()
    ));
    (
        format!("Scheduled job runs {}, which does not exist", program),
        explanation,
        format!("Job at {} runs a missing program", subject(job)),
    )
}

fn skipped_line_finding(job: &DeadJob) -> (String, String, String) {
    let anacron = job.source == CronSource::Anacron;
    let runner = if anacron { "Anacron" } else { "Cron" };
    let title = if anacron {
        "Anacron will skip a line in /etc/anacrontab".to_string()
    } else {
        format!("Cron will skip a line in {}", display_path(job))
    };
    let reason = reason_sentence(job.reason.as_deref().unwrap_or(""));
    let explanation = format!(
        "{} line {} reads: `{}`. {} {} skips the line every time it reads the file, so the job it was meant to schedule never runs. Fix the line so {} can read it, or remove it if the job is retired. {} {}",
        display_path(job),
        job.line,
        job.text,
        reason,
        runner,
        runner.to_lowercase(),
        edit_route(job),
        report_only_rationale()
    );
    (
        title,
        explanation,
        format!("{} skips {}", runner, subject(job)),
    )
}

fn overflow_finding(report: &JobsReport, total: usize) -> Finding {
    let overflow = total - MAX_FINDINGS;
    let rest = &report.dead_jobs[MAX_FINDINGS.min(report.dead_jobs.len())..];
    let subjects: Vec<String> = rest.iter().take(10).map(subject).collect();
    let mut listing = subjects.join(", ");
    if rest.len() > subjects.len() {
        listing.push_str(&format!(
            ", and {} more listed",
            rest.len() - subjects.len()
        ));
    }
    let mut explanation = format!(
        "Beyond the jobs above, {} more scheduled jobs never run: {}. `clinic jobs` names each one with its file, line, and program. The findings above cover the first {}.",
        overflow, listing, MAX_FINDINGS
    );
    if report.hidden_dead_jobs > 0 {
        explanation.push_str(&format!(
            " The full count is {}: the jobs report lists the first {} dead jobs and counts {} beyond its listing cap, so fix the listed ones first and run `clinic jobs` again to surface the rest.",
            total,
            report.dead_jobs.len(),
            report.hidden_dead_jobs
        ));
    }
    explanation.push_str(&format!(" {}", report_only_rationale()));
    Finding::new(
        "dead-jobs-more",
        "dead-jobs",
        Family::Services,
        format!("{} more scheduled jobs never run", overflow),
        explanation,
        Severity::Low,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::FailedServices,
        1.0,
        format!("{} more scheduled jobs never run", overflow),
    ))
}

/// Where the job sits, in words: "at /etc/crontab line 5"
/// for files, "in your crontab (line 1)" for the user's
/// own table.
fn location(job: &DeadJob) -> String {
    if job.source == CronSource::UserCrontab {
        format!("in your crontab (line {})", job.line)
    } else {
        format!("at {} line {}", job.source_path, job.line)
    }
}

/// The source named for titles and explanations. The user
/// crontab's report path is the command that read it, so
/// it is named in words instead.
fn display_path(job: &DeadJob) -> String {
    if job.source == CronSource::UserCrontab {
        "your crontab".to_string()
    } else {
        job.source_path.clone()
    }
}

/// A short reference to the job's line: "path:line", or
/// "your crontab line N" for the user's own table.
fn subject(job: &DeadJob) -> String {
    if job.source == CronSource::UserCrontab {
        format!("your crontab line {}", job.line)
    } else {
        format!("{}:{}", job.source_path, job.line)
    }
}

/// How the owner edits the file the job sits in.
fn edit_route(job: &DeadJob) -> String {
    if job.source == CronSource::UserCrontab {
        "Your crontab is edited with `crontab -e`.".to_string()
    } else {
        format!(
            "Edit {} with `sudoedit {}` and fix or remove line {}.",
            job.source_path, job.source_path, job.line
        )
    }
}

fn report_only_rationale() -> &'static str {
    "The clinic does not edit schedule files: a wrong edit can break every job in the file, and whether to reinstall, retarget, or remove is your call."
}

/// A core reason as a sentence: the reasons are plain
/// fragments without a closing period, so one is added,
/// and the first letter is raised.
fn reason_sentence(reason: &str) -> String {
    let mut sentence = reason.trim().to_string();
    if sentence.is_empty() {
        return "The line cannot be read as a schedule.".to_string();
    }
    let mut chars = sentence.chars();
    if let Some(first) = chars.next() {
        sentence = first.to_uppercase().collect::<String>() + chars.as_str();
    }
    if !sentence.ends_with('.') {
        sentence.push('.');
    }
    sentence
}

/// A stable finding id from the job's source path and
/// line. Paths carry slashes and dots a `clinic fix <id>`
/// argument should not need quoting for, so they collapse
/// to a slug; collisions take a numbered suffix.
fn unique_id(job: &DeadJob, used: &mut HashSet<String>) -> String {
    let mut slug = String::new();
    for c in job.source_path.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    let base = if slug.is_empty() {
        format!("dead-job-line-{}", job.line)
    } else {
        format!("dead-job-{}-{}", slug, job.line)
    };
    if used.insert(base.clone()) {
        return base;
    }
    let mut n = 2;
    loop {
        let candidate = format!("{}-{}", base, n);
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::jobs::{
        collect_from, AtInput, CronDirInput, JobsInput, JobsProbes, RunPartsFile, RunPartsInput,
        RunPeriod, SourceText, TimerListInput, TimerScopeInput, UserCrontabInput,
    };

    fn report_from(
        system_crontab: SourceText,
        cron_d: CronDirInput,
        user_crontab: UserCrontabInput,
        anacrontab: SourceText,
        run_parts: &[(RunPeriod, RunPartsInput)],
    ) -> JobsReport {
        let input = JobsInput {
            now_unix: 1_796_601_600,
            boot_unix: None,
            utc_offset_seconds: Some(0),
            system_timers: TimerScopeInput {
                list: TimerListInput::Unavailable("systemctl is not available"),
                shows: &[],
                trigger_loads: &[],
            },
            user_timers: TimerScopeInput {
                list: TimerListInput::Unavailable("systemctl is not available"),
                shows: &[],
                trigger_loads: &[],
            },
            system_crontab,
            cron_d,
            user_crontab,
            current_user: Some("mehdi"),
            run_parts,
            anacrontab,
            at: AtInput::Unavailable("the atq command is not installed"),
        };
        let probes = JobsProbes {
            program_exists: &|path: &str| {
                matches!(
                    path,
                    "/usr/bin/backup" | "/usr/sbin/logrotate" | "/bin/true"
                )
            },
        };
        collect_from(input, &probes)
    }

    fn system_report(text: &str) -> JobsReport {
        report_from(
            SourceText::Text(text),
            CronDirInput::Missing,
            UserCrontabInput::NoCrontab,
            SourceText::Missing,
            &[],
        )
    }

    #[test]
    fn system_missing_program_scores_medium_without_a_fix() {
        let report = system_report("0 5 * * * root /usr/local/bin/gone --now\n");
        let outcome = outcome_from_report(&report);
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.id, "dead-job-etc-crontab-1");
        assert_eq!(finding.severity, Severity::Medium);
        let deduction = finding.deduction.as_ref().unwrap();
        assert_eq!(deduction.category, ScoreCategory::FailedServices);
        assert_eq!(deduction.points, 2.0);
        assert!(finding.fix.is_none(), "schedule files stay manual");
        assert!(finding.title.contains("/usr/local/bin/gone"));
        assert!(finding.explanation.contains("every day at 05:00"));
        assert!(finding.explanation.contains("It runs as root."));
        assert!(finding.explanation.contains("sudoedit /etc/crontab"));
        assert!(finding
            .explanation
            .contains("The clinic does not edit schedule files"));
    }

    #[test]
    fn user_missing_program_scores_low_with_the_crontab_route() {
        let report = report_from(
            SourceText::Missing,
            CronDirInput::Missing,
            UserCrontabInput::Text("0 4 * * * /gone/user-job\n"),
            SourceText::Missing,
            &[],
        );
        let outcome = outcome_from_report(&report);
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.severity, Severity::Low);
        assert_eq!(finding.deduction.as_ref().unwrap().points, 1.0);
        assert!(finding.explanation.contains("crontab -e"));
        assert!(finding.explanation.contains("in your crontab"));
    }

    #[test]
    fn anacron_missing_program_names_the_anacrontab() {
        let report = report_from(
            SourceText::Missing,
            CronDirInput::Missing,
            UserCrontabInput::NoCrontab,
            SourceText::Text("1 5 job.one /gone/anacron-job\n"),
            &[],
        );
        let outcome = outcome_from_report(&report);
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.severity, Severity::Medium);
        assert!(finding.explanation.contains("sudoedit /etc/anacrontab"));
        assert!(finding.explanation.contains("anacron starts the shell"));
    }

    #[test]
    fn skipped_line_scores_with_its_reason() {
        let report = system_report("99 3 * * * root /usr/bin/backup\n");
        let outcome = outcome_from_report(&report);
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.severity, Severity::Medium);
        assert_eq!(finding.deduction.as_ref().unwrap().points, 1.5);
        assert!(finding
            .title
            .contains("Cron will skip a line in /etc/crontab"));
        assert!(finding.explanation.contains("Minute value 99"));
        assert!(finding.explanation.contains("Cron skips the line"));
    }

    #[test]
    fn healthy_schedules_stay_clean() {
        let report = system_report("30 3 * * * root /usr/bin/backup --full\n");
        let outcome = outcome_from_report(&report);
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.is_none());
    }

    #[test]
    fn unreadable_system_crontab_without_findings_skips() {
        let report = report_from(
            SourceText::Unreadable("the file could not be read"),
            CronDirInput::Missing,
            UserCrontabInput::NoCrontab,
            SourceText::Missing,
            &[],
        );
        let outcome = outcome_from_report(&report);
        let reason = outcome.skipped.unwrap();
        assert!(reason.contains("could not be read"), "{}", reason);
        assert!(reason.contains("system crontab"), "{}", reason);
    }

    #[test]
    fn unreadable_source_does_not_hide_proven_findings() {
        let report = report_from(
            SourceText::Text("0 5 * * * root /usr/local/bin/gone --now\n"),
            CronDirInput::Unreadable("the folder could not be read"),
            UserCrontabInput::NoCrontab,
            SourceText::Missing,
            &[],
        );
        let outcome = outcome_from_report(&report);
        assert_eq!(outcome.findings.len(), 1);
        assert!(outcome.findings[0]
            .explanation
            .contains("more dead jobs may hide there"));
    }

    #[test]
    fn overflow_jobs_share_one_summary_finding() {
        let mut text = String::new();
        for i in 0..12 {
            text.push_str(&format!("{} 5 * * * root /gone/job{}\n", i, i));
        }
        let report = system_report(&text);
        let outcome = outcome_from_report(&report);
        assert_eq!(outcome.findings.len(), MAX_FINDINGS + 1);
        let last = outcome.findings.last().unwrap();
        assert_eq!(last.id, "dead-jobs-more");
        assert_eq!(last.severity, Severity::Low);
        assert_eq!(last.deduction.as_ref().unwrap().points, 1.0);
        assert!(last.title.contains("2 more"), "{}", last.title);
        assert!(last.explanation.contains("/etc/crontab:11"));
        assert!(last.fix.is_none());
    }

    #[test]
    fn bare_names_and_run_parts_entries_stay_quiet() {
        let daily_files = [RunPartsFile {
            name: "logrotate",
            regular: true,
            executable: true,
        }];
        let run_parts = [(RunPeriod::Daily, RunPartsInput::Files(&daily_files))];
        let report = report_from(
            SourceText::Text("0 6 * * * root backup --full\n"),
            CronDirInput::Missing,
            UserCrontabInput::NoCrontab,
            SourceText::Missing,
            &run_parts,
        );
        let outcome = outcome_from_report(&report);
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.is_none());
    }
}
