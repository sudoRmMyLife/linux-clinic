//! `clinic jobs`: what runs on a schedule, in plain language.
//!
//! The checkup's timers check judges one slice of scheduled
//! work: systemd timers that will never fire. Nothing answered
//! the wider question that comes first: what is scheduled on
//! this machine at all, when does each job run, and is any of
//! it quietly broken. This tool inventories every scheduled
//! job it can read: systemd timers in the system and user
//! scopes, cron entries from the system table, `/etc/cron.d`,
//! the current user's crontab, and the run-parts folders,
//! anacron entries, and the one-off `at` queue. Each schedule
//! is translated into plain words ("every day at 03:30", "on
//! Mondays at 04:00"), and the read names the jobs worth a
//! look: a timer enabled but not running, a timer whose unit
//! file systemd refused to load, a timer firing a service that
//! is missing or masked, a cron line cron will skip, and a
//! scheduled command whose program is an absolute path that
//! does not exist. Deliberate states stay quiet: disabled,
//! static, and masked timers are listed, not flagged.
//!
//! The report states its edges instead of hiding them. Cron
//! next-run times are not computed: cron runs on local time,
//! so each cron schedule is translated into words instead,
//! while systemd timers carry exact next runs from systemd's
//! own accounting. Other users' crontabs need administrator
//! access and are not read; only the current user's crontab
//! is read, through `crontab -l`. Sources that cannot be read
//! are named in `unavailable` with the reason. Without
//! systemd (containers, for example) the timer inventory is
//! unavailable with that reason, while the cron sources still
//! report. The fixable timer findings and their fixes stay
//! with `clinic check`; this tool only reads and explains.

use serde::{Deserialize, Serialize};

use crate::services::ServiceScope;
use crate::sys;
use crate::vitals::{Note, NoteLevel};

/// Timers examined per scope, matching the timers check. Real
/// machines have a few dozen at most; the cap keeps a
/// pathological unit list from stalling the report, and the
/// rest are counted as hidden.
const MAX_TIMERS_PER_SCOPE: usize = 40;
/// Cron entries kept in the report at most; the rest are
/// counted as hidden.
const MAX_CRON_ENTRIES: usize = 100;
/// Skipped-line problems kept in the report at most.
const MAX_PROBLEMS: usize = 50;
/// Anacron entries kept in the report at most.
const MAX_ANACRON: usize = 50;
/// Attention items kept in the report at most.
const MAX_ATTENTION: usize = 50;
/// Dead jobs kept in the report at most.
const MAX_DEAD_JOBS: usize = 50;
/// Display caps, so crafted schedule files cannot make the
/// report allocate without bound.
const TEXT_CAP: usize = 200;
const DESC_CAP: usize = 160;
/// Read cap for one schedule file.
const FILE_CAP: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, Default)]
pub struct JobsOptions;

/// Where a cron entry or problem was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CronSource {
    /// `/etc/crontab`, the system table.
    SystemCrontab,
    /// A file under `/etc/cron.d`.
    CronD,
    /// The current user's crontab, read with `crontab -l`.
    UserCrontab,
    /// An executable script in a run-parts folder
    /// (`/etc/cron.daily` and friends).
    RunParts,
    /// `/etc/anacrontab`. Only problems carry this source;
    /// anacron entries have their own list.
    Anacron,
}

impl CronSource {
    /// Sort rank: system table first, then cron.d, the user
    /// crontab, run-parts, anacron.
    fn rank(&self) -> u8 {
        match self {
            CronSource::SystemCrontab => 0,
            CronSource::CronD => 1,
            CronSource::UserCrontab => 2,
            CronSource::RunParts => 3,
            CronSource::Anacron => 4,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            CronSource::SystemCrontab => "system crontab",
            CronSource::CronD => "/etc/cron.d",
            CronSource::UserCrontab => "your crontab",
            CronSource::RunParts => "run-parts folder",
            CronSource::Anacron => "anacrontab",
        }
    }
}

/// Why a scheduled job is worth a look.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttentionKind {
    /// Enabled, so it starts at boot, but not running now:
    /// nothing is scheduled until it starts again.
    TimerEnabledNotRunning,
    /// systemd refused the timer's unit file, so the timer
    /// never runs.
    TimerBrokenUnitFile,
    /// The timer fires a unit that does not exist.
    TimerMissingTarget,
    /// The timer fires a unit that is masked, so systemd
    /// refuses to start it.
    TimerMaskedTarget,
    /// A schedule line cron or anacron will skip.
    CronLineSkipped,
    /// A scheduled command whose program is an absolute path
    /// that does not exist.
    MissingProgram,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimerJob {
    pub unit: String,
    pub scope: ServiceScope,
    /// systemd's own description of the timer, cleaned for
    /// display. Null when systemd reports none.
    pub description: Option<String>,
    /// The unit this timer activates. Null when systemd does
    /// not report one.
    pub triggers: Option<String>,
    /// Load state of the triggered unit ("loaded",
    /// "not-found", "masked", ...). Null when it could not
    /// be read.
    pub trigger_load_state: Option<String>,
    /// systemd load state of the timer itself. Null when the
    /// timer could not be detailed.
    pub load_state: Option<String>,
    /// systemd active state ("active", "inactive",
    /// "failed", ...). Null like `load_state`.
    pub active_state: Option<String>,
    /// systemd sub state ("waiting", "running", "dead",
    /// "elapsed", ...). Null like `load_state`.
    pub sub_state: Option<String>,
    /// Unit file state ("enabled", "disabled", "static",
    /// "masked", ...). Null like `load_state`.
    pub unit_file_state: Option<String>,
    /// True when the timer is enabled, so systemd starts it
    /// at boot (or at login, for user timers).
    pub enabled: bool,
    /// The schedule in plain words, from systemd's calendar
    /// and monotonic timer properties. Null when systemd
    /// reports no schedule for the timer.
    pub schedule_words: Option<String>,
    /// Next run, epoch seconds. Null when no next run is
    /// scheduled or the time systemd printed could not be
    /// converted.
    pub next_run_unix: Option<u64>,
    /// Next run as RFC 3339 UTC. Null like `next_run_unix`.
    pub next_run_at: Option<String>,
    /// Last run, epoch seconds. Null when the timer has
    /// never fired or the time could not be converted.
    pub last_run_unix: Option<u64>,
    /// Last run as RFC 3339 UTC. Null like `last_run_unix`.
    pub last_run_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CronJob {
    pub source: CronSource,
    /// File the entry came from ("/etc/crontab",
    /// "/etc/cron.d/sysstat", "/etc/cron.daily/logrotate").
    /// The user crontab reads "crontab -l".
    pub source_path: String,
    /// Line number in the source file, counting from 1.
    /// Null for run-parts entries, which are whole files.
    pub line: Option<usize>,
    /// The user the job runs as, from the system tables.
    /// Null for the user crontab when the current user name
    /// could not be read.
    pub user: Option<String>,
    /// The schedule as written: five cron fields, an
    /// `@`-shortcut, or the run-parts period ("daily").
    pub schedule: String,
    /// The schedule in plain words ("every day at 03:30").
    pub schedule_words: String,
    /// The command cron runs, cleaned for display.
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnacronJob {
    /// Line number in `/etc/anacrontab`, counting from 1.
    pub line: usize,
    /// The period as written: a day count or an `@`-word.
    pub period: String,
    /// The period in days. Null when anacron's period word
    /// does not name a plain day count this report can
    /// state (the words still say it).
    pub period_days: Option<u32>,
    /// The period in plain words ("every day", "every
    /// week", "every 10 days").
    pub period_words: String,
    /// Minutes anacron waits after starting before running
    /// the job.
    pub delay_minutes: u32,
    /// The job identifier from the anacrontab line.
    pub job_id: String,
    /// The command anacron runs, cleaned for display.
    pub command: String,
}

/// One schedule line cron or anacron will skip.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleProblem {
    pub source: CronSource,
    pub source_path: String,
    /// Line number in the source file, counting from 1.
    pub line: usize,
    /// The line as written, cleaned for display.
    pub text: String,
    /// Why the line will be skipped, in plain words.
    pub reason: String,
}

/// Why a scheduled job will never run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeadJobKind {
    /// The job's program is an absolute path that does not
    /// exist.
    MissingProgram,
    /// Cron or anacron will skip the job's line.
    SkippedLine,
}

/// One cron or anacron job that will never run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadJob {
    pub kind: DeadJobKind,
    pub source: CronSource,
    pub source_path: String,
    /// Line number in the source file, counting from 1.
    /// Every dead job comes from a numbered line: run-parts
    /// scripts exist by construction and never appear here.
    pub line: usize,
    /// The user the job runs as, from the system tables.
    /// Null for skipped lines, whose user field could not
    /// be read, and when the user is otherwise unknown.
    pub user: Option<String>,
    /// The schedule in plain words ("every day at 05:00").
    /// Null for skipped lines, whose schedule could not be
    /// read.
    pub schedule_words: Option<String>,
    /// For a missing program, the command as written. For
    /// a skipped line, the line as written.
    pub text: String,
    /// The missing absolute program path. Null for skipped
    /// lines.
    pub program: Option<String>,
    /// Why cron or anacron will skip the line, in plain
    /// words. Null for missing programs.
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttentionItem {
    pub kind: AttentionKind,
    /// What the item is about: a timer unit, a
    /// "path:line" reference, or a missing program path.
    pub subject: String,
    /// The item in plain words.
    pub text: String,
}

/// The one-off `at` queue, when `atq` can read it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AtQueue {
    /// Jobs waiting in the queue.
    pub queued: usize,
    /// Earliest queued run, epoch seconds. Null when the
    /// queue is empty or the printed times could not be
    /// converted.
    pub earliest_unix: Option<u64>,
    /// Earliest queued run as RFC 3339 UTC. Null like
    /// `earliest_unix`.
    pub earliest_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobsSummary {
    /// Timers found, both scopes (listed plus hidden).
    pub timers: usize,
    /// System-scope timers found.
    pub timers_system: usize,
    /// User-scope timers found.
    pub timers_user: usize,
    /// Timers waiting for their next run right now.
    pub timers_waiting: usize,
    /// Cron entries found (listed plus hidden).
    pub cron_entries: usize,
    /// Anacron entries found (listed plus hidden).
    pub anacron_entries: usize,
    /// Schedule lines cron or anacron will skip (listed
    /// plus hidden).
    pub problems: usize,
    /// Cron and anacron jobs that will never run (listed
    /// plus hidden): skipped lines and commands whose
    /// program does not exist. Additive in schema version
    /// 1; older JSON loads as 0.
    #[serde(default)]
    pub dead_jobs: usize,
    /// Attention items in total (listed plus hidden).
    pub attention: usize,
    /// Files in the cron folders that schedule nothing
    /// because cron ignores them: names cron does not
    /// accept, and run-parts files that are not executable
    /// programs.
    pub skipped_files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobsReport {
    /// JSON schema version for scripts and CI. Bumped only
    /// when a change breaks existing consumers; see
    /// docs/JSON.md.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub generated_at: String,
    /// One-line summary: "All quiet", "Worth a look", or
    /// "No schedule data".
    pub verdict: String,
    pub notes: Vec<Note>,
    pub summary: JobsSummary,
    /// Timers, soonest next run first; timers without a
    /// next run last, by unit name.
    pub timers: Vec<TimerJob>,
    /// Timers beyond the per-scope examination cap.
    pub hidden_timers: usize,
    /// Cron entries by source (system table, cron.d, user
    /// crontab, run-parts), then path, then line.
    pub cron: Vec<CronJob>,
    /// Cron entries beyond the listing cap.
    pub hidden_cron: usize,
    /// Anacron entries, by line.
    pub anacron: Vec<AnacronJob>,
    /// Anacron entries beyond the listing cap.
    pub hidden_anacron: usize,
    /// Schedule lines cron or anacron will skip, by source,
    /// then path, then line.
    pub problems: Vec<ScheduleProblem>,
    /// Problems beyond the listing cap.
    pub hidden_problems: usize,
    /// Cron and anacron jobs that will never run, by
    /// source, then path, then line. Additive in schema
    /// version 1; older JSON loads as an empty list.
    #[serde(default)]
    pub dead_jobs: Vec<DeadJob>,
    /// Dead jobs beyond the listing cap. Older JSON loads
    /// as 0.
    #[serde(default)]
    pub hidden_dead_jobs: usize,
    /// The `at` queue. Null when `atq` is not installed or
    /// could not be read; `unavailable` says which.
    pub at_queue: Option<AtQueue>,
    /// Jobs worth a look: timer items first in timer order,
    /// then skipped lines, then missing programs.
    pub attention: Vec<AttentionItem>,
    /// Attention items beyond the listing cap.
    pub hidden_attention: usize,
    /// Parts that could not be read on this system, with
    /// the reason.
    pub unavailable: Vec<String>,
}

fn default_schema_version() -> u32 {
    1
}

// ---- input -------------------------------------------------------

/// One schedule file as read: its text, absent, or present
/// but unreadable with the reason.
#[derive(Debug, Clone, Copy)]
pub enum SourceText<'a> {
    Text(&'a str),
    Missing,
    Unreadable(&'a str),
}

/// One file in a cron folder.
#[derive(Debug, Clone, Copy)]
pub struct CronDirFile<'a> {
    pub name: &'a str,
    /// True for a regular file (symlinks followed). Cron
    /// schedules nothing from anything else.
    pub regular: bool,
    pub text: SourceText<'a>,
}

/// A cron folder as read.
#[derive(Debug, Clone, Copy)]
pub enum CronDirInput<'a> {
    Files(&'a [CronDirFile<'a>]),
    Missing,
    Unreadable(&'a str),
}

/// One file in a run-parts folder.
#[derive(Debug, Clone, Copy)]
pub struct RunPartsFile<'a> {
    pub name: &'a str,
    pub regular: bool,
    /// True when the file carries an execute bit. Run-parts
    /// runs executable files only.
    pub executable: bool,
}

/// A run-parts folder as read.
#[derive(Debug, Clone, Copy)]
pub enum RunPartsInput<'a> {
    Files(&'a [RunPartsFile<'a>]),
    Missing,
    Unreadable(&'a str),
}

/// Which run-parts sweep a folder belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunPeriod {
    Hourly,
    Daily,
    Weekly,
    Monthly,
}

impl RunPeriod {
    pub fn dir_name(&self) -> &'static str {
        match self {
            RunPeriod::Hourly => "cron.hourly",
            RunPeriod::Daily => "cron.daily",
            RunPeriod::Weekly => "cron.weekly",
            RunPeriod::Monthly => "cron.monthly",
        }
    }

    pub fn schedule_name(&self) -> &'static str {
        match self {
            RunPeriod::Hourly => "hourly",
            RunPeriod::Daily => "daily",
            RunPeriod::Weekly => "weekly",
            RunPeriod::Monthly => "monthly",
        }
    }

    fn words(&self) -> &'static str {
        match self {
            RunPeriod::Hourly => "every hour (through the hourly run-parts sweep)",
            RunPeriod::Daily => "every day (through the daily run-parts sweep)",
            RunPeriod::Weekly => "every week (through the weekly run-parts sweep)",
            RunPeriod::Monthly => "every month (through the monthly run-parts sweep)",
        }
    }

    fn rank(&self) -> u8 {
        match self {
            RunPeriod::Hourly => 0,
            RunPeriod::Daily => 1,
            RunPeriod::Weekly => 2,
            RunPeriod::Monthly => 3,
        }
    }
}

/// The current user's crontab as read.
#[derive(Debug, Clone, Copy)]
pub enum UserCrontabInput<'a> {
    Text(&'a str),
    /// `crontab -l` reported that the user has no crontab.
    NoCrontab,
    Unavailable(&'a str),
}

/// The `at` queue as read.
#[derive(Debug, Clone, Copy)]
pub enum AtInput<'a> {
    Output(&'a str),
    Unavailable(&'a str),
}

/// `systemctl list-timers` output for one scope, or why it
/// could not be read.
#[derive(Debug, Clone, Copy)]
pub enum TimerListInput<'a> {
    Text(&'a str),
    Unavailable(&'a str),
}

/// Raw timer records for one scope. Tests pass fixture text
/// so the report is deterministic on any machine.
#[derive(Debug, Clone, Copy)]
pub struct TimerScopeInput<'a> {
    pub list: TimerListInput<'a>,
    /// `systemctl show` output per timer unit. A unit with
    /// no entry, or a None entry, could not be detailed.
    pub shows: &'a [(&'a str, Option<&'a str>)],
    /// Load state per triggered unit, from `systemctl show`
    /// on the triggered unit.
    pub trigger_loads: &'a [(&'a str, Option<&'a str>)],
}

/// Raw schedule records. Tests pass fixtures so the report
/// is deterministic on any machine.
pub struct JobsInput<'a> {
    pub now_unix: u64,
    /// Boot time, epoch seconds (for monotonic timer
    /// times). None when it cannot be read.
    pub boot_unix: Option<u64>,
    /// Local UTC offset in seconds, for converting the
    /// local times systemctl and atq print. None when it
    /// cannot be read.
    pub utc_offset_seconds: Option<i64>,
    pub system_timers: TimerScopeInput<'a>,
    pub user_timers: TimerScopeInput<'a>,
    pub system_crontab: SourceText<'a>,
    pub cron_d: CronDirInput<'a>,
    pub user_crontab: UserCrontabInput<'a>,
    /// The current user's name, when it can be read.
    pub current_user: Option<&'a str>,
    pub run_parts: &'a [(RunPeriod, RunPartsInput<'a>)],
    pub anacrontab: SourceText<'a>,
    pub at: AtInput<'a>,
}

/// Filesystem probes the report needs, injected so tests
/// stay deterministic.
pub struct JobsProbes<'a> {
    /// True when the absolute path exists.
    pub program_exists: &'a dyn Fn(&str) -> bool,
}

// ---- collection --------------------------------------------------

/// Collect a jobs report for the real system. Read-only:
/// schedule files and `systemctl`, `crontab`, and `atq`
/// output are read; nothing is changed.
pub fn collect_jobs(_options: &JobsOptions) -> JobsReport {
    let (s_list, s_shows, s_loads) = timer_scope_texts(false);
    let (u_list, u_shows, u_loads) = timer_scope_texts(true);
    let s_show_refs: Vec<(&str, Option<&str>)> = s_shows
        .iter()
        .map(|(u, t)| (u.as_str(), t.as_deref()))
        .collect();
    let s_load_refs: Vec<(&str, Option<&str>)> = s_loads
        .iter()
        .map(|(u, t)| (u.as_str(), t.as_deref()))
        .collect();
    let u_show_refs: Vec<(&str, Option<&str>)> = u_shows
        .iter()
        .map(|(u, t)| (u.as_str(), t.as_deref()))
        .collect();
    let u_load_refs: Vec<(&str, Option<&str>)> = u_loads
        .iter()
        .map(|(u, t)| (u.as_str(), t.as_deref()))
        .collect();

    let system_crontab_owned = read_source("/etc/crontab");
    let cron_d_owned = read_cron_d();
    let cron_d_refs: Vec<CronDirFile> = match &cron_d_owned {
        OwnedCronD::Files(files) => files
            .iter()
            .map(|(name, regular, text)| CronDirFile {
                name,
                regular: *regular,
                text: owned_source_ref(text),
            })
            .collect(),
        _ => Vec::new(),
    };
    let (user_crontab_text, user_crontab_state) = read_user_crontab();
    let current_user = std::env::var("USER").ok().filter(|u| !u.trim().is_empty());
    let run_parts_owned: Vec<(RunPeriod, OwnedRunParts)> = [
        RunPeriod::Hourly,
        RunPeriod::Daily,
        RunPeriod::Weekly,
        RunPeriod::Monthly,
    ]
    .iter()
    .map(|p| (*p, read_run_parts(*p)))
    .collect();
    let run_parts_files: Vec<Vec<RunPartsFile>> = run_parts_owned
        .iter()
        .map(|(_, owned)| match owned {
            OwnedRunParts::Files(files) => files
                .iter()
                .map(|(name, regular, executable)| RunPartsFile {
                    name,
                    regular: *regular,
                    executable: *executable,
                })
                .collect(),
            _ => Vec::new(),
        })
        .collect();
    let run_parts_refs: Vec<(RunPeriod, RunPartsInput)> = run_parts_owned
        .iter()
        .zip(run_parts_files.iter())
        .map(|((period, owned), files)| {
            let input = match owned {
                OwnedRunParts::Files(_) => RunPartsInput::Files(files),
                OwnedRunParts::Missing => RunPartsInput::Missing,
                OwnedRunParts::Unreadable(r) => RunPartsInput::Unreadable(r),
            };
            (*period, input)
        })
        .collect();
    let anacrontab_owned = read_source("/etc/anacrontab");
    let (at_text, at_state) = read_at_queue();

    let program_exists = |path: &str| std::path::Path::new(path).exists();
    let probes = JobsProbes {
        program_exists: &program_exists,
    };

    collect_from(
        JobsInput {
            now_unix: sys::now_unix(),
            boot_unix: boot_unix(),
            utc_offset_seconds: utc_offset_seconds(),
            system_timers: TimerScopeInput {
                list: match &s_list {
                    Ok(t) => TimerListInput::Text(t),
                    Err(r) => TimerListInput::Unavailable(r),
                },
                shows: &s_show_refs,
                trigger_loads: &s_load_refs,
            },
            user_timers: TimerScopeInput {
                list: match &u_list {
                    Ok(t) => TimerListInput::Text(t),
                    Err(r) => TimerListInput::Unavailable(r),
                },
                shows: &u_show_refs,
                trigger_loads: &u_load_refs,
            },
            system_crontab: owned_source_ref(&system_crontab_owned),
            cron_d: match &cron_d_owned {
                OwnedCronD::Files(_) => CronDirInput::Files(&cron_d_refs),
                OwnedCronD::Missing => CronDirInput::Missing,
                OwnedCronD::Unreadable(r) => CronDirInput::Unreadable(r),
            },
            user_crontab: match &user_crontab_state {
                UserCrontabState::Text => {
                    UserCrontabInput::Text(user_crontab_text.as_deref().unwrap_or(""))
                }
                UserCrontabState::NoCrontab => UserCrontabInput::NoCrontab,
                UserCrontabState::Unavailable(r) => UserCrontabInput::Unavailable(r),
            },
            current_user: current_user.as_deref(),
            run_parts: &run_parts_refs,
            anacrontab: owned_source_ref(&anacrontab_owned),
            at: match &at_state {
                AtState::Output => AtInput::Output(at_text.as_deref().unwrap_or("")),
                AtState::Unavailable(r) => AtInput::Unavailable(r),
            },
        },
        &probes,
    )
}

enum OwnedSource {
    Text(String),
    Missing,
    Unreadable(String),
}

fn owned_source_ref(owned: &OwnedSource) -> SourceText<'_> {
    match owned {
        OwnedSource::Text(t) => SourceText::Text(t),
        OwnedSource::Missing => SourceText::Missing,
        OwnedSource::Unreadable(r) => SourceText::Unreadable(r),
    }
}

enum OwnedCronD {
    Files(Vec<(String, bool, OwnedSource)>),
    Missing,
    Unreadable(String),
}

enum OwnedRunParts {
    Files(Vec<(String, bool, bool)>),
    Missing,
    Unreadable(String),
}

enum UserCrontabState {
    Text,
    NoCrontab,
    Unavailable(String),
}

enum AtState {
    Output,
    Unavailable(String),
}

/// Read one schedule file, telling absent apart from
/// unreadable: absent is a fact about the machine,
/// unreadable is a gap in the report.
fn read_source(path: &str) -> OwnedSource {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => OwnedSource::Missing,
        Err(_) => OwnedSource::Unreadable("the file could not be read".to_string()),
        Ok(_) => match sys::read_capped(std::path::Path::new(path), FILE_CAP) {
            Some(text) => OwnedSource::Text(text),
            None => OwnedSource::Unreadable("the file could not be read".to_string()),
        },
    }
}

fn read_cron_d() -> OwnedCronD {
    let entries = match std::fs::read_dir("/etc/cron.d") {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return OwnedCronD::Missing,
        Err(_) => {
            return OwnedCronD::Unreadable("the folder could not be read".to_string());
        }
    };
    let mut out: Vec<(String, bool, OwnedSource)> = Vec::new();
    let mut paths: Vec<std::path::PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        let regular = std::fs::metadata(&path)
            .map(|m| m.is_file())
            .unwrap_or(false);
        let text = if regular {
            match sys::read_capped(&path, FILE_CAP) {
                Some(t) => OwnedSource::Text(t),
                None => OwnedSource::Unreadable("the file could not be read".to_string()),
            }
        } else {
            OwnedSource::Missing
        };
        out.push((name, regular, text));
    }
    OwnedCronD::Files(out)
}

fn read_run_parts(period: RunPeriod) -> OwnedRunParts {
    use std::os::unix::fs::PermissionsExt;
    let dir = format!("/etc/{}", period.dir_name());
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return OwnedRunParts::Missing,
        Err(_) => {
            return OwnedRunParts::Unreadable("the folder could not be read".to_string());
        }
    };
    let mut files: Vec<(String, bool, bool)> = Vec::new();
    let mut paths: Vec<std::path::PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        let (regular, executable) = match std::fs::metadata(&path) {
            Ok(m) => (m.is_file(), m.permissions().mode() & 0o111 != 0),
            Err(_) => (false, false),
        };
        files.push((name, regular, executable));
    }
    OwnedRunParts::Files(files)
}

fn read_user_crontab() -> (Option<String>, UserCrontabState) {
    match sys::run_capture("crontab", &["-l"]) {
        None => (
            None,
            UserCrontabState::Unavailable(
                "the crontab command is not installed, so your personal crontab was not read"
                    .to_string(),
            ),
        ),
        Some(out) if out.success => (Some(out.stdout), UserCrontabState::Text),
        Some(out) => {
            let stderr = out.stderr.to_lowercase();
            if stderr.contains("no crontab") {
                (None, UserCrontabState::NoCrontab)
            } else {
                let reason = first_line(&out.stderr);
                (
                    None,
                    UserCrontabState::Unavailable(format!(
                        "crontab -l failed{}",
                        if reason.is_empty() {
                            String::new()
                        } else {
                            format!(": {}", reason)
                        }
                    )),
                )
            }
        }
    }
}

fn read_at_queue() -> (Option<String>, AtState) {
    match sys::run_capture("atq", &[]) {
        None => (
            None,
            AtState::Unavailable(
                "the atq command is not installed, so one-off at jobs are not listed".to_string(),
            ),
        ),
        Some(out) if out.success => (Some(out.stdout), AtState::Output),
        Some(out) => {
            let reason = first_line(&out.stderr);
            (
                None,
                AtState::Unavailable(format!(
                    "atq failed{}",
                    if reason.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", reason)
                    }
                )),
            )
        }
    }
}

fn first_line(text: &str) -> String {
    cap_text(text.lines().next().unwrap_or("").trim(), 120)
}

/// Boot time from /proc/stat, for monotonic timer times.
fn boot_unix() -> Option<u64> {
    let text = sys::read_capped(std::path::Path::new("/proc/stat"), 64 * 1024)?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("btime ") {
            return rest.trim().parse::<u64>().ok().filter(|b| *b > 0);
        }
    }
    None
}

/// Local UTC offset in seconds, from `date +%z`. systemctl
/// and atq print local times; the offset converts them to
/// UTC for the report.
fn utc_offset_seconds() -> Option<i64> {
    let out = sys::run_capture("date", &["+%z"])?;
    if !out.success {
        return None;
    }
    parse_utc_offset(out.stdout.trim())
}

fn parse_utc_offset(text: &str) -> Option<i64> {
    let (sign, digits) = match text.strip_prefix('-') {
        Some(rest) => (-1i64, rest),
        None => (1i64, text.strip_prefix('+').unwrap_or(text)),
    };
    if digits.len() != 4 || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let hours: i64 = digits[..2].parse().ok()?;
    let minutes: i64 = digits[2..].parse().ok()?;
    if hours > 14 || minutes > 59 {
        return None;
    }
    Some(sign * (hours * 3600 + minutes * 60))
}

/// Timer texts for one scope: the list, one `systemctl
/// show` per examined timer (the timers check's approach),
/// and the load state of each triggered unit.
type TimerTexts = (
    Result<String, String>,
    Vec<(String, Option<String>)>,
    Vec<(String, Option<String>)>,
);

fn timer_scope_texts(user: bool) -> TimerTexts {
    let mut args: Vec<&str> = Vec::new();
    if user {
        args.push("--user");
    }
    args.extend(["list-timers", "--all", "--no-legend", "--no-pager"]);
    let list = match sys::run_capture("systemctl", &args) {
        None => {
            return (
                Err("systemctl is not available on this system".to_string()),
                Vec::new(),
                Vec::new(),
            )
        }
        Some(out) if out.success => Ok(out.stdout),
        Some(_) => {
            return (
                Err(
                    "systemctl list-timers did not succeed (systemd may not be running, as in a container)"
                        .to_string(),
                ),
                Vec::new(),
                Vec::new(),
            )
        }
    };
    let rows = parse_list_timers(list.as_deref().unwrap_or(""));
    let mut shows: Vec<(String, Option<String>)> = Vec::new();
    let mut loads: Vec<(String, Option<String>)> = Vec::new();
    for row in rows.iter().take(MAX_TIMERS_PER_SCOPE) {
        let show = timer_show(&row.unit, user);
        if let Some(text) = &show {
            let props = parse_show(text);
            if let Some(target) = show_value(&props, "Triggers")
                .split_whitespace()
                .next()
                .map(|s| s.to_string())
            {
                if !loads.iter().any(|(u, _)| *u == target) {
                    let load = unit_load_state(&target, user);
                    loads.push((target, load));
                }
            }
        }
        shows.push((row.unit.clone(), show));
    }
    (list, shows, loads)
}

fn timer_show(unit: &str, user: bool) -> Option<String> {
    let mut args: Vec<&str> = Vec::new();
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
        "Description",
        "-p",
        "Triggers",
        "-p",
        "TimersCalendar",
        "-p",
        "TimersMonotonic",
        "-p",
        "NextElapseUSecRealtime",
        "-p",
        "NextElapseUSecMonotonic",
        "-p",
        "LastTriggerUSec",
    ]);
    match sys::run_capture("systemctl", &args) {
        Some(out) if out.success => Some(out.stdout),
        _ => None,
    }
}

fn unit_load_state(unit: &str, user: bool) -> Option<String> {
    let mut args: Vec<&str> = Vec::new();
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

/// Build the report from raw records. Tests pass fixtures
/// so the report is deterministic on any machine.
pub fn collect_from(input: JobsInput, probes: &JobsProbes) -> JobsReport {
    let mut unavailable: Vec<String> = Vec::new();
    let mut any_checked = false;

    let (system_timers, system_hidden, system_readable) =
        collect_timers(&input, ServiceScope::System, &mut unavailable);
    let (user_timers, user_hidden, user_readable) =
        collect_timers(&input, ServiceScope::User, &mut unavailable);
    any_checked = any_checked || system_readable || user_readable;
    let timers_system = system_timers.len() + system_hidden;
    let timers_user = user_timers.len() + user_hidden;
    let mut timers: Vec<TimerJob> = system_timers;
    timers.extend(user_timers);
    timers.sort_by(|a, b| {
        a.next_run_unix
            .is_none()
            .cmp(&b.next_run_unix.is_none())
            .then_with(|| a.next_run_unix.cmp(&b.next_run_unix))
            .then_with(|| a.unit.cmp(&b.unit))
            .then_with(|| scope_rank(a.scope).cmp(&scope_rank(b.scope)))
    });
    let timers_waiting = timers
        .iter()
        .filter(|t| {
            t.active_state.as_deref() == Some("active") && t.sub_state.as_deref() == Some("waiting")
        })
        .count();
    let hidden_timers = system_hidden + user_hidden;

    let mut cron: Vec<CronJob> = Vec::new();
    let mut problems: Vec<ScheduleProblem> = Vec::new();
    let mut skipped_files = 0usize;

    match input.system_crontab {
        SourceText::Text(text) => {
            any_checked = true;
            let (jobs, probs) =
                parse_cron_text(text, CronSource::SystemCrontab, "/etc/crontab", true, None);
            cron.extend(jobs);
            problems.extend(probs);
        }
        SourceText::Missing => {
            any_checked = true;
        }
        SourceText::Unreadable(reason) => {
            unavailable.push(format!("system crontab (/etc/crontab): {}", reason));
        }
    }

    match input.cron_d {
        CronDirInput::Files(files) => {
            any_checked = true;
            for file in files {
                let path = format!("/etc/cron.d/{}", file.name);
                if !file.regular || !cron_name_accepted(file.name) {
                    // Cron reads only regular files whose
                    // names it accepts; the rest schedule
                    // nothing and are counted, not hidden.
                    skipped_files += 1;
                    continue;
                }
                match file.text {
                    SourceText::Text(text) => {
                        let (jobs, probs) =
                            parse_cron_text(text, CronSource::CronD, &path, true, None);
                        cron.extend(jobs);
                        problems.extend(probs);
                    }
                    SourceText::Missing => {}
                    SourceText::Unreadable(reason) => {
                        unavailable.push(format!("{}: {}", path, reason));
                    }
                }
            }
        }
        CronDirInput::Missing => {
            any_checked = true;
        }
        CronDirInput::Unreadable(reason) => {
            unavailable.push(format!("/etc/cron.d: {}", reason));
        }
    }

    match input.user_crontab {
        UserCrontabInput::Text(text) => {
            any_checked = true;
            let (jobs, probs) = parse_cron_text(
                text,
                CronSource::UserCrontab,
                "crontab -l",
                false,
                input.current_user,
            );
            cron.extend(jobs);
            problems.extend(probs);
        }
        UserCrontabInput::NoCrontab => {
            any_checked = true;
        }
        UserCrontabInput::Unavailable(reason) => {
            unavailable.push(format!("your crontab: {}", reason));
        }
    }

    let mut run_parts_sorted: Vec<&(RunPeriod, RunPartsInput)> = input.run_parts.iter().collect();
    run_parts_sorted.sort_by_key(|(period, _)| period.rank());
    for (period, dir) in run_parts_sorted {
        let dir_path = format!("/etc/{}", period.dir_name());
        match dir {
            RunPartsInput::Files(files) => {
                any_checked = true;
                let mut names: Vec<&RunPartsFile> = files.iter().collect();
                names.sort_by(|a, b| a.name.cmp(b.name));
                for file in names {
                    if !file.regular || !file.executable || !cron_name_accepted(file.name) {
                        // Run-parts runs executable regular
                        // files with accepted names only; the
                        // rest schedule nothing.
                        skipped_files += 1;
                        continue;
                    }
                    let path = format!("{}/{}", dir_path, file.name);
                    cron.push(CronJob {
                        source: CronSource::RunParts,
                        source_path: path.clone(),
                        line: None,
                        user: Some("root".to_string()),
                        schedule: period.schedule_name().to_string(),
                        schedule_words: period.words().to_string(),
                        command: path,
                    });
                }
            }
            RunPartsInput::Missing => {
                any_checked = true;
            }
            RunPartsInput::Unreadable(reason) => {
                unavailable.push(format!("{}: {}", dir_path, reason));
            }
        }
    }

    let mut anacron: Vec<AnacronJob> = Vec::new();
    match input.anacrontab {
        SourceText::Text(text) => {
            any_checked = true;
            let (jobs, probs) = parse_anacrontab(text);
            anacron.extend(jobs);
            problems.extend(probs);
        }
        SourceText::Missing => {
            any_checked = true;
        }
        SourceText::Unreadable(reason) => {
            unavailable.push(format!("anacrontab (/etc/anacrontab): {}", reason));
        }
    }

    let at_queue = match input.at {
        AtInput::Output(text) => {
            any_checked = true;
            Some(parse_at_queue(text, input.utc_offset_seconds))
        }
        AtInput::Unavailable(reason) => {
            unavailable.push(format!("at queue: {}", reason));
            None
        }
    };

    cron.sort_by(|a, b| {
        a.source
            .rank()
            .cmp(&b.source.rank())
            .then_with(|| a.source_path.cmp(&b.source_path))
            .then_with(|| a.line.cmp(&b.line))
    });
    problems.sort_by(|a, b| {
        a.source
            .rank()
            .cmp(&b.source.rank())
            .then_with(|| a.source_path.cmp(&b.source_path))
            .then_with(|| a.line.cmp(&b.line))
    });
    anacron.sort_by_key(|a| a.line);

    // Attention, in the documented order: timer items in
    // timer order, skipped lines, then missing programs
    // (cron in cron order, then anacron).
    let mut attention: Vec<AttentionItem> = Vec::new();
    for timer in &timers {
        if let Some(item) = timer_attention(timer) {
            attention.push(item);
        }
    }
    for problem in &problems {
        attention.push(AttentionItem {
            kind: AttentionKind::CronLineSkipped,
            subject: format!("{}:{}", problem.source_path, problem.line),
            text: format!(
                "Cron will skip {} line {}: {}. The line reads: {}",
                problem.source_path, problem.line, problem.reason, problem.text
            ),
        });
    }
    for job in &cron {
        if job.source == CronSource::RunParts {
            // A listed run-parts script exists by
            // construction; it was found in the folder.
            continue;
        }
        if let Some(program) = missing_program(&job.command, probes.program_exists) {
            attention.push(AttentionItem {
                kind: AttentionKind::MissingProgram,
                subject: program.clone(),
                text: format!(
                    "The {} job{} runs {}, which does not exist, so the job fails when cron runs it.",
                    job.source.label(),
                    match job.line {
                        Some(line) => format!(" at {} line {}", job.source_path, line),
                        None => format!(" ({})", job.source_path),
                    },
                    program
                ),
            });
        }
    }
    for job in &anacron {
        if let Some(program) = missing_program(&job.command, probes.program_exists) {
            attention.push(AttentionItem {
                kind: AttentionKind::MissingProgram,
                subject: program.clone(),
                text: format!(
                    "Anacron job {} (line {}) runs {}, which does not exist, so the job fails when anacron runs it.",
                    job.job_id, job.line, program
                ),
            });
        }
    }

    // Dead jobs: the same classification the attention
    // list carries, in the structured form the dead-jobs
    // check scores. Built from the untruncated lists, so
    // the count and the cap stay honest.
    let mut dead_jobs: Vec<DeadJob> = Vec::new();
    for problem in &problems {
        dead_jobs.push(DeadJob {
            kind: DeadJobKind::SkippedLine,
            source: problem.source,
            source_path: problem.source_path.clone(),
            line: problem.line,
            user: None,
            schedule_words: None,
            text: problem.text.clone(),
            program: None,
            reason: Some(problem.reason.clone()),
        });
    }
    for job in &cron {
        if job.source == CronSource::RunParts {
            // A listed run-parts script exists by
            // construction; it was found in the folder.
            continue;
        }
        let Some(line) = job.line else {
            continue;
        };
        if let Some(program) = missing_program(&job.command, probes.program_exists) {
            dead_jobs.push(DeadJob {
                kind: DeadJobKind::MissingProgram,
                source: job.source,
                source_path: job.source_path.clone(),
                line,
                user: job.user.clone(),
                schedule_words: Some(job.schedule_words.clone()),
                text: job.command.clone(),
                program: Some(program),
                reason: None,
            });
        }
    }
    for job in &anacron {
        if let Some(program) = missing_program(&job.command, probes.program_exists) {
            dead_jobs.push(DeadJob {
                kind: DeadJobKind::MissingProgram,
                source: CronSource::Anacron,
                source_path: "/etc/anacrontab".to_string(),
                line: job.line,
                user: None,
                schedule_words: Some(job.period_words.clone()),
                text: job.command.clone(),
                program: Some(program),
                reason: None,
            });
        }
    }
    dead_jobs.sort_by(|a, b| {
        a.source
            .rank()
            .cmp(&b.source.rank())
            .then_with(|| a.source_path.cmp(&b.source_path))
            .then_with(|| a.line.cmp(&b.line))
    });

    let summary = JobsSummary {
        timers: timers_system + timers_user,
        timers_system,
        timers_user,
        timers_waiting,
        cron_entries: cron.len(),
        anacron_entries: anacron.len(),
        problems: problems.len(),
        dead_jobs: dead_jobs.len(),
        attention: attention.len(),
        skipped_files,
    };

    let hidden_cron = cron.len().saturating_sub(MAX_CRON_ENTRIES);
    cron.truncate(MAX_CRON_ENTRIES);
    let hidden_anacron = anacron.len().saturating_sub(MAX_ANACRON);
    anacron.truncate(MAX_ANACRON);
    let hidden_problems = problems.len().saturating_sub(MAX_PROBLEMS);
    problems.truncate(MAX_PROBLEMS);
    let hidden_dead_jobs = dead_jobs.len().saturating_sub(MAX_DEAD_JOBS);
    dead_jobs.truncate(MAX_DEAD_JOBS);
    let hidden_attention = attention.len().saturating_sub(MAX_ATTENTION);
    attention.truncate(MAX_ATTENTION);

    let (verdict, notes) = read_jobs(&input, &summary, &timers, &attention, any_checked);

    JobsReport {
        schema_version: 1,
        generated_at_unix: input.now_unix,
        generated_at: sys::format_datetime_z(input.now_unix),
        verdict,
        notes,
        summary,
        timers,
        hidden_timers,
        cron,
        hidden_cron,
        anacron,
        hidden_anacron,
        problems,
        hidden_problems,
        dead_jobs,
        hidden_dead_jobs,
        at_queue,
        attention,
        hidden_attention,
        unavailable,
    }
}

fn scope_rank(scope: ServiceScope) -> u8 {
    match scope {
        ServiceScope::System => 0,
        ServiceScope::User => 1,
    }
}

fn cap_text(text: &str, cap: usize) -> String {
    sys::sanitize_display(&text.chars().take(cap).collect::<String>())
}

/// Names cron accepts in cron.d and the run-parts folders:
/// letters, digits, underscores, and hyphens. Files with
/// dots or other characters (editor backups, package
/// leftovers) are ignored by cron.
fn cron_name_accepted(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

// ---- timers ------------------------------------------------------

struct TimerRow {
    unit: String,
    triggers: Option<String>,
}

/// Parse `systemctl list-timers --all --no-legend` rows.
/// The NEXT and LAST columns are dates with spaces, or "-"
/// when there is none, so rows are anchored on the unit
/// name instead of column positions (the timers check's
/// approach). The token after the unit names what it
/// activates.
fn parse_list_timers(stdout: &str) -> Vec<TimerRow> {
    let mut rows = Vec::new();
    for line in stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(pos) = tokens.iter().position(|tok| tok.ends_with(".timer")) else {
            continue;
        };
        rows.push(TimerRow {
            unit: tokens[pos].to_string(),
            triggers: tokens.get(pos + 1).map(|s| s.to_string()),
        });
    }
    rows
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

fn show_opt(props: &[(String, String)], key: &str) -> Option<String> {
    let value = show_value(props, key);
    if value.is_empty() {
        None
    } else {
        Some(cap_text(value, 120))
    }
}

/// Collect one scope's timers. Returns the listed timers,
/// how many the examination cap hid, and whether the scope
/// could be read at all.
fn collect_timers(
    input: &JobsInput,
    scope: ServiceScope,
    unavailable: &mut Vec<String>,
) -> (Vec<TimerJob>, usize, bool) {
    let scope_input = match scope {
        ServiceScope::System => &input.system_timers,
        ServiceScope::User => &input.user_timers,
    };
    let list_text = match scope_input.list {
        TimerListInput::Text(text) => text,
        TimerListInput::Unavailable(reason) => {
            unavailable.push(format!(
                "systemd timers ({}): {}",
                match scope {
                    ServiceScope::System => "system",
                    ServiceScope::User => "user session",
                },
                reason
            ));
            return (Vec::new(), 0, false);
        }
    };
    let rows = parse_list_timers(list_text);
    let hidden = rows.len().saturating_sub(MAX_TIMERS_PER_SCOPE);
    let mut timers: Vec<TimerJob> = Vec::new();
    let mut undetailed = 0usize;
    let mut unconverted = false;
    for row in rows.iter().take(MAX_TIMERS_PER_SCOPE) {
        let show_text = scope_input
            .shows
            .iter()
            .find(|(unit, _)| *unit == row.unit)
            .and_then(|(_, text)| *text);
        let unit = cap_text(&row.unit, 120);
        let Some(show_text) = show_text else {
            undetailed += 1;
            timers.push(TimerJob {
                unit,
                scope,
                description: None,
                triggers: row.triggers.as_deref().map(|t| cap_text(t, 120)),
                trigger_load_state: None,
                load_state: None,
                active_state: None,
                sub_state: None,
                unit_file_state: None,
                enabled: false,
                schedule_words: None,
                next_run_unix: None,
                next_run_at: None,
                last_run_unix: None,
                last_run_at: None,
            });
            continue;
        };
        let props = parse_show(show_text);
        let triggers = show_value(&props, "Triggers")
            .split_whitespace()
            .next()
            .map(|s| cap_text(s, 120))
            .or_else(|| row.triggers.as_deref().map(|t| cap_text(t, 120)));
        let trigger_load_state = triggers.as_deref().and_then(|target| {
            scope_input
                .trigger_loads
                .iter()
                .find(|(unit, _)| *unit == target)
                .and_then(|(_, load)| load.map(|l| cap_text(l, 60)))
        });
        let unit_file_state = show_opt(&props, "UnitFileState");
        let enabled = matches!(
            unit_file_state.as_deref(),
            Some("enabled" | "enabled-runtime")
        );
        let next_run_unix = parse_realtime(
            show_value(&props, "NextElapseUSecRealtime"),
            input.utc_offset_seconds,
            &mut unconverted,
        )
        .or_else(|| {
            parse_monotonic(
                show_value(&props, "NextElapseUSecMonotonic"),
                input.boot_unix,
                input.utc_offset_seconds,
                &mut unconverted,
            )
        });
        let last_run_unix = parse_realtime(
            show_value(&props, "LastTriggerUSec"),
            input.utc_offset_seconds,
            &mut unconverted,
        );
        timers.push(TimerJob {
            unit,
            scope,
            description: show_opt(&props, "Description").map(|d| cap_text(&d, DESC_CAP)),
            triggers,
            trigger_load_state,
            load_state: show_opt(&props, "LoadState"),
            active_state: show_opt(&props, "ActiveState"),
            sub_state: show_opt(&props, "SubState"),
            unit_file_state,
            enabled,
            schedule_words: translate_timer_schedule(
                show_value(&props, "TimersCalendar"),
                show_value(&props, "TimersMonotonic"),
            ),
            next_run_at: next_run_unix.map(sys::format_datetime_z),
            next_run_unix,
            last_run_at: last_run_unix.map(sys::format_datetime_z),
            last_run_unix,
        });
    }
    if undetailed > 0 {
        unavailable.push(format!(
            "{} timer{} ({} scope) could not be detailed with systemctl show, so {} state is listed as unknown",
            undetailed,
            if undetailed == 1 { "" } else { "s" },
            match scope {
                ServiceScope::System => "system",
                ServiceScope::User => "user session",
            },
            if undetailed == 1 { "its" } else { "their" }
        ));
    }
    if unconverted {
        unavailable.push(
            "some timer run times: systemd printed them in local time and the local UTC offset could not be read, so those times are listed without a converted value"
                .to_string(),
        );
    }
    (timers, hidden, true)
}

/// The attention item for one timer, when it has one. The
/// classification mirrors the timers check: deliberate
/// states (disabled, static, masked, elapsed one-shots)
/// stay quiet, a failed timer belongs to the failed-units
/// check, and at most one item is raised per timer.
fn timer_attention(timer: &TimerJob) -> Option<AttentionItem> {
    let load = timer.load_state.as_deref().unwrap_or("");
    let active = timer.active_state.as_deref().unwrap_or("");
    let sub = timer.sub_state.as_deref().unwrap_or("");
    if active == "failed" {
        return None;
    }
    if load == "masked" || timer.unit_file_state.as_deref() == Some("masked") {
        return None;
    }
    let scope_note = match timer.scope {
        ServiceScope::System => "",
        ServiceScope::User => " (user session)",
    };
    if load == "bad-setting" || load == "error" {
        return Some(AttentionItem {
            kind: AttentionKind::TimerBrokenUnitFile,
            subject: timer.unit.clone(),
            text: format!(
                "{}{} will never run: systemd refused to load its unit file ({}), so its job is not scheduled. `clinic check` explains the finding; the unit file itself needs a hand fix.",
                timer.unit, scope_note, load
            ),
        });
    }
    if sub == "elapsed" {
        return None;
    }
    if active == "inactive" && timer.enabled {
        return Some(AttentionItem {
            kind: AttentionKind::TimerEnabledNotRunning,
            subject: timer.unit.clone(),
            text: format!(
                "{}{} is enabled but not running, so nothing is scheduled until it starts again at boot or by hand. `clinic check` carries a start fix with undo.",
                timer.unit, scope_note
            ),
        });
    }
    if active == "active" && sub == "waiting" {
        if let (Some(target), Some(load_state)) = (&timer.triggers, &timer.trigger_load_state) {
            match load_state.as_str() {
                "not-found" => {
                    return Some(AttentionItem {
                        kind: AttentionKind::TimerMissingTarget,
                        subject: timer.unit.clone(),
                        text: format!(
                            "{}{} fires {}, which does not exist on this system, so the job never runs when the timer fires.",
                            timer.unit, scope_note, target
                        ),
                    });
                }
                "masked" => {
                    return Some(AttentionItem {
                        kind: AttentionKind::TimerMaskedTarget,
                        subject: timer.unit.clone(),
                        text: format!(
                            "{}{} fires {}, which is masked, so systemd refuses to start it and the job never runs.",
                            timer.unit, scope_note, target
                        ),
                    });
                }
                _ => {}
            }
        }
    }
    None
}

/// Parse a realtime timestamp as systemctl prints it: a
/// microsecond count, or a date like "Sat 2026-12-05
/// 07:26:51 UTC" in local time. Sets `unconverted` when a
/// local time could not be converted for want of the UTC
/// offset.
fn parse_realtime(text: &str, offset: Option<i64>, unconverted: &mut bool) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() || text == "infinity" || text == "n/a" {
        return None;
    }
    if text.chars().all(|c| c.is_ascii_digit()) {
        let usec: u64 = text.parse().ok()?;
        return Some(usec / 1_000_000).filter(|s| *s > 0);
    }
    parse_printed_datetime(text, offset, unconverted)
}

/// Parse a monotonic timestamp: microseconds since boot
/// (converted through the boot time), or a printed date.
fn parse_monotonic(
    text: &str,
    boot_unix: Option<u64>,
    offset: Option<i64>,
    unconverted: &mut bool,
) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() || text == "infinity" || text == "n/a" {
        return None;
    }
    if text.chars().all(|c| c.is_ascii_digit()) {
        let usec: u64 = text.parse().ok()?;
        let boot = boot_unix?;
        return boot.checked_add(usec / 1_000_000);
    }
    if text.split_whitespace().any(is_date_token) {
        return parse_printed_datetime(text, offset, unconverted);
    }
    // systemd prints monotonic timestamps as a time span
    // since boot ("1h 40min 12.503845s"); convert through
    // the boot time.
    let micros = systemd_duration_micros(text)?;
    let boot = boot_unix?;
    boot.checked_add(micros / 1_000_000)
}

/// Parse "Sat 2026-12-05 07:26:51 UTC" (weekday and zone
/// words vary). A UTC zone converts directly; any other
/// printed zone is local time and converts through the
/// current UTC offset.
fn parse_printed_datetime(text: &str, offset: Option<i64>, unconverted: &mut bool) -> Option<u64> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let date_pos = tokens.iter().position(|t| is_date_token(t))?;
    let (year, month, day) = parse_date_token(tokens[date_pos])?;
    let time_token = tokens.get(date_pos + 1)?;
    let (hour, minute, second) = parse_time_token(time_token)?;
    let zone = tokens.get(date_pos + 2).copied().unwrap_or("UTC");
    let civil = sys::unix_from_civil(year, month, day, hour, minute, second)?;
    if zone == "UTC" || zone == "GMT" {
        return Some(civil);
    }
    match offset {
        Some(off) => {
            let adjusted = civil as i64 - off;
            u64::try_from(adjusted).ok()
        }
        None => {
            *unconverted = true;
            None
        }
    }
}

fn is_date_token(token: &str) -> bool {
    let parts: Vec<&str> = token.split('-').collect();
    parts.len() == 3
        && parts[0].len() == 4
        && parts.iter().all(|p| p.chars().all(|c| c.is_ascii_digit()))
}

fn parse_date_token(token: &str) -> Option<(i64, u32, u32)> {
    let mut parts = token.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    Some((year, month, day))
}

fn parse_time_token(token: &str) -> Option<(u32, u32, u32)> {
    let mut parts = token.split(':');
    let hour: u32 = parts.next()?.parse().ok()?;
    let minute: u32 = parts.next()?.parse().ok()?;
    let second: u32 = parts.next().unwrap_or("0").parse().ok()?;
    Some((hour, minute, second))
}

// ---- systemd schedule words --------------------------------------

/// The schedule in plain words from the TimersCalendar and
/// TimersMonotonic properties. None when systemd reports
/// neither.
fn translate_timer_schedule(calendar: &str, monotonic: &str) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for spec in extract_timer_specs(calendar, "OnCalendar") {
        parts.push(translate_calendar_spec(&spec));
    }
    for (key, value) in extract_monotonic_specs(monotonic) {
        if let Some(words) = translate_monotonic_spec(&key, &value) {
            parts.push(words);
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

/// TimersCalendar prints one `{ OnCalendar=... ;
/// next_elapse=... }` group per calendar spec. Pull the
/// spec values out.
fn extract_timer_specs(property: &str, key: &str) -> Vec<String> {
    let mut specs = Vec::new();
    let needle = format!("{}=", key);
    let mut rest = property;
    while let Some(pos) = rest.find(&needle) {
        let after = &rest[pos + needle.len()..];
        let end = after.find(" ;").unwrap_or(after.len());
        let spec = after[..end].trim().trim_end_matches('}').trim();
        if !spec.is_empty() {
            specs.push(spec.to_string());
        }
        rest = &after[end.min(after.len())..];
        if rest.is_empty() {
            break;
        }
    }
    specs
}

/// TimersMonotonic prints `{ OnBootSec=15min ;
/// next_elapse=... }` groups; pull every On* key.
fn extract_monotonic_specs(property: &str) -> Vec<(String, String)> {
    let mut specs = Vec::new();
    for group in property.split('{') {
        for part in group.split(';') {
            let part = part.trim().trim_end_matches('}').trim();
            if let Some((key, value)) = part.split_once('=') {
                let key = key.trim();
                if key.starts_with("On") && key != "OnCalendar" {
                    specs.push((key.to_string(), value.trim().to_string()));
                }
            }
        }
    }
    specs
}

fn translate_monotonic_spec(key: &str, value: &str) -> Option<String> {
    let duration = systemd_duration_words(value)?;
    // systemd prints these keys with a USec suffix
    // (OnBootUSec, OnUnitActiveUSec, ...); unit files write
    // the Sec spelling. Accept both.
    let words = match key {
        "OnBootSec" | "OnBootUSec" => format!("{} after boot", duration),
        "OnStartupSec" | "OnStartupUSec" => {
            format!("{} after systemd started", duration)
        }
        "OnActiveSec" | "OnActiveUSec" => {
            format!("{} after the timer starts", duration)
        }
        "OnUnitActiveSec" | "OnUnitActiveUSec" => {
            format!("every {} (timed from when the job last started)", duration)
        }
        "OnUnitInactiveSec" | "OnUnitInactiveUSec" => {
            format!("every {} (timed from when the job last finished)", duration)
        }
        _ => return None,
    };
    Some(words)
}

/// A systemd time span ("15min", "1h 30min", "2d", a plain
/// second count) in plain words.
fn systemd_duration_words(text: &str) -> Option<String> {
    let total_micros = systemd_duration_micros(text)?;
    if total_micros < 1_000_000 {
        let ms = total_micros / 1_000;
        return Some(format!(
            "{} millisecond{}",
            ms,
            if ms == 1 { "" } else { "s" }
        ));
    }
    Some(seconds_words(total_micros / 1_000_000))
}

/// A systemd time span as microseconds.
fn systemd_duration_micros(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if let Ok(seconds) = text.parse::<u64>() {
        return seconds.checked_mul(1_000_000);
    }
    let mut total_micros: u64 = 0;
    let mut found = false;
    for token in text.split_whitespace() {
        let split = token
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(token.len());
        let (number, unit) = token.split_at(split);
        let value: f64 = number.parse().ok()?;
        let micros_per: u64 = match unit {
            "us" | "usec" => 1,
            "ms" | "msec" => 1_000,
            "s" | "sec" | "secs" | "second" | "seconds" => 1_000_000,
            "min" | "mins" | "minute" | "minutes" => 60 * 1_000_000,
            "h" | "hr" | "hour" | "hours" => 3600 * 1_000_000,
            "d" | "day" | "days" => 86_400 * 1_000_000,
            "w" | "week" | "weeks" => 7 * 86_400 * 1_000_000,
            "M" | "month" | "months" => 2_629_746 * 1_000_000,
            "y" | "year" | "years" => 31_556_952 * 1_000_000,
            _ => return None,
        };
        total_micros = total_micros.checked_add((value * micros_per as f64) as u64)?;
        found = true;
    }
    if !found {
        return None;
    }
    Some(total_micros)
}

fn seconds_words(seconds: u64) -> String {
    if seconds == 0 {
        return "0 seconds".to_string();
    }
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    let mut parts: Vec<String> = Vec::new();
    if days > 0 {
        parts.push(format!("{} day{}", days, if days == 1 { "" } else { "s" }));
    }
    if hours > 0 {
        parts.push(format!(
            "{} hour{}",
            hours,
            if hours == 1 { "" } else { "s" }
        ));
    }
    if minutes > 0 {
        parts.push(format!(
            "{} minute{}",
            minutes,
            if minutes == 1 { "" } else { "s" }
        ));
    }
    if secs > 0 && parts.len() < 2 {
        parts.push(format!(
            "{} second{}",
            secs,
            if secs == 1 { "" } else { "s" }
        ));
    }
    parts.truncate(2);
    parts.join(" ")
}

const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

const DAY_NAMES: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

const DAY_NAMES_PLURAL: [&str; 7] = [
    "Sundays",
    "Mondays",
    "Tuesdays",
    "Wednesdays",
    "Thursdays",
    "Fridays",
    "Saturdays",
];

fn join_words(items: &[String]) -> String {
    match items.len() {
        0 => String::new(),
        1 => items[0].clone(),
        2 => format!("{} and {}", items[0], items[1]),
        _ => {
            let (last, rest) = items.split_last().expect("len checked");
            format!("{} and {}", rest.join(", "), last)
        }
    }
}

/// One systemd calendar spec in plain words. Shapes the
/// translator does not cover fall back to naming the spec,
/// so the report never invents a schedule.
fn translate_calendar_spec(spec: &str) -> String {
    let spec = spec.trim();
    let keyword = match spec.to_lowercase().as_str() {
        "minutely" => Some("every minute"),
        "hourly" => Some("every hour on the hour"),
        "daily" | "midnight" => Some("every day at 00:00"),
        "weekly" => Some("on Mondays at 00:00"),
        "monthly" => Some("on day 1 of every month at 00:00"),
        "yearly" | "annually" => Some("on January 1 at 00:00"),
        "quarterly" => Some("on day 1 of January, April, July and October at 00:00"),
        "semiannually" => Some("on January 1 and July 1 at 00:00"),
        _ => None,
    };
    if let Some(words) = keyword {
        return words.to_string();
    }
    match parse_calendar_spec(spec) {
        Some(words) => words,
        None => format!(
            "on the systemd calendar schedule \"{}\"",
            cap_text(spec, 80)
        ),
    }
}

fn parse_calendar_spec(spec: &str) -> Option<String> {
    let mut weekday: Option<String> = None;
    let mut date: Option<(String, String, String)> = None;
    let mut time: Option<(String, String, String)> = None;
    for token in spec.split_whitespace() {
        if token.contains(':') {
            let mut parts = token.split(':');
            let h = parts.next()?.to_string();
            let m = parts.next()?.to_string();
            let s = parts.next().unwrap_or("00").to_string();
            if parts.next().is_some() {
                return None;
            }
            time = Some((h, m, s));
        } else if token.contains('-') || token.contains('~') {
            let mut parts = token.splitn(3, '-');
            let y = parts.next()?.to_string();
            let mo = parts.next()?.to_string();
            let d = parts.next()?.to_string();
            date = Some((y, mo, d));
        } else {
            weekday = Some(token.to_string());
        }
    }
    let (year, month, day) = date.unwrap_or_else(|| ("*".into(), "*".into(), "*".into()));
    let (hour, minute, second) = time.unwrap_or_else(|| ("00".into(), "00".into(), "00".into()));

    let day_phrase = calendar_day_phrase(&year, &month, &day, weekday.as_deref())?;
    let hour_field = parse_calendar_field(&hour, 0, 23)?;
    let minute_field = parse_calendar_field(&minute, 0, 59)?;
    let second_field = parse_calendar_field(&second, 0, 59)?;

    if let (CronField::Single(h), CronField::Single(m)) = (&hour_field, &minute_field) {
        let secs = match &second_field {
            CronField::Single(s) => *s,
            CronField::Any => 0,
            _ => return None,
        };
        if secs == 0 {
            return Some(format!("{} at {:02}:{:02}", day_phrase, h, m));
        }
        return Some(format!("{} at {:02}:{:02}:{:02}", day_phrase, h, m, secs));
    }
    let minute_step = match &minute_field {
        CronField::StepAny(n) => Some(*n),
        CronField::StepFrom(0, n) => Some(*n),
        _ => None,
    };
    if let Some(n) = minute_step {
        if matches!(hour_field, CronField::Any) {
            if day_phrase == "every day" {
                return Some(format!("every {} minutes", n));
            }
            return Some(format!("every {} minutes, {}", n, day_phrase));
        }
    }
    if let CronField::Single(m) = &minute_field {
        if matches!(hour_field, CronField::Any) {
            if day_phrase == "every day" {
                if *m == 0 {
                    return Some("every hour on the hour".to_string());
                }
                return Some(format!("every hour at minute {}", m));
            }
            return Some(format!("every hour at minute {}, {}", m, day_phrase));
        }
    }
    None
}

fn calendar_day_phrase(
    year: &str,
    month: &str,
    day: &str,
    weekday: Option<&str>,
) -> Option<String> {
    let weekday_phrase = match weekday {
        Some(w) => Some(systemd_weekday_phrase(w)?),
        None => None,
    };
    let date_phrase = calendar_date_phrase(year, month, day)?;
    match (weekday_phrase, date_phrase) {
        (Some(w), Some(d)) => Some(format!("{} ({})", d, w)),
        (Some(w), None) => Some(w),
        (None, Some(d)) => Some(d),
        (None, None) => Some("every day".to_string()),
    }
}

/// The date part of a systemd calendar spec, or None when
/// the date is every day.
fn calendar_date_phrase(year: &str, month: &str, day: &str) -> Option<Option<String>> {
    if let Some(rest) = day.strip_prefix('~') {
        // "~1" is the last day of the month, "~2" the day
        // before it, and so on.
        let back: u32 = rest.parse().ok()?;
        if year != "*" || month != "*" {
            return None;
        }
        return Some(Some(match back {
            1 => "on the last day of every month".to_string(),
            2 => "on the second-to-last day of every month".to_string(),
            n => format!("on the day {} days before the end of every month", n - 1),
        }));
    }
    let year_field = parse_calendar_field(year, 1970, 9999)?;
    let month_field = parse_calendar_field(month, 1, 12)?;
    let day_field = parse_calendar_field(day, 1, 31)?;
    let year_any = matches!(year_field, CronField::Any);
    let month_any = matches!(month_field, CronField::Any);
    let day_any = matches!(day_field, CronField::Any);
    if year_any && month_any && day_any {
        return Some(None);
    }
    if !year_any {
        if let (CronField::Single(y), CronField::Single(m), CronField::Single(d)) =
            (&year_field, &month_field, &day_field)
        {
            return Some(Some(format!(
                "on {} {} {}",
                MONTH_NAMES[(*m as usize) - 1],
                d,
                y
            )));
        }
        return None;
    }
    let months = month_words(&month_field)?;
    match (&day_field, month_any) {
        (CronField::Single(d), true) => Some(Some(format!("on day {} of every month", d))),
        (CronField::Single(d), false) => {
            let months = months?;
            if months.len() == 1 {
                Some(Some(format!("on {} {}", months[0], d)))
            } else {
                Some(Some(format!("on day {} in {}", d, join_words(&months))))
            }
        }
        (CronField::Any, false) => Some(Some(format!("every day in {}", join_words(&months?)))),
        _ => None,
    }
}

fn month_words(field: &CronField) -> Option<Option<Vec<String>>> {
    match field {
        CronField::Any => Some(None),
        CronField::Single(m) => Some(Some(vec![MONTH_NAMES[(*m as usize) - 1].to_string()])),
        CronField::Values(values) => Some(Some(
            values
                .iter()
                .map(|m| MONTH_NAMES[(*m as usize) - 1].to_string())
                .collect(),
        )),
        CronField::Range(a, b) => {
            let mut names = Vec::new();
            let mut m = *a;
            while m <= *b {
                names.push(MONTH_NAMES[(m as usize) - 1].to_string());
                m += 1;
            }
            Some(Some(names))
        }
        _ => None,
    }
}

fn systemd_weekday_phrase(token: &str) -> Option<String> {
    let day_number = |name: &str| -> Option<u32> {
        match name.to_lowercase().as_str() {
            "sun" => Some(0),
            "mon" => Some(1),
            "tue" => Some(2),
            "wed" => Some(3),
            "thu" => Some(4),
            "fri" => Some(5),
            "sat" => Some(6),
            _ => None,
        }
    };
    if let Some((a, b)) = token.split_once("..") {
        let (a, b) = (day_number(a)?, day_number(b)?);
        if a == 1 && b == 5 {
            return Some("on weekdays (Monday through Friday)".to_string());
        }
        return Some(format!(
            "on {} through {}",
            DAY_NAMES[a as usize], DAY_NAMES[b as usize]
        ));
    }
    let mut names: Vec<String> = Vec::new();
    for part in token.split(',') {
        names.push(DAY_NAMES_PLURAL[day_number(part)? as usize].to_string());
    }
    Some(format!("on {}", join_words(&names)))
}

/// Parse one systemd calendar field ("*", "5", "1,15",
/// "1..5", "*/15", "0..59/15") into the cron field shape
/// the translators share.
fn parse_calendar_field(text: &str, min: u32, max: u32) -> Option<CronField> {
    let (base, step) = match text.split_once('/') {
        Some((base, step)) => (base, Some(step.parse::<u32>().ok()?)),
        None => (text, None),
    };
    if let Some(step) = step {
        if step == 0 {
            return None;
        }
    }
    if base == "*" {
        return Some(match step {
            Some(n) => CronField::StepAny(n),
            None => CronField::Any,
        });
    }
    if let Some((a, b)) = base.split_once("..") {
        let (a, b) = (a.parse::<u32>().ok()?, b.parse::<u32>().ok()?);
        if a < min || b > max || a > b {
            return None;
        }
        return Some(match step {
            Some(n) => CronField::StepRange(a, b, n),
            None => CronField::Range(a, b),
        });
    }
    if base.contains(',') {
        if step.is_some() {
            return None;
        }
        let mut values: Vec<u32> = Vec::new();
        for part in base.split(',') {
            if let Some((a, b)) = part.split_once("..") {
                let (a, b) = (a.parse::<u32>().ok()?, b.parse::<u32>().ok()?);
                if a < min || b > max || a > b {
                    return None;
                }
                values.extend(a..=b);
            } else {
                let v: u32 = part.parse().ok()?;
                if v < min || v > max {
                    return None;
                }
                values.push(v);
            }
        }
        values.sort_unstable();
        values.dedup();
        return Some(if values.len() == 1 {
            CronField::Single(values[0])
        } else {
            CronField::Values(values)
        });
    }
    let value: u32 = base.parse().ok()?;
    if value < min || value > max {
        return None;
    }
    Some(match step {
        Some(n) => CronField::StepFrom(value, n),
        None => CronField::Single(value),
    })
}

// ---- cron parsing and translation --------------------------------

/// One cron schedule field, parsed and range-checked.
#[derive(Debug, Clone, PartialEq)]
enum CronField {
    Any,
    Single(u32),
    Values(Vec<u32>),
    Range(u32, u32),
    StepAny(u32),
    StepRange(u32, u32, u32),
    StepFrom(u32, u32),
}

impl CronField {
    fn is_any(&self) -> bool {
        matches!(self, CronField::Any)
    }

    /// The concrete values, when the field names a bounded
    /// set small enough to list.
    fn expanded(&self, min: u32, max: u32) -> Option<Vec<u32>> {
        let values: Vec<u32> = match self {
            CronField::Any => return None,
            CronField::Single(v) => vec![*v],
            CronField::Values(v) => v.clone(),
            CronField::Range(a, b) => (*a..=*b).collect(),
            CronField::StepAny(n) => (min..=max).step_by(*n as usize).collect(),
            CronField::StepRange(a, b, n) => (*a..=*b).step_by(*n as usize).collect(),
            CronField::StepFrom(a, n) => (*a..=max).step_by(*n as usize).collect(),
        };
        Some(values)
    }
}

#[derive(Debug)]
struct CronSchedule {
    minute: CronField,
    hour: CronField,
    day_of_month: CronField,
    month: CronField,
    day_of_week: CronField,
}

const MONTH_FIELD_NAMES: [(&str, u32); 12] = [
    ("jan", 1),
    ("feb", 2),
    ("mar", 3),
    ("apr", 4),
    ("may", 5),
    ("jun", 6),
    ("jul", 7),
    ("aug", 8),
    ("sep", 9),
    ("oct", 10),
    ("nov", 11),
    ("dec", 12),
];

const DOW_FIELD_NAMES: [(&str, u32); 7] = [
    ("sun", 0),
    ("mon", 1),
    ("tue", 2),
    ("wed", 3),
    ("thu", 4),
    ("fri", 5),
    ("sat", 6),
];

fn parse_cron_value(
    text: &str,
    min: u32,
    max: u32,
    names: &[(&str, u32)],
    field_name: &str,
) -> Result<u32, String> {
    if let Ok(value) = text.parse::<u32>() {
        if value < min || value > max {
            return Err(format!(
                "{} value {} is outside {} to {}",
                field_name, value, min, max
            ));
        }
        return Ok(value);
    }
    let lowered = text.to_lowercase();
    if let Some((_, value)) = names.iter().find(|(name, _)| *name == lowered) {
        return Ok(*value);
    }
    Err(format!(
        "{} field '{}' cannot be read as a cron schedule",
        field_name, text
    ))
}

/// Parse one cron field with ranges, lists, and steps.
/// Sunday may be written 0 or 7; 7 normalizes to 0.
fn parse_cron_field(
    text: &str,
    min: u32,
    max: u32,
    names: &[(&str, u32)],
    field_name: &str,
    sunday_seven: bool,
) -> Result<CronField, String> {
    let normalize = |value: u32| -> u32 {
        if sunday_seven && value == 7 {
            0
        } else {
            value
        }
    };
    let (base, step) = match text.split_once('/') {
        Some((base, step_text)) => {
            let step: u32 = step_text.parse().map_err(|_| {
                format!(
                    "{} field '{}' cannot be read as a cron schedule",
                    field_name, text
                )
            })?;
            if step == 0 {
                return Err(format!(
                    "{} field '{}' has a step of 0, which cron cannot use",
                    field_name, text
                ));
            }
            (base, Some(step))
        }
        None => (text, None),
    };
    if base == "*" {
        return Ok(match step {
            Some(n) => CronField::StepAny(n),
            None => CronField::Any,
        });
    }
    if base.contains(',') {
        if step.is_some() {
            return Err(format!(
                "{} field '{}' cannot be read as a cron schedule",
                field_name, text
            ));
        }
        let mut values: Vec<u32> = Vec::new();
        for part in base.split(',') {
            if let Some((a, b)) = part.split_once('-') {
                let a = normalize(parse_cron_value(a, min, max, names, field_name)?);
                let b_raw = parse_cron_value(b, min, max, names, field_name)?;
                let b = normalize(b_raw);
                if sunday_seven && b_raw == 7 {
                    // "5-7" is Friday through Sunday.
                    values.extend(a..=6);
                    values.push(0);
                } else {
                    if a > b {
                        return Err(format!("{} range '{}' runs backwards", field_name, part));
                    }
                    values.extend(a..=b);
                }
            } else {
                values.push(normalize(parse_cron_value(
                    part, min, max, names, field_name,
                )?));
            }
        }
        values.sort_unstable();
        values.dedup();
        return Ok(if values.len() == 1 {
            CronField::Single(values[0])
        } else {
            CronField::Values(values)
        });
    }
    if let Some((a, b)) = base.split_once('-') {
        let a = normalize(parse_cron_value(a, min, max, names, field_name)?);
        let b_raw = parse_cron_value(b, min, max, names, field_name)?;
        let b = normalize(b_raw);
        if sunday_seven && b_raw == 7 {
            // Keep the 7: the phrase layer reads it as
            // Sunday, so "5-7" says Friday through Sunday.
            return Ok(match step {
                Some(n) => CronField::StepRange(a, 7, n),
                None => CronField::Range(a, 7),
            });
        }
        if a > b {
            return Err(format!("{} range '{}' runs backwards", field_name, base));
        }
        return Ok(match step {
            Some(n) => CronField::StepRange(a, b, n),
            None => CronField::Range(a, b),
        });
    }
    let value = normalize(parse_cron_value(base, min, max, names, field_name)?);
    Ok(match step {
        Some(n) => CronField::StepFrom(value, n),
        None => CronField::Single(value),
    })
}

fn parse_cron_schedule(fields: &[&str]) -> Result<CronSchedule, String> {
    Ok(CronSchedule {
        minute: parse_cron_field(fields[0], 0, 59, &[], "minute", false)?,
        hour: parse_cron_field(fields[1], 0, 23, &[], "hour", false)?,
        day_of_month: parse_cron_field(fields[2], 1, 31, &[], "day-of-month", false)?,
        month: parse_cron_field(fields[3], 1, 12, &MONTH_FIELD_NAMES, "month", false)?,
        day_of_week: parse_cron_field(fields[4], 0, 7, &DOW_FIELD_NAMES, "day-of-week", true)?,
    })
}

fn shortcut_words(shortcut: &str) -> Option<&'static str> {
    match shortcut {
        "@reboot" => Some("at boot"),
        "@yearly" | "@annually" => Some("on January 1 at 00:00"),
        "@monthly" => Some("on day 1 of every month at 00:00"),
        "@weekly" => Some("on Sundays at 00:00"),
        "@daily" | "@midnight" => Some("every day at 00:00"),
        "@hourly" => Some("every hour on the hour"),
        _ => None,
    }
}

/// The day part of a cron schedule in plain words. Cron's
/// rule: when both day-of-month and day-of-week are
/// restricted, the job runs when either matches; the words
/// say so instead of hiding it.
fn cron_day_phrase(schedule: &CronSchedule) -> String {
    let dom = &schedule.day_of_month;
    let month = &schedule.month;
    let dow = &schedule.day_of_week;
    let month_part = month_phrase(month);
    if dom.is_any() && dow.is_any() {
        return match month_part {
            Some(m) => format!("every day {}", m),
            None => "every day".to_string(),
        };
    }
    if dom.is_any() {
        let dow_part = dow_phrase(dow);
        return match month_part {
            Some(m) => format!("{} {}", dow_part, m),
            None => dow_part,
        };
    }
    let dom_part = dom_phrase(dom, month_part.as_deref());
    if dow.is_any() {
        return dom_part;
    }
    format!(
        "{}, and also {} (cron runs when either matches)",
        dom_part,
        dow_phrase(dow)
    )
}

/// "in January", "in January and June", "in January
/// through March". None when the month is unrestricted.
fn month_phrase(month: &CronField) -> Option<String> {
    match month {
        CronField::Any => None,
        CronField::Single(m) => Some(format!("in {}", MONTH_NAMES[(*m as usize) - 1])),
        CronField::Range(a, b) => Some(format!(
            "in {} through {}",
            MONTH_NAMES[(*a as usize) - 1],
            MONTH_NAMES[(*b as usize) - 1]
        )),
        _ => {
            let values = month.expanded(1, 12)?;
            let names: Vec<String> = values
                .iter()
                .map(|m| MONTH_NAMES[(*m as usize) - 1].to_string())
                .collect();
            Some(format!("in {}", join_words(&names)))
        }
    }
}

fn dom_phrase(dom: &CronField, month_part: Option<&str>) -> String {
    let base = match dom {
        CronField::Single(d) => match month_part {
            Some(m) if m.starts_with("in ") && !m.contains(" and ") && !m.contains("through") => {
                return format!("on {} {}", &m[3..], d);
            }
            _ => format!("on day {}", d),
        },
        CronField::Values(values) => format!(
            "on days {}",
            join_words(
                &values
                    .iter()
                    .map(|d| d.to_string())
                    .collect::<Vec<String>>()
            )
        ),
        CronField::Range(a, b) => format!("on days {} to {}", a, b),
        CronField::StepAny(1) => return "every day".to_string(),
        CronField::StepAny(n) => format!("every {} days", n),
        CronField::StepRange(a, b, n) => {
            format!("every {} days from day {} to day {}", n, a, b)
        }
        CronField::StepFrom(a, n) => format!("every {} days starting on day {}", n, a),
        CronField::Any => return "every day".to_string(),
    };
    match month_part {
        Some(m) => format!("{} {}", base, m),
        None => {
            if base.starts_with("every") {
                base
            } else {
                format!("{} of every month", base)
            }
        }
    }
}

fn dow_phrase(dow: &CronField) -> String {
    match dow {
        CronField::Range(1, 5) => "on weekdays (Monday through Friday)".to_string(),
        CronField::Range(0, 6) | CronField::Range(0, 7) => "every day".to_string(),
        CronField::Range(a, b) => format!(
            "on {} through {}",
            DAY_NAMES[(*a % 7) as usize],
            DAY_NAMES[(*b % 7) as usize]
        ),
        CronField::Single(d) => format!("on {}", DAY_NAMES_PLURAL[*d as usize]),
        _ => {
            let values = dow.expanded(0, 6).unwrap_or_default();
            let mut names: Vec<String> = Vec::new();
            for d in &values {
                let name = DAY_NAMES_PLURAL[(*d % 7) as usize].to_string();
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            if names.len() >= 7 {
                return "every day".to_string();
            }
            format!("on {}", join_words(&names))
        }
    }
}

/// A five-field cron schedule in plain words.
fn translate_cron(schedule: &CronSchedule) -> String {
    let day = cron_day_phrase(schedule);
    if let (CronField::Single(h), CronField::Single(m)) = (&schedule.hour, &schedule.minute) {
        return format!("{} at {:02}:{:02}", day, h, m);
    }
    let rest_any =
        schedule.day_of_month.is_any() && schedule.month.is_any() && schedule.day_of_week.is_any();
    if let CronField::StepAny(n) = &schedule.minute {
        if schedule.hour.is_any() && rest_any {
            if *n == 1 {
                return "every minute".to_string();
            }
            return format!("every {} minutes", n);
        }
    }
    if let CronField::Single(m) = &schedule.minute {
        if schedule.hour.is_any() && rest_any {
            if *m == 0 {
                return "every hour on the hour".to_string();
            }
            return format!("every hour at minute {}", m);
        }
    }
    if schedule.minute.is_any() && schedule.hour.is_any() && rest_any {
        return "every minute".to_string();
    }
    // Generic composition: each field in plain words.
    let mut parts: Vec<String> = vec![minute_phrase(&schedule.minute)];
    if let Some(h) = hour_phrase(&schedule.hour) {
        parts.push(h);
    }
    if day != "every day" {
        parts.push(day);
    }
    parts.join(", ")
}

fn minute_phrase(minute: &CronField) -> String {
    match minute {
        CronField::Any => "every minute".to_string(),
        CronField::Single(m) => format!("at minute {}", m),
        CronField::Values(values) => format!(
            "at minutes {}",
            join_words(
                &values
                    .iter()
                    .map(|m| m.to_string())
                    .collect::<Vec<String>>()
            )
        ),
        CronField::Range(a, b) => format!("every minute from {} to {}", a, b),
        CronField::StepAny(1) => "every minute".to_string(),
        CronField::StepAny(n) => format!("every {} minutes", n),
        CronField::StepRange(a, b, n) => {
            format!("every {} minutes from {} to {}", n, a, b)
        }
        CronField::StepFrom(a, n) => format!("every {} minutes starting at minute {}", n, a),
    }
}

fn hour_phrase(hour: &CronField) -> Option<String> {
    match hour {
        CronField::Any => None,
        CronField::Single(h) => Some(format!("during hour {}", h)),
        CronField::Values(values) => Some(format!(
            "in hours {}",
            join_words(
                &values
                    .iter()
                    .map(|h| h.to_string())
                    .collect::<Vec<String>>()
            )
        )),
        CronField::Range(a, b) => Some(format!("in hours {} to {}", a, b)),
        CronField::StepAny(1) => None,
        CronField::StepAny(n) => Some(format!("every {} hours", n)),
        CronField::StepRange(a, b, n) => Some(format!("every {} hours from {} to {}", n, a, b)),
        CronField::StepFrom(a, n) => Some(format!("every {} hours starting at hour {}", n, a)),
    }
}

// ---- cron file parsing -------------------------------------------

/// Whitespace-separated fields of a line with their byte
/// offsets, so the command keeps its original spacing.
fn fields_with_offsets(line: &str) -> Vec<(usize, &str)> {
    let mut fields = Vec::new();
    let mut start: Option<usize> = None;
    for (i, c) in line.char_indices() {
        if c.is_whitespace() {
            if let Some(s) = start.take() {
                fields.push((s, &line[s..i]));
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        fields.push((s, &line[s..]));
    }
    fields
}

/// True for environment assignment lines ("PATH=/usr/bin",
/// "MAILTO=root"). Cron applies them to later jobs; they
/// schedule nothing themselves.
fn is_env_assignment(line: &str) -> bool {
    let first = line.split_whitespace().next().unwrap_or("");
    match first.split_once('=') {
        Some((name, _)) => {
            !name.is_empty()
                && name
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        None => false,
    }
}

/// Parse one cron table. `has_user_field` marks the system
/// tables, whose lines carry a user name before the
/// command. Lines cron will skip come back as problems with
/// their line numbers.
fn parse_cron_text(
    text: &str,
    source: CronSource,
    source_path: &str,
    has_user_field: bool,
    default_user: Option<&str>,
) -> (Vec<CronJob>, Vec<ScheduleProblem>) {
    let mut jobs: Vec<CronJob> = Vec::new();
    let mut problems: Vec<ScheduleProblem> = Vec::new();
    let mut problem = |line_no: usize, line: &str, reason: String| {
        problems.push(ScheduleProblem {
            source,
            source_path: source_path.to_string(),
            line: line_no,
            text: cap_text(line.trim(), TEXT_CAP),
            reason,
        });
    };
    for (index, raw_line) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if is_env_assignment(line) {
            continue;
        }
        let fields = fields_with_offsets(line);
        let first = fields[0].1;
        if let Some(shortcut) = first.strip_prefix('@') {
            let Some(words) = shortcut_words(first) else {
                problem(
                    line_no,
                    line,
                    format!("unknown schedule shortcut @{}", shortcut),
                );
                continue;
            };
            let (user, command) = match split_user_command(&fields, line, 1, has_user_field) {
                Some(pair) => pair,
                None => {
                    problem(
                        line_no,
                        line,
                        if has_user_field {
                            "the line has no user or command after the schedule".to_string()
                        } else {
                            "the line has no command after the schedule".to_string()
                        },
                    );
                    continue;
                }
            };
            jobs.push(CronJob {
                source,
                source_path: source_path.to_string(),
                line: Some(line_no),
                user: user.or_else(|| default_user.map(|u| cap_text(u, 60))),
                schedule: first.to_string(),
                schedule_words: words.to_string(),
                command: cap_text(&command, TEXT_CAP),
            });
            continue;
        }
        if fields.len() < 5 {
            problem(
                line_no,
                line,
                "the line does not have the five schedule fields cron needs".to_string(),
            );
            continue;
        }
        let schedule_fields: Vec<&str> = fields[..5].iter().map(|(_, f)| *f).collect();
        let schedule = match parse_cron_schedule(&schedule_fields) {
            Ok(s) => s,
            Err(reason) => {
                problem(line_no, line, reason);
                continue;
            }
        };
        let (user, command) = match split_user_command(&fields, line, 5, has_user_field) {
            Some(pair) => pair,
            None => {
                problem(
                    line_no,
                    line,
                    if has_user_field {
                        "the line has no user or command after the schedule".to_string()
                    } else {
                        "the line has no command after the schedule".to_string()
                    },
                );
                continue;
            }
        };
        jobs.push(CronJob {
            source,
            source_path: source_path.to_string(),
            line: Some(line_no),
            user: user.or_else(|| default_user.map(|u| cap_text(u, 60))),
            schedule: schedule_fields.join(" "),
            schedule_words: translate_cron(&schedule),
            command: cap_text(&command, TEXT_CAP),
        });
    }
    (jobs, problems)
}

/// Split the part after the schedule into (user, command).
/// System tables carry a user field; the user crontab does
/// not. None when the line ends too early.
fn split_user_command(
    fields: &[(usize, &str)],
    line: &str,
    schedule_fields: usize,
    has_user_field: bool,
) -> Option<(Option<String>, String)> {
    if has_user_field {
        let user_field = fields.get(schedule_fields)?;
        let command_field = fields.get(schedule_fields + 1)?;
        let command = line[command_field.0..].trim().to_string();
        if command.is_empty() {
            return None;
        }
        Some((Some(cap_text(user_field.1, 60)), command))
    } else {
        let command_field = fields.get(schedule_fields)?;
        let command = line[command_field.0..].trim().to_string();
        if command.is_empty() {
            return None;
        }
        Some((None, command))
    }
}

/// The unambiguous missing-program case: the command's
/// program (after any leading environment assignments) is
/// an absolute path that does not exist. Bare names, shell
/// builtins, and compound commands are never guessed at.
fn missing_program(command: &str, exists: &dyn Fn(&str) -> bool) -> Option<String> {
    for token in command.split_whitespace() {
        if is_env_assignment(token) {
            continue;
        }
        if !token.starts_with('/') {
            return None;
        }
        let path = token
            .split([';', '&', '|'])
            .next()
            .unwrap_or(token)
            .trim_matches(|c| c == '"' || c == '\'');
        if path.len() > 1 && !exists(path) {
            return Some(cap_text(path, TEXT_CAP));
        }
        return None;
    }
    None
}

// ---- anacron -----------------------------------------------------

fn parse_anacrontab(text: &str) -> (Vec<AnacronJob>, Vec<ScheduleProblem>) {
    let mut jobs: Vec<AnacronJob> = Vec::new();
    let mut problems: Vec<ScheduleProblem> = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if is_env_assignment(line) {
            continue;
        }
        let fields = fields_with_offsets(line);
        let mut problem = |reason: String| {
            problems.push(ScheduleProblem {
                source: CronSource::Anacron,
                source_path: "/etc/anacrontab".to_string(),
                line: line_no,
                text: cap_text(line, TEXT_CAP),
                reason,
            });
        };
        if fields.len() < 4 {
            problem(
                "the line does not have the period, delay, job id, and command anacron needs"
                    .to_string(),
            );
            continue;
        }
        let period = fields[0].1;
        let (period_days, period_words) = match anacron_period(period) {
            Some(pair) => pair,
            None => {
                problem(format!(
                    "period '{}' is not a day count or @daily, @weekly, or @monthly",
                    period
                ));
                continue;
            }
        };
        let delay: u32 = match fields[1].1.parse() {
            Ok(d) => d,
            Err(_) => {
                problem(format!(
                    "delay '{}' is not a number of minutes",
                    fields[1].1
                ));
                continue;
            }
        };
        let command = line[fields[3].0..].trim().to_string();
        jobs.push(AnacronJob {
            line: line_no,
            period: period.to_string(),
            period_days,
            period_words,
            delay_minutes: delay,
            job_id: cap_text(fields[2].1, 80),
            command: cap_text(&command, TEXT_CAP),
        });
    }
    (jobs, problems)
}

fn anacron_period(period: &str) -> Option<(Option<u32>, String)> {
    match period {
        "@daily" => Some((Some(1), "every day".to_string())),
        "@weekly" => Some((Some(7), "every week".to_string())),
        "@monthly" => Some((Some(30), "every month (30 days)".to_string())),
        _ => {
            let days: u32 = period.parse().ok()?;
            if days == 0 {
                return None;
            }
            let words = match days {
                1 => "every day".to_string(),
                7 => "every week".to_string(),
                30 => "every month (30 days)".to_string(),
                n => format!("every {} days", n),
            };
            Some((Some(days), words))
        }
    }
}

// ---- at queue ----------------------------------------------------

/// Parse `atq` output: one line per queued job, "1\tMon
/// Dec  7 10:00:00 2026 a user". The count is exact; the
/// earliest time converts through the local UTC offset.
fn parse_at_queue(text: &str, offset: Option<i64>) -> AtQueue {
    let mut queued = 0usize;
    let mut earliest: Option<u64> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        queued += 1;
        if let Some(unix) = parse_atq_datetime(line, offset) {
            earliest = Some(match earliest {
                Some(current) => current.min(unix),
                None => unix,
            });
        }
    }
    AtQueue {
        queued,
        earliest_at: earliest.map(sys::format_datetime_z),
        earliest_unix: earliest,
    }
}

fn parse_atq_datetime(line: &str, offset: Option<i64>) -> Option<u64> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    // After the job number: weekday, month name, day, time,
    // year.
    let month_pos = tokens.iter().position(|t| month_number(t).is_some())?;
    let month = month_number(tokens[month_pos])?;
    let day: u32 = tokens.get(month_pos + 1)?.parse().ok()?;
    let (hour, minute, second) = parse_time_token(tokens.get(month_pos + 2)?)?;
    let year: i64 = tokens.get(month_pos + 3)?.parse().ok()?;
    let civil = sys::unix_from_civil(year, month, day, hour, minute, second)?;
    match offset {
        Some(off) => u64::try_from(civil as i64 - off).ok(),
        None => None,
    }
}

fn month_number(name: &str) -> Option<u32> {
    MONTH_FIELD_NAMES
        .iter()
        .find(|(n, _)| *n == name.to_lowercase().as_str())
        .map(|(_, v)| *v)
}

// ---- the read ----------------------------------------------------

fn until_words(now: u64, then: u64) -> String {
    if then <= now {
        return "due now (its next run time has passed)".to_string();
    }
    let delta = then - now;
    if delta < 3600 {
        let minutes = delta.div_ceil(60);
        format!(
            "in {} minute{}",
            minutes,
            if minutes == 1 { "" } else { "s" }
        )
    } else if delta < 86_400 {
        let hours = delta / 3600;
        format!("in {} hour{}", hours, if hours == 1 { "" } else { "s" })
    } else {
        let days = delta / 86_400;
        format!("in {} day{}", days, if days == 1 { "" } else { "s" })
    }
}

fn read_jobs(
    input: &JobsInput,
    summary: &JobsSummary,
    timers: &[TimerJob],
    attention: &[AttentionItem],
    any_checked: bool,
) -> (String, Vec<Note>) {
    let note = |level: NoteLevel, text: String| Note { level, text };
    if !any_checked {
        return (
            "No schedule data".to_string(),
            vec![note(
                NoteLevel::Look,
                "No schedule source could be read on this system: systemd timers, the cron tables, and anacron are all unavailable. The unavailable list below names each source and its reason.".to_string(),
            )],
        );
    }
    let mut notes: Vec<Note> = Vec::new();
    let mut counted: Vec<String> = Vec::new();
    if summary.timers > 0 {
        counted.push(format!(
            "{} systemd timer{}",
            summary.timers,
            if summary.timers == 1 { "" } else { "s" }
        ));
    }
    if summary.cron_entries > 0 {
        counted.push(format!(
            "{} cron entr{}",
            summary.cron_entries,
            if summary.cron_entries == 1 {
                "y"
            } else {
                "ies"
            }
        ));
    }
    if summary.anacron_entries > 0 {
        counted.push(format!(
            "{} anacron entr{}",
            summary.anacron_entries,
            if summary.anacron_entries == 1 {
                "y"
            } else {
                "ies"
            }
        ));
    }
    if counted.is_empty() {
        notes.push(note(
            NoteLevel::Good,
            "No scheduled jobs were found: no systemd timers, no cron entries, and no anacron entries on this machine.".to_string(),
        ));
    } else {
        notes.push(note(
            NoteLevel::Good,
            format!("{} schedule work on this machine.", counted.join(", ")),
        ));
    }
    if let Some(next) = timers.iter().find(|t| t.next_run_unix.is_some()) {
        let next_unix = next.next_run_unix.expect("checked above");
        let job = match &next.triggers {
            Some(target) => format!("{} runs {}", next.unit, target),
            None => next.unit.clone(),
        };
        notes.push(note(
            NoteLevel::Good,
            format!(
                "Next scheduled job: {} at {} UTC ({}).",
                job,
                sys::format_datetime(next_unix).replace('T', " "),
                until_words(input.now_unix, next_unix)
            ),
        ));
    }
    // One look note per attention kind present, with the
    // first subject as the example.
    let kinds: [(AttentionKind, &str, &str); 6] = [
        (
            AttentionKind::TimerEnabledNotRunning,
            "timer is enabled but not running",
            "timers are enabled but not running",
        ),
        (
            AttentionKind::TimerBrokenUnitFile,
            "timer will never run because systemd refused its unit file",
            "timers will never run because systemd refused their unit files",
        ),
        (
            AttentionKind::TimerMissingTarget,
            "timer fires a service that does not exist",
            "timers fire services that do not exist",
        ),
        (
            AttentionKind::TimerMaskedTarget,
            "timer fires a service that is masked",
            "timers fire services that are masked",
        ),
        (
            AttentionKind::CronLineSkipped,
            "schedule line will be skipped",
            "schedule lines will be skipped",
        ),
        (
            AttentionKind::MissingProgram,
            "scheduled command points at a program that does not exist",
            "scheduled commands point at programs that do not exist",
        ),
    ];
    for (kind, singular, plural) in kinds {
        let matching: Vec<&AttentionItem> = attention.iter().filter(|a| a.kind == kind).collect();
        if matching.is_empty() {
            continue;
        }
        let count = matching.len();
        notes.push(note(
            NoteLevel::Look,
            format!(
                "{} {} ({}). The worth-a-look list below names each one.",
                count,
                if count == 1 { singular } else { plural },
                matching[0].subject
            ),
        ));
    }
    if summary.cron_entries > 0 {
        notes.push(note(
            NoteLevel::Watch,
            "Cron next-run times are not computed: cron runs on local time, so each cron schedule is translated into words instead. Systemd timers above carry exact next runs.".to_string(),
        ));
    }
    if summary.skipped_files > 0 {
        notes.push(note(
            NoteLevel::Watch,
            format!(
                "{} file{} in the cron folders schedule{} nothing: cron ignores names it does not accept, and run-parts runs executable files only.",
                summary.skipped_files,
                if summary.skipped_files == 1 { "" } else { "s" },
                if summary.skipped_files == 1 { "s" } else { "" }
            ),
        ));
    }
    if attention.is_empty() && !counted.is_empty() {
        notes.push(note(
            NoteLevel::Good,
            "Every scheduled job found here looks able to run: no broken timers, no schedule lines cron will skip, and no commands pointing at missing programs.".to_string(),
        ));
    }
    let verdict = if summary.attention > 0 {
        "Worth a look"
    } else {
        "All quiet"
    };
    (verdict.to_string(), notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_796_601_600; // 2026-12-08T08:00:00Z-ish anchor for fixtures

    fn probes() -> JobsProbes<'static> {
        JobsProbes {
            program_exists: &|path: &str| {
                matches!(
                    path,
                    "/usr/bin/backup"
                        | "/usr/bin/certbot"
                        | "/usr/sbin/logrotate"
                        | "/bin/true"
                        | "/usr/local/bin/report"
                )
            },
        }
    }

    fn empty_input() -> JobsInput<'static> {
        JobsInput {
            now_unix: NOW,
            boot_unix: Some(NOW - 86_400),
            utc_offset_seconds: Some(0),
            system_timers: TimerScopeInput {
                list: TimerListInput::Text(""),
                shows: &[],
                trigger_loads: &[],
            },
            user_timers: TimerScopeInput {
                list: TimerListInput::Text(""),
                shows: &[],
                trigger_loads: &[],
            },
            system_crontab: SourceText::Missing,
            cron_d: CronDirInput::Missing,
            user_crontab: UserCrontabInput::NoCrontab,
            current_user: Some("mehdi"),
            run_parts: &[],
            anacrontab: SourceText::Missing,
            at: AtInput::Unavailable("the atq command is not installed"),
        }
    }

    fn cron_words(fields: &str) -> String {
        let parts: Vec<&str> = fields.split_whitespace().collect();
        translate_cron(&parse_cron_schedule(&parts).expect("valid schedule"))
    }

    #[test]
    fn cron_daily_translates() {
        assert_eq!(cron_words("30 3 * * *"), "every day at 03:30");
        assert_eq!(cron_words("0 0 * * *"), "every day at 00:00");
    }

    #[test]
    fn cron_steps_translate() {
        assert_eq!(cron_words("*/15 * * * *"), "every 15 minutes");
        assert_eq!(cron_words("0 * * * *"), "every hour on the hour");
        assert_eq!(cron_words("30 * * * *"), "every hour at minute 30");
        assert_eq!(cron_words("* * * * *"), "every minute");
        assert_eq!(
            cron_words("*/15 9-17 * * *"),
            "every 15 minutes, in hours 9 to 17"
        );
    }

    #[test]
    fn cron_weekdays_translate() {
        assert_eq!(cron_words("0 4 * * 1"), "on Mondays at 04:00");
        assert_eq!(cron_words("0 4 * * mon"), "on Mondays at 04:00");
        assert_eq!(
            cron_words("0 4 * * 1,3,5"),
            "on Mondays, Wednesdays and Fridays at 04:00"
        );
        assert_eq!(
            cron_words("0 4 * * 1-5"),
            "on weekdays (Monday through Friday) at 04:00"
        );
        assert_eq!(cron_words("0 0 * * 0"), "on Sundays at 00:00");
        assert_eq!(cron_words("0 0 * * 7"), "on Sundays at 00:00");
        assert_eq!(
            cron_words("0 4 * * 5-7"),
            "on Friday through Sunday at 04:00"
        );
    }

    #[test]
    fn cron_month_days_translate() {
        assert_eq!(cron_words("0 0 1 * *"), "on day 1 of every month at 00:00");
        assert_eq!(
            cron_words("0 0 1,15 * *"),
            "on days 1 and 15 of every month at 00:00"
        );
        assert_eq!(cron_words("0 0 1 1 *"), "on January 1 at 00:00");
        assert_eq!(cron_words("0 6 * 6 *"), "every day in June at 06:00");
        assert_eq!(
            cron_words("0 0 1 jan,jun *"),
            "on day 1 in January and June at 00:00"
        );
    }

    #[test]
    fn cron_or_semantics_are_stated() {
        assert_eq!(
            cron_words("0 4 1 * 1"),
            "on day 1 of every month, and also on Mondays (cron runs when either matches) at 04:00"
        );
    }

    #[test]
    fn cron_lists_and_ranges_translate() {
        assert_eq!(
            cron_words("0,30 9,17 * * *"),
            "at minutes 0 and 30, in hours 9 and 17"
        );
        assert_eq!(cron_words("0 9-17 * * *"), "at minute 0, in hours 9 to 17");
        assert_eq!(
            cron_words("2/15 * * * *"),
            "every 15 minutes starting at minute 2"
        );
    }

    #[test]
    fn invalid_cron_fields_are_rejected_with_reasons() {
        let parts: Vec<&str> = "99 3 * * *".split_whitespace().collect();
        let err = parse_cron_schedule(&parts).unwrap_err();
        assert!(
            err.contains("minute value 99 is outside 0 to 59"),
            "{}",
            err
        );
        let parts: Vec<&str> = "0 25 * * *".split_whitespace().collect();
        assert!(parse_cron_schedule(&parts)
            .unwrap_err()
            .contains("hour value 25"));
        let parts: Vec<&str> = "0 0 32 * *".split_whitespace().collect();
        assert!(parse_cron_schedule(&parts)
            .unwrap_err()
            .contains("day-of-month value 32"));
        let parts: Vec<&str> = "0 0 * 13 *".split_whitespace().collect();
        assert!(parse_cron_schedule(&parts)
            .unwrap_err()
            .contains("month value 13"));
        let parts: Vec<&str> = "0 0 * * 8".split_whitespace().collect();
        assert!(parse_cron_schedule(&parts)
            .unwrap_err()
            .contains("day-of-week value 8"));
        let parts: Vec<&str> = "*/0 * * * *".split_whitespace().collect();
        assert!(parse_cron_schedule(&parts)
            .unwrap_err()
            .contains("step of 0"));
        let parts: Vec<&str> = "x * * * *".split_whitespace().collect();
        assert!(parse_cron_schedule(&parts)
            .unwrap_err()
            .contains("cannot be read"));
        let parts: Vec<&str> = "0 0 * * 5-1".split_whitespace().collect();
        assert!(parse_cron_schedule(&parts)
            .unwrap_err()
            .contains("runs backwards"));
    }

    #[test]
    fn shortcuts_translate() {
        assert_eq!(shortcut_words("@reboot"), Some("at boot"));
        assert_eq!(shortcut_words("@daily"), Some("every day at 00:00"));
        assert_eq!(shortcut_words("@midnight"), Some("every day at 00:00"));
        assert_eq!(shortcut_words("@weekly"), Some("on Sundays at 00:00"));
        assert_eq!(
            shortcut_words("@monthly"),
            Some("on day 1 of every month at 00:00")
        );
        assert_eq!(shortcut_words("@yearly"), Some("on January 1 at 00:00"));
        assert_eq!(shortcut_words("@annually"), Some("on January 1 at 00:00"));
        assert_eq!(shortcut_words("@hourly"), Some("every hour on the hour"));
        assert_eq!(shortcut_words("@sometimes"), None);
    }

    #[test]
    fn crontab_parsing_skips_comments_and_env() {
        let text = "# a comment\nSHELL=/bin/sh\nPATH=/usr/bin\n\n30 3 * * * root /usr/bin/backup --full\n@reboot root /usr/local/bin/report\n";
        let (jobs, problems) =
            parse_cron_text(text, CronSource::SystemCrontab, "/etc/crontab", true, None);
        assert_eq!(jobs.len(), 2);
        assert!(problems.is_empty());
        assert_eq!(jobs[0].user.as_deref(), Some("root"));
        assert_eq!(jobs[0].schedule_words, "every day at 03:30");
        assert_eq!(jobs[0].command, "/usr/bin/backup --full");
        assert_eq!(jobs[0].line, Some(5));
        assert_eq!(jobs[1].schedule_words, "at boot");
    }

    #[test]
    fn bad_cron_lines_become_problems_with_line_numbers() {
        let text =
            "99 3 * * * root /usr/bin/backup\n0 4 * * * root\n@sometimes root /bin/true\n0 5 * *\n";
        let (jobs, problems) =
            parse_cron_text(text, CronSource::SystemCrontab, "/etc/crontab", true, None);
        assert!(jobs.is_empty());
        assert_eq!(problems.len(), 4);
        assert_eq!(problems[0].line, 1);
        assert!(problems[0].reason.contains("minute value 99"));
        assert_eq!(problems[1].line, 2);
        assert!(problems[1].reason.contains("no user or command"));
        assert_eq!(problems[2].line, 3);
        assert!(problems[2].reason.contains("unknown schedule shortcut"));
        assert_eq!(problems[3].line, 4);
        assert!(problems[3].reason.contains("five schedule fields"));
    }

    #[test]
    fn user_crontab_has_no_user_field() {
        let text = "0 4 * * 1 /usr/local/bin/report weekly\n";
        let (jobs, problems) = parse_cron_text(
            text,
            CronSource::UserCrontab,
            "crontab -l",
            false,
            Some("mehdi"),
        );
        assert!(problems.is_empty());
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].user.as_deref(), Some("mehdi"));
        assert_eq!(jobs[0].schedule_words, "on Mondays at 04:00");
        assert_eq!(jobs[0].command, "/usr/local/bin/report weekly");
    }

    #[test]
    fn missing_program_only_flags_absolute_paths() {
        let exists = |p: &str| p == "/usr/bin/backup";
        assert_eq!(
            missing_program("/usr/local/bin/gone --now", &exists).as_deref(),
            Some("/usr/local/bin/gone")
        );
        assert_eq!(missing_program("/usr/bin/backup --full", &exists), None);
        // Bare names and builtins are never guessed at.
        assert_eq!(missing_program("backup --full", &exists), None);
        assert_eq!(missing_program("cd /srv && ./run.sh", &exists), None);
        assert_eq!(missing_program("test -x /gone && /gone", &exists), None);
        // Leading environment assignments are stepped over.
        assert_eq!(
            missing_program("FOO=bar /gone/run", &exists).as_deref(),
            Some("/gone/run")
        );
        // A semicolon glued to the path does not hide it.
        assert_eq!(
            missing_program("/gone/run; echo done", &exists).as_deref(),
            Some("/gone/run")
        );
    }

    #[test]
    fn anacrontab_parses_and_translates() {
        let text = "# comment\nSHELL=/bin/sh\n1 5 cron.daily nice run-parts /etc/cron.daily\n7 10 cron.weekly /usr/sbin/logrotate /etc/logrotate.conf\n@monthly 15 cron.monthly /usr/local/bin/report\nx 5 bad.job /bin/true\n";
        let (jobs, problems) = parse_anacrontab(text);
        assert_eq!(jobs.len(), 3);
        assert_eq!(jobs[0].period_days, Some(1));
        assert_eq!(jobs[0].period_words, "every day");
        assert_eq!(jobs[0].delay_minutes, 5);
        assert_eq!(jobs[0].job_id, "cron.daily");
        assert_eq!(jobs[1].period_words, "every week");
        assert_eq!(jobs[2].period_words, "every month (30 days)");
        assert_eq!(problems.len(), 1);
        assert_eq!(problems[0].line, 6);
        assert_eq!(problems[0].source, CronSource::Anacron);
    }

    #[test]
    fn calendar_specs_translate() {
        assert_eq!(translate_calendar_spec("daily"), "every day at 00:00");
        assert_eq!(translate_calendar_spec("weekly"), "on Mondays at 00:00");
        assert_eq!(
            translate_calendar_spec("*-*-* 03:30:00"),
            "every day at 03:30"
        );
        assert_eq!(
            translate_calendar_spec("Mon *-*-* 04:00:00"),
            "on Mondays at 04:00"
        );
        assert_eq!(
            translate_calendar_spec("*-*-01 00:00:00"),
            "on day 1 of every month at 00:00"
        );
        assert_eq!(
            translate_calendar_spec("*-01-01 00:00:00"),
            "on January 1 at 00:00"
        );
        assert_eq!(
            translate_calendar_spec("Mon..Fri *-*-* 09:00:00"),
            "on weekdays (Monday through Friday) at 09:00"
        );
        assert_eq!(
            translate_calendar_spec("*-*-* *:0/15:00"),
            "every 15 minutes"
        );
        assert_eq!(
            translate_calendar_spec("*-*-~01 00:00:00"),
            "on the last day of every month at 00:00"
        );
        let fallback = translate_calendar_spec("2026-12-25 10:00:00");
        assert_eq!(fallback, "on December 25 2026 at 10:00");
        let odd = translate_calendar_spec("*-13-01 00:00:00");
        assert!(odd.contains("systemd calendar schedule"), "{}", odd);
    }

    #[test]
    fn timer_schedule_properties_translate() {
        let calendar = "{ OnCalendar=daily ; next_elapse=Tue 2026-12-08 00:00:00 UTC }";
        assert_eq!(
            translate_timer_schedule(calendar, "").as_deref(),
            Some("every day at 00:00")
        );
        let monotonic = "{ OnBootSec=15min ; next_elapse=n/a }";
        assert_eq!(
            translate_timer_schedule("", monotonic).as_deref(),
            Some("15 minutes after boot")
        );
        let repeating = "{ OnUnitActiveUSec=1h ; next_elapse=1h }";
        assert_eq!(
            translate_timer_schedule("", repeating).as_deref(),
            Some("every 1 hour (timed from when the job last started)")
        );
        assert_eq!(translate_timer_schedule("", ""), None);
        assert_eq!(
            systemd_duration_words("1h 30min").as_deref(),
            Some("1 hour 30 minutes")
        );
        assert_eq!(systemd_duration_words("2d").as_deref(), Some("2 days"));
        assert_eq!(
            systemd_duration_words("90").as_deref(),
            Some("1 minute 30 seconds")
        );
    }

    #[test]
    fn printed_timestamps_convert() {
        let mut unconverted = false;
        let unix = parse_realtime("Tue 2026-12-08 03:30:00 UTC", Some(0), &mut unconverted);
        assert_eq!(unix, sys::unix_from_civil(2026, 12, 8, 3, 30, 0));
        // A local zone converts through the offset.
        let unix = parse_realtime("Tue 2026-12-08 03:30:00 CET", Some(3600), &mut unconverted);
        assert_eq!(
            unix,
            sys::unix_from_civil(2026, 12, 8, 3, 30, 0).map(|u| u - 3600)
        );
        // Without an offset the local time stays unconverted.
        let unix = parse_realtime("Tue 2026-12-08 03:30:00 CET", None, &mut unconverted);
        assert_eq!(unix, None);
        assert!(unconverted);
        // Microsecond counts convert directly.
        assert_eq!(
            parse_realtime("1796601600000000", None, &mut unconverted),
            Some(1_796_601_600)
        );
        assert_eq!(parse_realtime("infinity", None, &mut unconverted), None);
        assert_eq!(parse_realtime("", None, &mut unconverted), None);
        // Monotonic counts convert through the boot time.
        assert_eq!(
            parse_monotonic("3600000000", Some(1_000_000), None, &mut unconverted),
            Some(1_003_600)
        );
        // systemd prints monotonic timestamps as a time
        // span since boot; that converts the same way.
        assert_eq!(
            parse_monotonic(
                "1h 40min 12.503845s",
                Some(1_000_000),
                None,
                &mut unconverted
            ),
            Some(1_000_000 + 6012)
        );
        assert_eq!(
            translate_timer_schedule(
                "",
                "{ OnUnitInactiveUSec=1min ; next_elapse=1h 40min 12.503845s }"
            )
            .as_deref(),
            Some("every 1 minute (timed from when the job last finished)")
        );
    }

    #[test]
    fn list_timers_rows_parse() {
        let s = "Tue 2026-12-08 03:30:00 UTC  2h Mon 2026-12-07 03:30:00 UTC 1d ago backup.timer backup.service\n- - - - idle.timer idle.service\n";
        let rows = parse_list_timers(s);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].unit, "backup.timer");
        assert_eq!(rows[0].triggers.as_deref(), Some("backup.service"));
        assert_eq!(rows[1].unit, "idle.timer");
    }

    #[test]
    fn atq_parses_count_and_earliest() {
        let text = "2\tWed Dec  9 10:00:00 2026 a mehdi\n1\tTue Dec  8 09:00:00 2026 a mehdi\n";
        let queue = parse_at_queue(text, Some(0));
        assert_eq!(queue.queued, 2);
        assert_eq!(
            queue.earliest_unix,
            sys::unix_from_civil(2026, 12, 8, 9, 0, 0)
        );
        let empty = parse_at_queue("", Some(0));
        assert_eq!(empty.queued, 0);
        assert_eq!(empty.earliest_unix, None);
    }

    #[test]
    fn utc_offset_parses() {
        assert_eq!(parse_utc_offset("+0330"), Some(12_600));
        assert_eq!(parse_utc_offset("-0500"), Some(-18_000));
        assert_eq!(parse_utc_offset("+0000"), Some(0));
        assert_eq!(parse_utc_offset("UTC"), None);
        assert_eq!(parse_utc_offset("+2460"), None);
    }

    fn timer_show(load: &str, active: &str, sub: &str, file_state: &str) -> String {
        format!(
            "LoadState={}\nActiveState={}\nSubState={}\nUnitFileState={}\nDescription=Daily backup\nTriggers=backup.service\nTimersCalendar={{ OnCalendar=*-*-* 03:30:00 ; next_elapse=Tue 2026-12-08 03:30:00 UTC }}\nTimersMonotonic=\nNextElapseUSecRealtime=Tue 2026-12-08 03:30:00 UTC\nNextElapseUSecMonotonic=\nLastTriggerUSec=Mon 2026-12-07 03:30:00 UTC\n",
            load, active, sub, file_state
        )
    }

    #[test]
    fn healthy_timer_inventories_quietly() {
        let list = "Tue 2026-12-08 03:30:00 UTC 2h Mon 2026-12-07 03:30:00 UTC 1d ago backup.timer backup.service\n";
        let show = timer_show("loaded", "active", "waiting", "enabled");
        let shows = [("backup.timer", Some(show.as_str()))];
        let loads = [("backup.service", Some("loaded"))];
        let mut input = empty_input();
        input.system_timers = TimerScopeInput {
            list: TimerListInput::Text(list),
            shows: &shows,
            trigger_loads: &loads,
        };
        let report = collect_from(input, &probes());
        assert_eq!(report.verdict, "All quiet");
        assert_eq!(report.timers.len(), 1);
        let timer = &report.timers[0];
        assert_eq!(timer.scope, ServiceScope::System);
        assert_eq!(timer.description.as_deref(), Some("Daily backup"));
        assert_eq!(timer.triggers.as_deref(), Some("backup.service"));
        assert!(timer.enabled);
        assert_eq!(timer.schedule_words.as_deref(), Some("every day at 03:30"));
        assert_eq!(
            timer.next_run_unix,
            sys::unix_from_civil(2026, 12, 8, 3, 30, 0)
        );
        assert_eq!(timer.next_run_at.as_deref(), Some("2026-12-08T03:30:00Z"));
        assert!(report.attention.is_empty());
        assert_eq!(report.summary.timers_waiting, 1);
    }

    #[test]
    fn broken_timers_raise_attention() {
        let list = "Tue 2026-12-08 03:30:00 UTC 2h - - backup.timer backup.service\n- - - - idle.timer idle.service\nTue 2026-12-08 04:00:00 UTC 3h - - gone.timer gone.service\n";
        let healthy = timer_show("loaded", "active", "waiting", "enabled");
        let idle = timer_show("loaded", "inactive", "dead", "enabled")
            .replace("backup.service", "idle.service");
        let gone = timer_show("loaded", "active", "waiting", "enabled")
            .replace("backup.service", "gone.service");
        let shows = [
            ("backup.timer", Some(healthy.as_str())),
            ("idle.timer", Some(idle.as_str())),
            ("gone.timer", Some(gone.as_str())),
        ];
        let loads = [
            ("backup.service", Some("loaded")),
            ("idle.service", Some("loaded")),
            ("gone.service", Some("not-found")),
        ];
        let mut input = empty_input();
        input.system_timers = TimerScopeInput {
            list: TimerListInput::Text(list),
            shows: &shows,
            trigger_loads: &loads,
        };
        let report = collect_from(input, &probes());
        assert_eq!(report.verdict, "Worth a look");
        assert_eq!(report.attention.len(), 2);
        // Timer order: soonest next run first (backup, gone),
        // then no-next-run timers (idle).
        assert_eq!(report.timers[0].unit, "backup.timer");
        assert_eq!(report.timers[2].unit, "idle.timer");
        let kinds: Vec<AttentionKind> = report.attention.iter().map(|a| a.kind).collect();
        assert!(kinds.contains(&AttentionKind::TimerEnabledNotRunning));
        assert!(kinds.contains(&AttentionKind::TimerMissingTarget));
        assert!(report
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Look && n.text.contains("idle.timer")));
    }

    #[test]
    fn deliberate_timer_states_stay_quiet() {
        let list = "- - - - off.timer off.service\n- - - - masked.timer masked.service\n- - - - done.timer done.service\n";
        let off = timer_show("loaded", "inactive", "dead", "disabled")
            .replace("backup.service", "off.service");
        let masked = timer_show("masked", "inactive", "dead", "masked")
            .replace("backup.service", "masked.service");
        let done = timer_show("loaded", "inactive", "elapsed", "enabled")
            .replace("backup.service", "done.service");
        let shows = [
            ("off.timer", Some(off.as_str())),
            ("masked.timer", Some(masked.as_str())),
            ("done.timer", Some(done.as_str())),
        ];
        let loads = [
            ("off.service", Some("loaded")),
            ("masked.service", Some("loaded")),
            ("done.service", Some("loaded")),
        ];
        let mut input = empty_input();
        input.system_timers = TimerScopeInput {
            list: TimerListInput::Text(list),
            shows: &shows,
            trigger_loads: &loads,
        };
        let report = collect_from(input, &probes());
        assert_eq!(report.timers.len(), 3);
        assert!(report.attention.is_empty());
        assert_eq!(report.verdict, "All quiet");
    }

    #[test]
    fn broken_unit_file_raises_attention() {
        let list = "- - - - bad.timer bad.service\n";
        let bad = timer_show("bad-setting", "inactive", "dead", "enabled")
            .replace("backup.service", "bad.service");
        let shows = [("bad.timer", Some(bad.as_str()))];
        let loads = [("bad.service", Some("loaded"))];
        let mut input = empty_input();
        input.system_timers = TimerScopeInput {
            list: TimerListInput::Text(list),
            shows: &shows,
            trigger_loads: &loads,
        };
        let report = collect_from(input, &probes());
        assert_eq!(report.attention.len(), 1);
        assert_eq!(report.attention[0].kind, AttentionKind::TimerBrokenUnitFile);
        assert!(report.attention[0].text.contains("refused to load"));
    }

    #[test]
    fn full_sandbox_scenario() {
        // The end-to-end fixture: a healthy timer, an
        // enabled-but-stopped timer, a timer with a missing
        // target, cron lines of several shapes, one invalid
        // line, one missing program, a run-parts script, an
        // anacron entry, and an at job.
        let list = "Tue 2026-12-08 03:30:00 UTC 2h Mon 2026-12-07 03:30:00 UTC 1d ago backup.timer backup.service\n- - - - idle.timer idle.service\nTue 2026-12-08 04:00:00 UTC 3h - - gone.timer gone.service\n";
        let healthy = timer_show("loaded", "active", "waiting", "enabled");
        let idle = timer_show("loaded", "inactive", "dead", "enabled")
            .replace("backup.service", "idle.service");
        let gone = timer_show("loaded", "active", "waiting", "enabled")
            .replace("backup.service", "gone.service");
        let shows = [
            ("backup.timer", Some(healthy.as_str())),
            ("idle.timer", Some(idle.as_str())),
            ("gone.timer", Some(gone.as_str())),
        ];
        let loads = [
            ("backup.service", Some("loaded")),
            ("idle.service", Some("loaded")),
            ("gone.service", Some("not-found")),
        ];
        let crontab = "30 3 * * * root /usr/bin/backup --full\n*/15 * * * * root /usr/bin/certbot renew\n0 4 * * 1 root /usr/local/bin/report weekly\n@reboot root /bin/true\n99 3 * * * root /usr/bin/backup\n0 5 * * * root /usr/local/bin/gone --now\n";
        let daily_files = [
            RunPartsFile {
                name: "logrotate",
                regular: true,
                executable: true,
            },
            RunPartsFile {
                name: "notes.txt",
                regular: true,
                executable: false,
            },
        ];
        let run_parts = [(RunPeriod::Daily, RunPartsInput::Files(&daily_files))];
        let mut input = empty_input();
        input.system_timers = TimerScopeInput {
            list: TimerListInput::Text(list),
            shows: &shows,
            trigger_loads: &loads,
        };
        input.system_crontab = SourceText::Text(crontab);
        input.run_parts = &run_parts;
        input.anacrontab =
            SourceText::Text("1 5 cron.daily /usr/sbin/logrotate /etc/logrotate.conf\n");
        input.at = AtInput::Output("1\tTue Dec  8 09:00:00 2026 a mehdi\n");
        let report = collect_from(input, &probes());

        assert_eq!(report.verdict, "Worth a look");
        assert_eq!(report.summary.timers, 3);
        assert_eq!(report.summary.cron_entries, 6); // 5 valid lines + 1 run-parts
        assert_eq!(report.summary.problems, 1);
        assert_eq!(report.summary.anacron_entries, 1);
        assert_eq!(report.summary.skipped_files, 1); // notes.txt
        assert_eq!(report.at_queue.as_ref().map(|q| q.queued), Some(1));

        let words: Vec<&str> = report
            .cron
            .iter()
            .map(|c| c.schedule_words.as_str())
            .collect();
        assert!(words.contains(&"every day at 03:30"));
        assert!(words.contains(&"every 15 minutes"));
        assert!(words.contains(&"on Mondays at 04:00"));
        assert!(words.contains(&"at boot"));
        assert!(words.iter().any(|w| w.contains("daily run-parts sweep")));

        let kinds: Vec<AttentionKind> = report.attention.iter().map(|a| a.kind).collect();
        assert_eq!(
            kinds,
            vec![
                AttentionKind::TimerMissingTarget,
                AttentionKind::TimerEnabledNotRunning,
                AttentionKind::CronLineSkipped,
                AttentionKind::MissingProgram,
            ]
        );
        assert_eq!(report.problems[0].line, 5);
        assert_eq!(report.attention[3].subject, "/usr/local/bin/gone");
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("Next scheduled job: backup.timer")));
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("Cron next-run times are not computed")));
    }

    #[test]
    fn no_systemd_still_reports_cron() {
        let mut input = empty_input();
        input.system_timers = TimerScopeInput {
            list: TimerListInput::Unavailable("systemctl is not available on this system"),
            shows: &[],
            trigger_loads: &[],
        };
        input.user_timers = TimerScopeInput {
            list: TimerListInput::Unavailable("systemctl is not available on this system"),
            shows: &[],
            trigger_loads: &[],
        };
        input.system_crontab = SourceText::Text("30 3 * * * root /usr/bin/backup\n");
        let report = collect_from(input, &probes());
        assert_eq!(report.verdict, "All quiet");
        assert_eq!(report.cron.len(), 1);
        assert!(report
            .unavailable
            .iter()
            .any(|u| u.contains("systemd timers (system)")));
        assert!(report.unavailable.iter().any(|u| u.contains("at queue")));
    }

    #[test]
    fn nothing_readable_says_no_schedule_data() {
        let mut input = empty_input();
        input.system_timers = TimerScopeInput {
            list: TimerListInput::Unavailable("systemctl is not available"),
            shows: &[],
            trigger_loads: &[],
        };
        input.user_timers = TimerScopeInput {
            list: TimerListInput::Unavailable("systemctl is not available"),
            shows: &[],
            trigger_loads: &[],
        };
        input.system_crontab = SourceText::Unreadable("the file could not be read");
        input.cron_d = CronDirInput::Unreadable("the folder could not be read");
        input.user_crontab = UserCrontabInput::Unavailable("crontab is not installed");
        input.anacrontab = SourceText::Unreadable("the file could not be read");
        let report = collect_from(input, &probes());
        assert_eq!(report.verdict, "No schedule data");
        assert!(report.unavailable.len() >= 5);
    }

    #[test]
    fn cron_cap_counts_hidden_entries() {
        let mut text = String::new();
        for i in 0..(MAX_CRON_ENTRIES + 5) {
            text.push_str(&format!("{} 3 * * * root /usr/bin/backup\n", i % 60));
        }
        let mut input = empty_input();
        input.system_crontab = SourceText::Text(&text);
        let report = collect_from(input, &probes());
        assert_eq!(report.cron.len(), MAX_CRON_ENTRIES);
        assert_eq!(report.hidden_cron, 5);
        assert_eq!(report.summary.cron_entries, MAX_CRON_ENTRIES + 5);
    }

    #[test]
    fn timer_cap_counts_hidden_timers() {
        let mut list = String::new();
        for i in 0..(MAX_TIMERS_PER_SCOPE + 3) {
            list.push_str(&format!("- - - - t{}.timer t{}.service\n", i, i));
        }
        let mut input = empty_input();
        input.system_timers = TimerScopeInput {
            list: TimerListInput::Text(&list),
            shows: &[],
            trigger_loads: &[],
        };
        let report = collect_from(input, &probes());
        assert_eq!(report.timers.len(), MAX_TIMERS_PER_SCOPE);
        assert_eq!(report.hidden_timers, 3);
        assert_eq!(report.summary.timers, MAX_TIMERS_PER_SCOPE + 3);
        // Undetailed timers are named in unavailable.
        assert!(report
            .unavailable
            .iter()
            .any(|u| u.contains("could not be detailed")));
    }

    #[test]
    fn dead_jobs_cover_every_source_and_stay_quiet_elsewhere() {
        let mut input = empty_input();
        input.system_crontab = SourceText::Text(
            "99 3 * * * root /usr/bin/backup\n0 5 * * * root /usr/local/bin/gone --now\n0 6 * * * root backup --full\n",
        );
        input.user_crontab = UserCrontabInput::Text("0 4 * * * /gone/user-job\n");
        input.anacrontab = SourceText::Text("1 5 job.one /gone/anacron-job\n");
        let daily_files = [RunPartsFile {
            name: "logrotate",
            regular: true,
            executable: true,
        }];
        let run_parts = [(RunPeriod::Daily, RunPartsInput::Files(&daily_files))];
        input.run_parts = &run_parts;
        let report = collect_from(input, &probes());

        // The bare program name and the run-parts script
        // produce nothing; the four dead jobs sort by
        // source rank, then path, then line.
        assert_eq!(report.dead_jobs.len(), 4);
        assert_eq!(report.hidden_dead_jobs, 0);
        assert_eq!(report.summary.dead_jobs, 4);

        let skipped = &report.dead_jobs[0];
        assert_eq!(skipped.kind, DeadJobKind::SkippedLine);
        assert_eq!(skipped.source, CronSource::SystemCrontab);
        assert_eq!(skipped.source_path, "/etc/crontab");
        assert_eq!(skipped.line, 1);
        assert_eq!(skipped.user, None);
        assert_eq!(skipped.schedule_words, None);
        assert_eq!(skipped.program, None);
        assert!(skipped
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("minute value 99")));

        let system = &report.dead_jobs[1];
        assert_eq!(system.kind, DeadJobKind::MissingProgram);
        assert_eq!(system.source, CronSource::SystemCrontab);
        assert_eq!(system.line, 2);
        assert_eq!(system.user.as_deref(), Some("root"));
        assert_eq!(system.schedule_words.as_deref(), Some("every day at 05:00"));
        assert_eq!(system.text, "/usr/local/bin/gone --now");
        assert_eq!(system.program.as_deref(), Some("/usr/local/bin/gone"));
        assert_eq!(system.reason, None);

        let user = &report.dead_jobs[2];
        assert_eq!(user.kind, DeadJobKind::MissingProgram);
        assert_eq!(user.source, CronSource::UserCrontab);
        assert_eq!(user.source_path, "crontab -l");
        assert_eq!(user.line, 1);
        assert_eq!(user.user.as_deref(), Some("mehdi"));
        assert_eq!(user.program.as_deref(), Some("/gone/user-job"));

        let anacron = &report.dead_jobs[3];
        assert_eq!(anacron.kind, DeadJobKind::MissingProgram);
        assert_eq!(anacron.source, CronSource::Anacron);
        assert_eq!(anacron.source_path, "/etc/anacrontab");
        assert_eq!(anacron.line, 1);
        assert_eq!(anacron.schedule_words.as_deref(), Some("every day"));
        assert_eq!(anacron.program.as_deref(), Some("/gone/anacron-job"));
        assert_eq!(anacron.reason, None);
    }

    #[test]
    fn dead_jobs_cap_counts_hidden_entries() {
        let mut text = String::new();
        for _ in 0..(MAX_DEAD_JOBS + 5) {
            text.push_str("99 3 * * * root /usr/bin/backup\n");
        }
        let mut input = empty_input();
        input.system_crontab = SourceText::Text(&text);
        let report = collect_from(input, &probes());
        assert_eq!(report.dead_jobs.len(), MAX_DEAD_JOBS);
        assert_eq!(report.hidden_dead_jobs, 5);
        assert_eq!(report.summary.dead_jobs, MAX_DEAD_JOBS + 5);
    }

    #[test]
    fn display_text_is_sanitized() {
        let text = "30 3 * * * root /usr/bin/backup \u{1b}[31mred\n";
        let (jobs, _) =
            parse_cron_text(text, CronSource::SystemCrontab, "/etc/crontab", true, None);
        assert_eq!(jobs.len(), 1);
        assert!(!jobs[0].command.contains('\u{1b}'));
    }
}
