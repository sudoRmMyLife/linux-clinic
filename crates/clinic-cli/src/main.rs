//! Linux Clinic CLI: `clinic`: take your penguin to the vet.
//!
//! A Linux doctor that diagnoses your system (disk, boot, services,
//! hygiene), explains every problem in plain language, and fixes it safely:
//! dry-run first, deletions to trash, everything undoable.

mod card;
mod report;
mod tools;

use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{bail, Result};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{generate, Shell};

use clinic_core::{
    collect_boot, collect_bundle, collect_env, collect_hardware, collect_history, collect_jobs,
    collect_logs, collect_net, collect_packages, collect_services, collect_space, collect_startup,
    collect_users, collect_vitals, run_checks, BootOptions, BundleOptions, CheckContext, Config,
    EnvOptions, Executor, HistoryOptions, JobsOptions, LogOptions, NetOptions, PackagesOptions,
    Report, Safety, ServicesOptions, SnapshotStore, SpaceOptions, StartupOptions, VitalsOptions,
};

#[derive(Parser)]
#[command(
    name = "clinic",
    version,
    about = "Linux Clinic: take your penguin to the vet. A Linux doctor that diagnoses your system and fixes it safely.",
    long_about = "Linux Clinic examines a Linux system the way a doctor examines a patient. It runs read-only checks over disk space, boot time, services, junk, hygiene, and package freshness, scores the system from 0 to 100, and explains every deducted point in plain language.\n\nFindings that can be repaired safely carry a fix. A fix is always previewed first with the exact commands it will run, deletions go to the trash instead of the void, and every applied fix is recorded so `clinic undo` can reverse it. Steps that cannot be undone say so before they run and ask first.\n\nRun without a command on a terminal to open the interactive interface. When output is piped, the text report prints instead. The clinic makes no network calls and collects no telemetry. A full manual page ships with the native packages (man clinic) and lives in docs/clinic.1 in the source repository."
)]
struct Cli {
    /// Use this config file instead of the default locations
    /// (~/.config/linux-clinic/config.toml, with the legacy
    /// ~/.config/clinic/config.toml layered under it)
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a checkup and print the report (no changes made)
    Check {
        /// Print the report as JSON (for scripts and CI)
        #[arg(long, conflicts_with = "flex")]
        json: bool,
        /// Print a one-line score summary to share
        #[arg(long)]
        flex: bool,
        /// Use demo data instead of scanning this machine (changes nothing)
        #[arg(long)]
        demo: bool,
    },
    /// Apply a fix: `clinic fix <id>` or `clinic fix --all-safe`
    Fix {
        /// Finding id from `clinic check` output
        id: Option<String>,
        /// Apply every fix marked safe
        #[arg(long, conflicts_with = "id")]
        all_safe: bool,
        /// Skip confirmation prompts (previews are still printed)
        #[arg(long)]
        yes: bool,
        /// Print the exact commands and change nothing
        #[arg(long)]
        dry_run: bool,
    },
    /// Undo the last applied fix
    Undo,
    /// Share your score: SVG card file, a README badge with --badge,
    /// or a text card with --term
    Card {
        /// Print a compact text card for terminals and chat instead of
        /// writing an SVG file (color on a TTY, plain when piped)
        #[arg(long, conflicts_with = "badge")]
        term: bool,
        /// Write a small SVG badge for a README or dotfiles repo
        /// (score and mood, colored by mood; rerun to refresh it)
        #[arg(long)]
        badge: bool,
        /// Output file (default: clinic-card.svg, clinic-badge.svg
        /// with --badge, or stdout with --term)
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Use demo data instead of scanning this machine (changes nothing)
        #[arg(long)]
        demo: bool,
    },
    /// Run the TUI with demo data (nothing on disk changes)
    Demo,
    /// Show how the machine is doing right now: processor, memory, load,
    /// temperatures, and top processes, explained in plain language
    Vitals {
        /// Print the report as JSON (for scripts and CI)
        #[arg(long)]
        json: bool,
        /// How many processes to list in each top list
        #[arg(long, default_value_t = 8)]
        top: usize,
        /// Milliseconds between the two CPU samples
        #[arg(long, default_value_t = 250)]
        sample_ms: u64,
    },
    /// Digest recent system errors from the journal (or log files),
    /// grouped so repeats count once, each with a hint
    Logs {
        /// Print the digest as JSON (for scripts and CI)
        #[arg(long)]
        json: bool,
        /// Time window for journalctl, for example "24 hours ago" or "yesterday"
        #[arg(long, default_value = "24 hours ago")]
        since: String,
        /// Maximum journal entries to scan
        #[arg(long, default_value_t = 2000)]
        lines: usize,
        /// Maximum error groups to show
        #[arg(long, default_value_t = 12)]
        limit: usize,
        /// Only this unit (for example sshd.service)
        #[arg(long)]
        unit: Option<String>,
    },
    /// List listening ports and active connections, explained by process
    /// with an expected or worth-a-look read. Sends no network traffic
    Net {
        /// Print the report as JSON (for scripts and CI)
        #[arg(long)]
        json: bool,
        /// Maximum active connections to list
        #[arg(long, default_value_t = 25)]
        limit: usize,
        /// Also list transitional connection states (TIME_WAIT and friends)
        #[arg(long)]
        all: bool,
    },
    /// Show where the disk space went: biggest folders and files,
    /// grouped and explained. Read-only; changes nothing
    Space {
        /// Folder to scan (default: your home folder)
        path: Option<PathBuf>,
        /// Print the report as JSON (for scripts and CI)
        #[arg(long)]
        json: bool,
        /// How many entries to list in each list
        #[arg(long, default_value_t = 15)]
        top: usize,
        /// Also scan mounted filesystems inside the folder
        #[arg(long)]
        cross_filesystems: bool,
    },
    /// Explain this boot: how long it took, where the time went,
    /// the slowest units, and whether it finished cleanly. Read-only
    Boot {
        /// Print the report as JSON (for scripts and CI)
        #[arg(long)]
        json: bool,
        /// How many slowest units to list
        #[arg(long, default_value_t = 10)]
        top: usize,
    },
    /// Explain what is running: every service in plain language,
    /// what starts at boot, and what failed. Read-only
    Services {
        /// Print the report as JSON (for scripts and CI)
        #[arg(long)]
        json: bool,
        /// How many running services to list
        #[arg(long, default_value_t = 15)]
        top: usize,
    },
    /// Explain what is installed: package count and sizes, the
    /// biggest packages, orphans, pending updates, and whether
    /// package sources still verify signatures. Read-only
    Packages {
        /// Print the report as JSON (for scripts and CI)
        #[arg(long)]
        json: bool,
        /// How many of the biggest packages to list
        #[arg(long, default_value_t = 15)]
        top: usize,
    },
    /// Explain who can log in: accounts, administrator rights,
    /// password status, and last logins. Read-only
    Users {
        /// Print the report as JSON (for scripts and CI)
        #[arg(long)]
        json: bool,
    },
    /// Explain what this machine is made of and how its
    /// parts are holding up: system model, processor,
    /// memory, storage, graphics, drive wear, battery
    /// health, temperatures, and memory errors. Read-only
    Hardware {
        /// Print the report as JSON (for scripts and CI)
        #[arg(long)]
        json: bool,
    },
    /// Show how this machine's health has moved across
    /// recorded checkups: score trend, areas that moved,
    /// and home growth. Read-only
    History {
        /// Print the report as JSON (for scripts and CI)
        #[arg(long, conflicts_with = "flex")]
        json: bool,
        /// Print a one-line trend summary to share
        #[arg(long)]
        flex: bool,
        /// How many home-folder movers to list
        #[arg(long, default_value_t = 8)]
        top: usize,
    },
    /// Explain what runs on a schedule: systemd timers,
    /// cron entries, anacron jobs, and the at queue, each
    /// schedule in plain words. Read-only
    #[command(
        long_about = "Explain what runs on a schedule: systemd timers in the system and user scopes, cron entries from the system table, /etc/cron.d, your crontab, and the run-parts folders, anacron entries, and the one-off at queue. Each schedule is translated into plain words (\"every day at 03:30\", \"on Mondays at 04:00\"), systemd timers carry their exact next and last runs, and the read names the jobs worth a look: a timer enabled but not running, a timer whose unit file systemd refused to load, a timer firing a service that is missing or masked, a cron line cron will skip, and a scheduled command whose program does not exist.\n\nCron next-run times are not computed: cron runs on local time, so cron schedules are translated instead. Other users' crontabs need administrator access and are not read. The fixable timer findings and their fixes stay with `clinic check`; this command only reads and explains."
    )]
    Jobs {
        /// Print the report as JSON (for scripts and CI)
        #[arg(long)]
        json: bool,
    },
    /// Explain your shell and search path: PATH folders in
    /// order, shadowed commands, startup files, and the
    /// standard environment variables. Read-only
    #[command(
        long_about = "Explain your shell and search path: the PATH folders in search order with the risky entries named (an empty or relative entry searches the current folder; a folder writable by everyone lets anyone plant a command), commands found in more than one folder where the first copy wins, your shell against the login shell in the account record, the startup files your shell reads, the XDG folders, and the umask new files start with.\n\nOnly a fixed list of standard variables is shown, by name: the full environment is never dumped, because environments routinely carry tokens. Startup file contents are never read, only their sizes, and no shell code is ever run. The report judges the environment the clinic was started from, which is your shell's environment in a terminal; sudo and cron use their own. The scored PATH findings and their fix stay with `clinic check`; this command only reads and explains."
    )]
    Env {
        /// Print the report as JSON (for scripts and CI)
        #[arg(long)]
        json: bool,
        /// How many shadowed commands to list
        #[arg(long, default_value_t = 15)]
        top: usize,
    },
    /// Explain what starts when you log in: autostart
    /// entries, what each one runs, and the entries whose
    /// program is gone. Read-only
    #[command(
        long_about = "Explain what starts when you log in: the autostart entries in your own autostart folder and the system ones, what each entry runs, and what actually happens at login. Your folder wins file by file over the system folders, a copy marked Hidden=true is how desktops record switching an entry off, entries limited to another desktop do not start here, and an entry whose program no longer exists starts nothing, silently, at every login; those dead entries are named.\n\nThe report only reads the entry files: it never runs the programs they name and changes nothing. Switching an entry off stays a desktop settings choice, and the report explains how that choice is recorded. Systemd user services also start at login and are listed by `clinic services`; work on a schedule is `clinic jobs`."
    )]
    Startup {
        /// Print the report as JSON (for scripts and CI)
        #[arg(long)]
        json: bool,
    },
    /// Assemble a support bundle: one paste-ready report
    /// with the health score, machine, boot, services,
    /// packages, accounts, scheduled jobs, recent errors,
    /// and trend, with private details left out. Read-only
    #[command(
        long_about = "Assemble a support bundle: one paste-ready Markdown report for a forum post, an issue, or a chat with whoever is helping you. It carries the health score with its reasons and top findings, the machine and its kernel, how the machine is doing right now, the last boot, the services with any failures named, the packages with updates waiting, the accounts as counts only, the scheduled jobs worth a look, the recent error groups, and the score trend across recorded checkups.\n\nPrivate details stay out by construction: no account names or full names, no process command lines, no log message text, no network addresses, and no hardware serial numbers (the clinic never reads them). Home paths are shortened to ~ and personal user names in the remaining text are replaced, because finding titles can name files. Review the bundle before posting; the privacy section lists exactly what is left out.\n\nThe bundle runs a fresh checkup but records no snapshot, like the card and flex runs, so the trend comes from checkups recorded earlier. With --out the bundle writes to a file instead of standard output. Read-only: nothing on the system changes."
    )]
    Bundle {
        /// Print the bundle as JSON (for scripts and CI)
        #[arg(long)]
        json: bool,
        /// Write the bundle to this file instead of printing it
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// How many top findings to list
        #[arg(long, default_value_t = 8)]
        top: usize,
    },
    /// Show the effective configuration, or create a starter config file
    Config {
        /// Write a starter config file with every option explained
        /// (refuses to overwrite an existing file)
        #[arg(long)]
        init: bool,
    },
    /// Print a shell completion script for bash, zsh, or fish
    Completions {
        /// Shell to generate the completion script for
        shell: CompletionShell,
    },
}

/// Shells with a completion script. The native packages install
/// these scripts; `clinic completions <shell>` prints the same
/// bytes for everyone else.
#[derive(Clone, Copy, ValueEnum)]
enum CompletionShell {
    Bash,
    Zsh,
    Fish,
}

impl From<CompletionShell> for Shell {
    fn from(shell: CompletionShell) -> Self {
        match shell {
            CompletionShell::Bash => Shell::Bash,
            CompletionShell::Zsh => Shell::Zsh,
            CompletionShell::Fish => Shell::Fish,
        }
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("clinic: {}", e);
        std::process::exit(1);
    }
}

/// Write to stdout without panicking on a closed pipe: `clinic check |
/// head` should end quietly, not with a panic message.
fn emit(text: &str) {
    use std::io::Write;
    let _ = std::io::stdout().write_all(text.as_bytes());
}

fn emitln(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stdout(), "{}", text);
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let config_path = cli.config.as_deref();
    match cli.command {
        None => {
            require_home()?;
            if std::io::stdout().is_terminal()
                && std::io::stdin().is_terminal()
                && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(false)
            {
                let config = load_config(config_path)?;
                let report = checkup(&config, true);
                let executor = Executor::system_with_config(&config);
                let app = clinic_tui::app::App::new_real(report, executor, config);
                let mut runner = |name: &str| run_tool_by_name(name, config_path);
                clinic_tui::run(app, &mut runner)
            } else {
                // Piped output: fall back to the text report.
                let config = load_config(config_path)?;
                let report = checkup(&config, true);
                emit(&report::render_text(&report));
                Ok(())
            }
        }
        Some(Commands::Check { json, flex, demo }) => {
            if !demo {
                require_home()?;
            }
            cmd_check(config_path, json, flex, demo)
        }
        Some(Commands::Fix {
            id,
            all_safe,
            yes,
            dry_run,
        }) => {
            require_home()?;
            cmd_fix(config_path, id, all_safe, yes, dry_run)
        }
        Some(Commands::Undo) => {
            require_home()?;
            cmd_undo(config_path)
        }
        Some(Commands::Card {
            term,
            badge,
            out,
            demo,
        }) => {
            if !demo {
                require_home()?;
            }
            cmd_card(config_path, term, badge, out, demo)
        }
        Some(Commands::Demo) => {
            if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
                bail!("the demo is interactive and needs a terminal. For a text report run `clinic check`, or `clinic check --demo` for sample data.");
            }
            // The demo never runs tools (the interface says
            // so and queues nothing), so this runner is
            // unreachable; it exists to satisfy the run API.
            let mut runner = |_name: &str| Ok(());
            clinic_tui::run(clinic_tui::app::App::new_demo(), &mut runner)
        }
        Some(Commands::Vitals {
            json,
            top,
            sample_ms,
        }) => cmd_vitals(json, top, sample_ms),
        Some(Commands::Logs {
            json,
            since,
            lines,
            limit,
            unit,
        }) => cmd_logs(json, since, lines, limit, unit),
        Some(Commands::Net { json, limit, all }) => cmd_net(json, limit, all),
        Some(Commands::Space {
            path,
            json,
            top,
            cross_filesystems,
        }) => cmd_space(path, json, top, cross_filesystems),
        Some(Commands::Boot { json, top }) => cmd_boot(json, top),
        Some(Commands::Services { json, top }) => cmd_services(json, top),
        Some(Commands::Packages { json, top }) => cmd_packages(json, top),
        Some(Commands::Users { json }) => cmd_users(json),
        Some(Commands::Hardware { json }) => cmd_hardware(json),
        Some(Commands::History { json, flex, top }) => cmd_history(json, flex, top),
        Some(Commands::Jobs { json }) => cmd_jobs(json),
        Some(Commands::Env { json, top }) => cmd_env(json, top),
        Some(Commands::Startup { json }) => cmd_startup(json),
        Some(Commands::Bundle { json, out, top }) => {
            require_home()?;
            cmd_bundle(config_path, json, out, top)
        }
        Some(Commands::Config { init }) => cmd_config(config_path, init),
        Some(Commands::Completions { shell }) => cmd_completions(shell),
    }
}

/// Run one read-only tool by name with the same defaults
/// as its subcommand. This is the interface tools
/// browser's runner: the TUI catalog names must all land
/// here, and a test pins the two lists together.
fn run_tool_by_name(name: &str, config_path: Option<&std::path::Path>) -> Result<()> {
    match name {
        "vitals" => cmd_vitals(false, 8, 250),
        "logs" => cmd_logs(false, "24 hours ago".to_string(), 2000, 12, None),
        "net" => cmd_net(false, 25, false),
        "space" => cmd_space(None, false, 15, false),
        "boot" => cmd_boot(false, 10),
        "services" => cmd_services(false, 15),
        "packages" => cmd_packages(false, 15),
        "users" => cmd_users(false),
        "hardware" => cmd_hardware(false),
        "history" => cmd_history(false, false, 8),
        "jobs" => cmd_jobs(false),
        "env" => cmd_env(false, 15),
        "startup" => cmd_startup(false),
        "bundle" => cmd_bundle(config_path, false, None, 8),
        other => bail!("unknown tool: {}", other),
    }
}

/// Print the completion script for one shell. The script is
/// generated from the same command definition the parser uses, so
/// it cannot drift from the real flags. The copies under
/// completions/ in the source repository carry the same bytes for
/// the native packages, and a test fails when they differ.
fn cmd_completions(shell: CompletionShell) -> Result<()> {
    emit(&render_completions(shell));
    Ok(())
}

fn render_completions(shell: CompletionShell) -> String {
    let mut cmd = Cli::command();
    let mut buf = Vec::new();
    generate(Shell::from(shell), &mut cmd, "clinic", &mut buf);
    match String::from_utf8(buf) {
        Ok(text) => text,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

/// Checkups scan the home folder, so they need one that can be
/// trusted. Without a safe home the clinic refuses instead of
/// scanning the filesystem root or the current directory.
fn require_home() -> Result<()> {
    if clinic_core::sys::home_dir_checked().is_none() {
        bail!(
            "no safe home directory found (HOME is unset, relative, or \"/\", and no passwd entry matches). Set HOME to your home folder and try again."
        );
    }
    Ok(())
}

/// Load configuration. Without `--config`, problems in the default
/// files are warnings (the layers that parsed still apply). With an
/// explicit `--config`, a missing or malformed file is an error,
/// because the user named that file.
fn load_config(path: Option<&std::path::Path>) -> Result<Config> {
    match path {
        Some(p) => Config::load_file(p).map_err(|e| anyhow::anyhow!(e)),
        None => match Config::load() {
            Ok(c) => {
                for w in &c.load_warnings {
                    eprintln!("clinic: warning: {}", w);
                }
                Ok(c)
            }
            Err(e) => {
                eprintln!("clinic: warning: {} (using defaults)", e);
                Ok(Config::default())
            }
        },
    }
}

fn cmd_vitals(json: bool, top: usize, sample_ms: u64) -> Result<()> {
    let report = collect_vitals(&VitalsOptions { top, sample_ms });
    if json {
        emitln(&serde_json::to_string_pretty(&report)?);
    } else {
        emit(&tools::render_vitals(&report));
    }
    Ok(())
}

fn cmd_logs(
    json: bool,
    since: String,
    lines: usize,
    limit: usize,
    unit: Option<String>,
) -> Result<()> {
    let digest = collect_logs(&LogOptions {
        since,
        lines,
        limit,
        unit,
    });
    if json {
        emitln(&serde_json::to_string_pretty(&digest)?);
    } else {
        emit(&tools::render_logs(&digest));
    }
    Ok(())
}

fn cmd_net(json: bool, limit: usize, all: bool) -> Result<()> {
    let report = collect_net(&NetOptions { limit, all });
    if json {
        emitln(&serde_json::to_string_pretty(&report)?);
    } else {
        emit(&tools::render_net(&report));
    }
    Ok(())
}

fn cmd_space(path: Option<PathBuf>, json: bool, top: usize, cross_filesystems: bool) -> Result<()> {
    let root = match path {
        Some(p) => p,
        None => match clinic_core::sys::home_dir_checked() {
            Some(home) => home,
            None => bail!(
                "no safe home directory found to scan. Name a folder instead: clinic space <folder>."
            ),
        },
    };
    if std::fs::symlink_metadata(&root).is_err() {
        bail!(
            "cannot scan {}: the path does not exist or cannot be read. Check the spelling and try again.",
            root.display()
        );
    }
    let report = collect_space(
        &root,
        &SpaceOptions {
            top,
            cross_filesystems,
        },
    );
    if json {
        emitln(&serde_json::to_string_pretty(&report)?);
    } else {
        emit(&tools::render_space(&report));
    }
    Ok(())
}

fn cmd_boot(json: bool, top: usize) -> Result<()> {
    let report = collect_boot(&BootOptions { top });
    if json {
        emitln(&serde_json::to_string_pretty(&report)?);
    } else {
        emit(&tools::render_boot(&report));
    }
    Ok(())
}

fn cmd_services(json: bool, top: usize) -> Result<()> {
    let report = collect_services(&ServicesOptions { top });
    if json {
        emitln(&serde_json::to_string_pretty(&report)?);
    } else {
        emit(&tools::render_services(&report));
    }
    Ok(())
}

fn cmd_packages(json: bool, top: usize) -> Result<()> {
    let report = collect_packages(&PackagesOptions { top });
    if json {
        emitln(&serde_json::to_string_pretty(&report)?);
    } else {
        emit(&tools::render_packages(&report));
    }
    Ok(())
}

fn cmd_users(json: bool) -> Result<()> {
    let report = collect_users();
    if json {
        emitln(&serde_json::to_string_pretty(&report)?);
    } else {
        emit(&tools::render_users(&report));
    }
    Ok(())
}

fn cmd_hardware(json: bool) -> Result<()> {
    let report = collect_hardware();
    if json {
        emitln(&serde_json::to_string_pretty(&report)?);
    } else {
        emit(&tools::render_hardware(&report));
    }
    Ok(())
}

fn cmd_history(json: bool, flex: bool, top: usize) -> Result<()> {
    let report = collect_history(&HistoryOptions { top });
    if json {
        emitln(&serde_json::to_string_pretty(&report)?);
    } else if flex {
        emitln(&card::render_history_flex(&report));
    } else {
        emit(&tools::render_history(&report));
    }
    Ok(())
}

fn cmd_jobs(json: bool) -> Result<()> {
    let report = collect_jobs(&JobsOptions);
    if json {
        emitln(&serde_json::to_string_pretty(&report)?);
    } else {
        emit(&tools::render_jobs(&report));
    }
    Ok(())
}

fn cmd_env(json: bool, top: usize) -> Result<()> {
    let report = collect_env(&EnvOptions { top });
    if json {
        emitln(&serde_json::to_string_pretty(&report)?);
    } else {
        emit(&tools::render_env(&report));
    }
    Ok(())
}

fn cmd_startup(json: bool) -> Result<()> {
    let report = collect_startup(&StartupOptions);
    if json {
        emitln(&serde_json::to_string_pretty(&report)?);
    } else {
        emit(&tools::render_startup(&report));
    }
    Ok(())
}

fn cmd_bundle(
    config_path: Option<&std::path::Path>,
    json: bool,
    out: Option<PathBuf>,
    top: usize,
) -> Result<()> {
    let config = load_config(config_path)?;
    // A share run, like the card: a fresh checkup, but no
    // snapshot recorded, so the trend reads earlier checkups.
    let report = checkup(&config, false);
    let bundle = collect_bundle(&report, &BundleOptions { top });
    let text = if json {
        format!("{}\n", serde_json::to_string_pretty(&bundle)?)
    } else {
        tools::render_bundle(&bundle)
    };
    match out {
        Some(path) => {
            std::fs::write(&path, text).map_err(|e| {
                anyhow::anyhow!(
                    "could not write {} (current directory: {}): {}",
                    path.display(),
                    std::env::current_dir()
                        .map(|d| d.display().to_string())
                        .unwrap_or_else(|_| "unknown".to_string()),
                    e
                )
            })?;
            println!(
                "Wrote {} (health score {}/100). Review it, then share it anywhere.",
                path.display(),
                bundle.health.score
            );
        }
        None => emit(&text),
    }
    Ok(())
}

fn cmd_config(path: Option<&std::path::Path>, init: bool) -> Result<()> {
    if init {
        let target = match path {
            Some(p) => p.to_path_buf(),
            None => clinic_core::config::primary_config_path(),
        };
        if target.exists() {
            println!(
                "A config file already exists at {}. It was left untouched.",
                target.display()
            );
            println!("Run `clinic config` to see the effective settings.");
            return Ok(());
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Migrating from the legacy location: copy the existing settings
        // across instead of writing defaults over them. The legacy file
        // is left in place and keeps being read under the new one.
        let legacy = clinic_core::config::legacy_config_path();
        if path.is_none() && legacy.exists() {
            if let Ok(existing) = std::fs::read_to_string(&legacy) {
                let migrated = format!(
                    "# Migrated from {} by `clinic config --init`.\n# Your existing settings are preserved below. The legacy file\n# is still read first and this file is layered on top of it,\n# so you can delete the legacy file whenever you are ready.\n\n{}",
                    legacy.display(),
                    existing
                );
                std::fs::write(&target, migrated)?;
                println!(
                    "Migrated your existing config from {} to {}.",
                    legacy.display(),
                    target.display()
                );
                println!("Your settings are unchanged. Run `clinic config` to confirm, and delete the legacy file whenever you are ready.");
                return Ok(());
            }
        }
        std::fs::write(&target, Config::example_toml())?;
        println!("Wrote a starter config to {}.", target.display());
        println!("Every option is explained in comments. Edit it, then run `clinic config` to confirm the effective settings.");
        return Ok(());
    }
    let config = load_config(path)?;
    print!("{}", tools::render_config(&config, path));
    Ok(())
}

/// Run all checks, attach change-tracking lines, and save a snapshot.
fn checkup(config: &Config, save_snapshot: bool) -> Report {
    let ctx = CheckContext::system(config.clone());
    let mut report = run_checks(&clinic_checks::all_checks(), &ctx);
    // Capturing a snapshot walks the home directory sizing subdirs.
    // Machine-facing runs (JSON, flex, card) skip it: they do not show
    // change tracking, and CI should not pay for a home walk.
    if save_snapshot {
        let store = SnapshotStore::system();
        clinic_core::snapshot::record_checkup(&mut report, &ctx.home, &store);
    }
    report
}

fn cmd_fix(
    config_path: Option<&std::path::Path>,
    id: Option<String>,
    all_safe: bool,
    yes: bool,
    dry_run: bool,
) -> Result<()> {
    let config = load_config(config_path)?;
    let executor = Executor::system_with_config(&config);
    let report = checkup(&config, true);

    if all_safe {
        let safe: Vec<_> = report
            .findings
            .iter()
            .filter(|f| matches!(&f.fix, Some(p) if p.safety == Safety::Safe))
            .collect();
        if safe.is_empty() {
            println!("No safe fixes available. Run `clinic check` to see the full report.");
            return Ok(());
        }
        println!("{} safe fix(es) available:\n", safe.len());
        for f in &safe {
            print_preview(f, f.fix.as_ref().unwrap(), executor.trash_dir());
        }
        if dry_run {
            println!("Dry run: nothing changed.");
            return Ok(());
        }
        // Validate before asking: refused fixes are reported and left
        // out, so consent only covers fixes that will actually run.
        let mut runnable: Vec<_> = Vec::new();
        for f in safe {
            match executor.validate_plan(f.fix.as_ref().unwrap()) {
                Ok(()) => runnable.push(f),
                Err(e) => println!("  skipped {}: {}\n", f.id, e),
            }
        }
        if runnable.is_empty() {
            println!("No safe fixes can run. Nothing changed.");
            return Ok(());
        }
        if !yes && !confirm("Apply all of them?") {
            println!("Cancelled. Nothing changed.");
            return Ok(());
        }
        let mut applied = 0;
        let mut failed = 0;
        for f in runnable {
            let plan = f.fix.as_ref().unwrap();
            match executor.apply(plan, &f.id, clinic_core::sys::now_unix()) {
                Ok(_) => {
                    println!("  applied.\n");
                    applied += 1;
                }
                Err(e) => {
                    println!("  failed: {}\n", e);
                    failed += 1;
                }
            }
        }
        let after = checkup(&config, true);
        println!(
            "Applied {} fix(es). Health score: {} -> {}",
            applied, report.score.total, after.score.total
        );
        println!("Undo the last one with `clinic undo`.");
        if failed > 0 {
            bail!("{} safe fix(es) failed", failed);
        }
        return Ok(());
    }

    let id = match id {
        Some(id) => id,
        None => {
            bail!("usage: clinic fix <id>  (or clinic fix --all-safe); run `clinic check` for ids")
        }
    };
    let finding = match report.finding(&id) {
        Some(f) => f,
        None => {
            let hint = suggest_id(&report, &id)
                .map(|s| format!(" Did you mean '{}'?", s))
                .unwrap_or_default();
            bail!(
                "no finding with id '{}'.{} Run `clinic check` to list current findings.",
                id,
                hint
            )
        }
    };
    let plan = match &finding.fix {
        Some(p) => p,
        None => {
            println!("{} has no automatic fix.\n", finding.title);
            println!("{}", finding.explanation);
            return Ok(());
        }
    };
    print_preview(finding, plan, executor.trash_dir());
    if dry_run {
        println!("Dry run: nothing changed.");
        return Ok(());
    }
    executor.validate_plan(plan)?;
    if !yes && !confirm("Apply this fix?") {
        println!("Cancelled. Nothing changed.");
        return Ok(());
    }
    executor.apply(plan, &finding.id, clinic_core::sys::now_unix())?;
    let after = checkup(&config, true);
    println!(
        "Applied. Health score: {} -> {}",
        report.score.total, after.score.total
    );
    println!("Undo with `clinic undo`.");
    Ok(())
}

fn print_preview(
    finding: &clinic_core::Finding,
    plan: &clinic_core::FixPlan,
    trash_dir: &std::path::Path,
) {
    println!("Fix: {} (finding: {})", plan.title, finding.id);
    println!("Exactly these commands will run:");
    for step in &plan.steps {
        println!("  • {}", step.description());
        for cmd in step.preview_with_trash(trash_dir) {
            println!("    $ {}", cmd);
        }
    }
    if let Some(w) = &plan.warning {
        println!("  ! {}", w);
    }
    if plan.is_irreversible() {
        println!("  Note: part of this fix cannot be undone (recorded in the undo log).");
    } else {
        println!("  Fully reversible with `clinic undo`.");
    }
    println!();
}

fn cmd_undo(config_path: Option<&std::path::Path>) -> Result<()> {
    let config = load_config(config_path)?;
    let executor = Executor::system_with_config(&config);
    match executor.undo_last() {
        Ok(report) => {
            if report.record.all_irreversible() {
                println!("Nothing to reverse: {} was permanent.", report.record.title);
            } else {
                println!("Undid: {}", report.record.title);
            }
            for note in &report.notes {
                println!("  · {}", note);
            }
            Ok(())
        }
        Err(clinic_core::ExecError::NothingToUndo) => {
            println!("Nothing to undo.");
            Ok(())
        }
        Err(e) => bail!("{}", e),
    }
}

/// Report for share commands. Demo mode never scans and never saves a
/// snapshot, so it is safe for screenshots and samples.
fn report_for(
    config_path: Option<&std::path::Path>,
    demo: bool,
    save_snapshot: bool,
) -> Result<Report> {
    if demo {
        Ok(clinic_tui::demo::demo_report())
    } else {
        let config = load_config(config_path)?;
        Ok(checkup(&config, save_snapshot))
    }
}

fn cmd_check(
    config_path: Option<&std::path::Path>,
    json: bool,
    flex: bool,
    demo: bool,
) -> Result<()> {
    let report = report_for(config_path, demo, !json && !flex)?;
    if json {
        emitln(&serde_json::to_string_pretty(&report)?);
    } else if flex {
        emitln(&card::render_flex(&report));
    } else if demo {
        emit(&report::render_text_with_trash(
            &report,
            &clinic_tui::demo::demo_trash_dir(),
        ));
    } else {
        emit(&report::render_text(&report));
    }
    Ok(())
}

/// Color only when a human is looking at a terminal: piped or redirected
/// output stays plain so it pastes cleanly into chat and issues.
fn term_use_color() -> bool {
    std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true)
}

fn cmd_card(
    config_path: Option<&std::path::Path>,
    term: bool,
    badge: bool,
    out: Option<PathBuf>,
    demo: bool,
) -> Result<()> {
    let report = report_for(config_path, demo, false)?;
    if badge {
        // The badge run records no snapshot, so the trend compares
        // against the newest checkup recorded earlier. Demo data
        // never borrows this machine's history.
        let trend = if demo {
            None
        } else {
            clinic_core::snapshot::SnapshotStore::system()
                .last()
                .map(|last| card::BadgeTrend {
                    delta: report.score.total as i32 - last.score_total as i32,
                    previous_unix: last.taken_at_unix,
                })
        };
        let path = out.unwrap_or_else(|| PathBuf::from("clinic-badge.svg"));
        std::fs::write(&path, card::render_badge(&report, trend.as_ref())).map_err(|e| {
            anyhow::anyhow!(
                "could not write {} (current directory: {}): {}",
                path.display(),
                std::env::current_dir()
                    .map(|d| d.display().to_string())
                    .unwrap_or_else(|_| "unknown".to_string()),
                e
            )
        })?;
        println!(
            "Wrote {} (score {}/100, {}). Share it anywhere.",
            path.display(),
            report.score.total,
            report.score.mood.label()
        );
        println!(
            "Put it in a README: ![Linux Clinic health score]({})",
            path.display()
        );
        println!("The badge is a snapshot of this checkup; rerun the command to refresh it.");
        return Ok(());
    }
    if term {
        match out {
            Some(path) => {
                // Files always get the plain form: no ANSI codes on disk.
                std::fs::write(&path, card::render_term(&report, false))?;
                println!(
                    "Wrote {} (score {}/100, {}). Share it anywhere.",
                    path.display(),
                    report.score.total,
                    report.score.mood.label()
                );
            }
            None => emit(&card::render_term(&report, term_use_color())),
        }
        return Ok(());
    }
    let path = out.unwrap_or_else(|| PathBuf::from("clinic-card.svg"));
    std::fs::write(&path, card::render_svg(&report)).map_err(|e| {
        anyhow::anyhow!(
            "could not write {} (current directory: {}): {}",
            path.display(),
            std::env::current_dir()
                .map(|d| d.display().to_string())
                .unwrap_or_else(|_| "unknown".to_string()),
            e
        )
    })?;
    println!(
        "Wrote {} (score {}/100, {}). Share it anywhere.",
        path.display(),
        report.score.total,
        report.score.mood.label()
    );
    println!(
        "Need a PNG? rsvg-convert {} -o {}",
        path.display(),
        path.with_extension("png").display()
    );
    Ok(())
}

/// Closest current finding id, for "did you mean" hints on typos.
fn suggest_id(report: &Report, id: &str) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for f in &report.findings {
        let d = edit_distance(id, &f.id);
        let threshold = (f.id.len() / 3).max(2);
        if d <= threshold && best.as_ref().map(|(b, _)| d < *b).unwrap_or(true) {
            best = Some((d, f.id.clone()));
        }
    }
    best.map(|(_, id)| id)
}

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

fn confirm(prompt: &str) -> bool {
    print!("{} [y/N] ", prompt);
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_lowercase().as_str(), "y" | "yes")
}

#[cfg(test)]
mod man_page_tests {
    use clap::CommandFactory;

    const MAN_PAGE: &str = include_str!("../../../docs/clinic.1");

    /// Roff escapes hyphens as `\-`; compare against the plain form.
    fn man_text() -> String {
        MAN_PAGE.replace("\\-", "-")
    }

    #[test]
    fn man_page_covers_every_command_and_flag() {
        let man = man_text();
        let cmd = super::Cli::command();
        for arg in cmd.get_arguments() {
            if let Some(long) = arg.get_long() {
                assert!(
                    man.contains(&format!("--{long}")),
                    "man page is missing the global flag --{long}"
                );
            }
        }
        for sub in cmd.get_subcommands() {
            assert!(
                man.contains(sub.get_name()),
                "man page is missing the {} command",
                sub.get_name()
            );
            for arg in sub.get_arguments() {
                if let Some(long) = arg.get_long() {
                    assert!(
                        man.contains(&format!("--{long}")),
                        "man page is missing --{long} for {}",
                        sub.get_name()
                    );
                }
            }
        }
    }

    #[test]
    fn man_page_has_the_standard_sections() {
        for section in [
            ".SH NAME",
            ".SH SYNOPSIS",
            ".SH DESCRIPTION",
            ".SH COMMANDS",
            ".SH OPTIONS",
            ".SH CONFIGURATION",
            ".SH FILES",
            ".SH ENVIRONMENT",
            ".SH EXAMPLES",
            ".SH \"EXIT STATUS\"",
            ".SH \"SEE ALSO\"",
        ] {
            assert!(MAN_PAGE.contains(section), "man page is missing {section}");
        }
    }

    #[test]
    fn man_page_names_the_current_version() {
        let version = env!("CARGO_PKG_VERSION");
        assert!(
            MAN_PAGE.contains(&format!("Linux Clinic {version}")),
            "man page header does not name version {version}; update docs/clinic.1"
        );
    }

    #[test]
    fn man_page_uses_plain_punctuation() {
        assert!(
            !MAN_PAGE.contains('\u{2014}'),
            "man page contains an em dash"
        );
    }
}

#[cfg(test)]
mod packaging_tests {
    const PKGBUILD: &str = include_str!("../../../packaging/aur/PKGBUILD");
    const SRCINFO: &str = include_str!("../../../packaging/aur/.SRCINFO");

    fn pkgbuild_value(key: &str) -> String {
        PKGBUILD
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{key}=")))
            .unwrap_or_else(|| panic!("PKGBUILD has no {key}"))
            .trim()
            .trim_matches(|c| c == '\'' || c == '"' || c == '(' || c == ')')
            .to_string()
    }

    fn srcinfo_value(key: &str) -> String {
        SRCINFO
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix(&format!("{key} = "))
                    .map(str::to_string)
            })
            .unwrap_or_else(|| panic!(".SRCINFO has no {key}"))
    }

    #[test]
    fn aur_files_name_the_current_version() {
        // The AUR files carry the version by hand while every other
        // format reads Cargo.toml, so they drift unless a test pins
        // them together. A release bump moves all three at once.
        let version = env!("CARGO_PKG_VERSION");
        assert_eq!(
            pkgbuild_value("pkgver"),
            version,
            "PKGBUILD pkgver drifted from the workspace version"
        );
        assert_eq!(
            srcinfo_value("pkgver"),
            version,
            ".SRCINFO pkgver drifted; regenerate it with makepkg --printsrcinfo"
        );
        assert!(
            srcinfo_value("source").contains(&format!("v{version}.tar.gz")),
            ".SRCINFO source does not name the v{version} tarball"
        );
    }

    #[test]
    fn aur_files_agree_on_the_tarball_checksum() {
        assert_eq!(
            pkgbuild_value("sha256sums"),
            srcinfo_value("sha256sums"),
            "PKGBUILD and .SRCINFO checksums disagree"
        );
    }
}

#[cfg(test)]
mod completions_tests {
    use clap::{CommandFactory, Parser};

    use super::{render_completions, Cli, CompletionShell};

    const SHELLS: [CompletionShell; 3] = [
        CompletionShell::Bash,
        CompletionShell::Zsh,
        CompletionShell::Fish,
    ];

    /// A flag counts as covered in either spelling: bash and zsh
    /// write `--json`, fish writes `-l json`.
    fn covers_flag(script: &str, long: &str) -> bool {
        script.contains(&format!("--{long}")) || script.contains(&format!("-l {long}"))
    }

    #[test]
    fn completions_cover_every_command_and_flag() {
        let cmd = Cli::command();
        for shell in SHELLS {
            let script = render_completions(shell);
            assert!(
                script.contains("clinic"),
                "completion script names no binary"
            );
            for arg in cmd.get_arguments() {
                if let Some(long) = arg.get_long() {
                    assert!(
                        covers_flag(&script, long),
                        "completion script is missing the global flag --{long}"
                    );
                }
            }
            for sub in cmd.get_subcommands() {
                assert!(
                    script.contains(sub.get_name()),
                    "completion script is missing the {} command",
                    sub.get_name()
                );
                for arg in sub.get_arguments() {
                    if let Some(long) = arg.get_long() {
                        assert!(
                            covers_flag(&script, long),
                            "completion script is missing --{long} for {}",
                            sub.get_name()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn committed_completion_files_are_current() {
        // The native packages install the copies under completions/.
        // They must carry the exact bytes the binary generates, so a
        // command or flag change fails here until the files are
        // regenerated with `clinic completions <shell>`.
        let cases = [
            (
                CompletionShell::Bash,
                include_str!("../../../completions/clinic.bash"),
            ),
            (
                CompletionShell::Zsh,
                include_str!("../../../completions/clinic.zsh"),
            ),
            (
                CompletionShell::Fish,
                include_str!("../../../completions/clinic.fish"),
            ),
        ];
        for (shell, committed) in cases {
            assert_eq!(
                render_completions(shell),
                committed,
                "committed completion file is stale; regenerate it with `clinic completions`"
            );
        }
    }

    #[test]
    fn completions_use_plain_punctuation() {
        for shell in SHELLS {
            assert!(
                !render_completions(shell).contains('\u{2014}'),
                "completion script contains an em dash"
            );
        }
    }

    #[test]
    fn completions_shell_argument_parses() {
        for shell in ["bash", "zsh", "fish"] {
            assert!(
                Cli::try_parse_from(["clinic", "completions", shell]).is_ok(),
                "clinic completions {shell} should parse"
            );
        }
        assert!(
            Cli::try_parse_from(["clinic", "completions", "tcsh"]).is_err(),
            "an unsupported shell should be rejected"
        );
        assert!(
            Cli::try_parse_from(["clinic", "completions"]).is_err(),
            "the shell argument is required"
        );
    }
}

#[cfg(test)]
mod bundle_cli_tests {
    use clap::Parser;

    use super::{Cli, Commands};

    #[test]
    fn bundle_command_parses() {
        let cli = Cli::try_parse_from(["clinic", "bundle"]).expect("plain bundle parses");
        assert!(matches!(
            cli.command,
            Some(Commands::Bundle {
                json: false,
                out: None,
                top: 8
            })
        ));
        let cli = Cli::try_parse_from([
            "clinic",
            "bundle",
            "--json",
            "--out",
            "bundle.json",
            "--top",
            "3",
        ])
        .expect("bundle with flags parses");
        match cli.command {
            Some(Commands::Bundle { json, out, top }) => {
                assert!(json);
                assert_eq!(out.unwrap().to_string_lossy(), "bundle.json");
                assert_eq!(top, 3);
            }
            _ => panic!("expected the bundle command"),
        }
        assert!(
            Cli::try_parse_from(["clinic", "bundle", "--demo"]).is_err(),
            "bundle has no demo mode: it always reads the real machine"
        );
    }
}

#[cfg(test)]
mod tools_browser_tests {
    use clap::Parser;

    use super::{run_tool_by_name, Cli};

    /// The interface tools browser and the command line
    /// must carry the same tools: every catalog entry
    /// parses as a subcommand, and the runner rejects
    /// names outside the catalog.
    #[test]
    fn tools_catalog_matches_the_command_line() {
        let expected = [
            "vitals", "logs", "net", "space", "boot", "services", "packages", "users", "hardware",
            "history", "jobs", "env", "startup", "bundle",
        ];
        let catalog: Vec<&str> = clinic_tui::app::TOOLS.iter().map(|t| t.name).collect();
        assert_eq!(catalog, expected, "TUI catalog drifted from the CLI tools");
        for name in expected {
            assert!(
                Cli::try_parse_from(["clinic", name]).is_ok(),
                "clinic {name} should parse"
            );
        }
        assert!(
            run_tool_by_name("definitely-not-a-tool", None).is_err(),
            "unknown tool names are rejected"
        );
    }
}
