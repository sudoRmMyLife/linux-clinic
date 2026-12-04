//! Linux Clinic CLI: `clinic` — take your penguin to the vet.
//!
//! A Linux doctor that diagnoses your system (disk, boot, services,
//! hygiene), explains every problem in plain language, and fixes it safely:
//! dry-run first, deletions to trash, everything undoable.

mod card;
mod report;

use std::io::{IsTerminal, Write};

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};

use clinic_core::{
    run_checks, CheckContext, Config, Executor, Report, Safety, Snapshot, SnapshotStore,
};

#[derive(Parser)]
#[command(
    name = "clinic",
    version,
    about = "Linux Clinic: take your penguin to the vet. A Linux doctor that diagnoses your system and fixes it safely."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a checkup and print the report (no changes made)
    Check {
        /// Print the report as JSON (for scripts and CI)
        #[arg(long)]
        json: bool,
    },
    /// Apply a fix: `clinic fix <id>` or `clinic fix --all-safe`
    Fix {
        /// Finding id from `clinic check` output
        id: Option<String>,
        /// Apply every fix marked safe
        #[arg(long)]
        all_safe: bool,
        /// Skip confirmation prompts (previews are still printed)
        #[arg(long)]
        yes: bool,
    },
    /// Undo the last applied fix
    Undo,
    /// Write a shareable SVG report card to ./clinic-card.svg
    Card,
    /// Run the TUI with demo data (nothing on disk changes)
    Demo,
}

fn main() {
    if let Err(e) = run() {
        eprintln!("clinic: {}", e);
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        None => {
            if std::io::stdout().is_terminal() {
                let config = load_config();
                let report = checkup(&config);
                let executor = Executor::system(config.protected_paths.clone());
                let app = clinic_tui::app::App::new_real(report, executor, config);
                clinic_tui::run(app)
            } else {
                // Piped output: fall back to the text report.
                let config = load_config();
                let report = checkup(&config);
                print!("{}", report::render_text(&report));
                Ok(())
            }
        }
        Some(Commands::Check { json }) => {
            let config = load_config();
            let report = checkup(&config);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", report::render_text(&report));
            }
            Ok(())
        }
        Some(Commands::Fix { id, all_safe, yes }) => cmd_fix(id, all_safe, yes),
        Some(Commands::Undo) => cmd_undo(),
        Some(Commands::Card) => cmd_card(),
        Some(Commands::Demo) => clinic_tui::run(clinic_tui::app::App::new_demo()),
    }
}

fn load_config() -> Config {
    match Config::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("clinic: warning: {} (using defaults)", e);
            Config::default()
        }
    }
}

/// Run all checks, attach change-tracking lines, and save a snapshot.
fn checkup(config: &Config) -> Report {
    let ctx = CheckContext::system(config.clone());
    let mut report = run_checks(&clinic_checks::all_checks(), &ctx);
    let store = SnapshotStore::system();
    let snapshot = Snapshot::capture(&report, &ctx.home);
    if let Some(prev) = store.last() {
        report.changes = snapshot.diff(&prev);
    }
    let _ = store.save(snapshot);
    report
}

fn cmd_fix(id: Option<String>, all_safe: bool, yes: bool) -> Result<()> {
    let config = load_config();
    let executor = Executor::system(config.protected_paths.clone());
    let report = checkup(&config);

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
            println!("  {} — {}", f.id, f.fix.as_ref().unwrap().title);
        }
        println!();
        if !yes && !confirm("Apply all of them?") {
            println!("Cancelled. Nothing changed.");
            return Ok(());
        }
        let mut applied = 0;
        for f in safe {
            let plan = f.fix.as_ref().unwrap();
            print_preview(f, plan);
            match executor.apply(plan, &f.id, clinic_core::sys::now_unix()) {
                Ok(_) => {
                    println!("  applied.\n");
                    applied += 1;
                }
                Err(e) => println!("  failed: {}\n", e),
            }
        }
        let after = checkup(&config);
        println!(
            "Applied {} fix(es). Health score: {} -> {}",
            applied, report.score.total, after.score.total
        );
        println!("Undo the last one with `clinic undo`.");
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
        None => bail!(
            "no finding with id '{}'. Run `clinic check` to list current findings.",
            id
        ),
    };
    let plan = match &finding.fix {
        Some(p) => p,
        None => {
            println!("{} has no automatic fix.\n", finding.title);
            println!("{}", finding.explanation);
            return Ok(());
        }
    };
    print_preview(finding, plan);
    if !yes && !confirm("Apply this fix?") {
        println!("Cancelled. Nothing changed.");
        return Ok(());
    }
    executor.apply(plan, &finding.id, clinic_core::sys::now_unix())?;
    let after = checkup(&config);
    println!(
        "Applied. Health score: {} -> {}",
        report.score.total, after.score.total
    );
    println!("Undo with `clinic undo`.");
    Ok(())
}

fn print_preview(finding: &clinic_core::Finding, plan: &clinic_core::FixPlan) {
    println!("Fix: {} (finding: {})", plan.title, finding.id);
    println!("Exactly these commands will run:");
    for step in &plan.steps {
        println!("  • {}", step.description());
        for cmd in step.preview() {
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

fn cmd_undo() -> Result<()> {
    let config = load_config();
    let executor = Executor::system(config.protected_paths.clone());
    match executor.undo_last() {
        Ok(report) => {
            println!("Undid: {}", report.record.title);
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

fn cmd_card() -> Result<()> {
    let config = load_config();
    let report = checkup(&config);
    let svg = card::render_svg(&report);
    let path = std::path::Path::new("clinic-card.svg");
    std::fs::write(path, svg)?;
    println!(
        "Wrote {} (score {}/100 — {}). Share it anywhere.",
        path.display(),
        report.score.total,
        report.score.mood.label()
    );
    Ok(())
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
