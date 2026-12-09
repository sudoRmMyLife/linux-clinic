//! Fix plans: treatments expressed as auditable steps.
//!
//! A `FixPlan` is data, not code. Every step can render the exact command it
//! will run (`preview`), so the user always sees precisely what will happen
//! before anything changes. The executor (see `executor`) is the only place
//! that turns plans into actions.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// How much confirmation a fix needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Safety {
    /// Reversible and low-risk; eligible for `clinic fix --all-safe`.
    Safe,
    /// Needs explicit per-fix confirmation (service changes, irreversible
    /// steps, anything touching system state).
    Confirm,
}

/// One auditable action inside a fix plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum FixStep {
    /// Run a command. `sudo` wraps only this command, never the process.
    Command {
        program: String,
        args: Vec<String>,
        #[serde(default)]
        sudo: bool,
        description: String,
        /// Inverse step that undoes this one, if one exists.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        undo: Option<Box<FixStep>>,
    },
    /// Move paths to the trash (freedesktop trash with restore metadata).
    /// Never a hard delete.
    Trash {
        paths: Vec<PathBuf>,
        #[serde(default)]
        sudo: bool,
        description: String,
    },
    /// Change permission bits. The old mode is captured at apply time and
    /// recorded in the undo log.
    Chmod {
        path: PathBuf,
        mode: u32,
        /// Run through sudo. Only tightening a regular file
        /// outside the home folder is allowed this way; the
        /// executor refuses a sudo chmod that loosens bits.
        #[serde(default)]
        sudo: bool,
        description: String,
    },
    /// Permanently empty trash items older than N days. This is the one
    /// intentionally irreversible step (emptying a trash can is permanent by
    /// definition); plans using it must be `Safety::Confirm`.
    EmptyTrashOld {
        older_than_days: u32,
        description: String,
    },
}

impl FixStep {
    /// Render the exact command(s) this step will run, for dry-run preview.
    pub fn preview(&self) -> Vec<String> {
        self.preview_with_trash(&crate::sys::trash_dir())
    }

    /// Like `preview`, but trash steps name the given trash directory.
    /// A preview that names the wrong destination is not a preview.
    pub fn preview_with_trash(&self, trash_dir: &std::path::Path) -> Vec<String> {
        match self {
            FixStep::Command {
                program,
                args,
                sudo,
                ..
            } => {
                let mut cmd = String::new();
                if *sudo {
                    cmd.push_str("sudo ");
                }
                cmd.push_str(program);
                for a in args {
                    cmd.push(' ');
                    cmd.push_str(&shell_quote(a));
                }
                vec![cmd]
            }
            FixStep::Trash { paths, sudo, .. } => paths
                .iter()
                .map(|p| {
                    let prefix = if *sudo { "sudo " } else { "" };
                    let dest = trash_dir.join("files");
                    format!(
                        "{}mv {} {}/  # to trash, restorable",
                        prefix,
                        shell_quote(&p.display().to_string()),
                        shell_quote(&dest.display().to_string())
                    )
                })
                .collect(),
            FixStep::Chmod {
                path, mode, sudo, ..
            } => {
                vec![format!(
                    "{}chmod {:o} {}",
                    if *sudo { "sudo " } else { "" },
                    mode,
                    shell_quote(&path.display().to_string())
                )]
            }
            FixStep::EmptyTrashOld {
                older_than_days, ..
            } => vec![format!(
                "# permanently delete trash items older than {} days (irreversible)",
                older_than_days
            )],
        }
    }

    pub fn description(&self) -> &str {
        match self {
            FixStep::Command { description, .. } => description,
            FixStep::Trash { description, .. } => description,
            FixStep::Chmod { description, .. } => description,
            FixStep::EmptyTrashOld { description, .. } => description,
        }
    }

    pub fn is_irreversible(&self) -> bool {
        match self {
            FixStep::EmptyTrashOld { .. } => true,
            FixStep::Command { undo, .. } => undo.is_none(),
            _ => false,
        }
    }

    /// True when every filesystem path in this step is valid UTF-8.
    /// Non-UTF-8 paths cannot round-trip through JSON reports or the
    /// undo log, so fixes carrying them are not offered.
    pub fn paths_are_utf8(&self) -> bool {
        match self {
            FixStep::Trash { paths, .. } => paths.iter().all(|p| p.to_str().is_some()),
            FixStep::Chmod { path, .. } => path.to_str().is_some(),
            FixStep::Command { undo, .. } => {
                undo.as_ref().map(|u| u.paths_are_utf8()).unwrap_or(true)
            }
            FixStep::EmptyTrashOld { .. } => true,
        }
    }
}

/// A complete treatment for one finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixPlan {
    pub title: String,
    pub safety: Safety,
    pub steps: Vec<FixStep>,
    /// Extra warning shown before applying (e.g. irreversibility).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub warning: Option<String>,
}

impl FixPlan {
    pub fn new(title: impl Into<String>, safety: Safety, steps: Vec<FixStep>) -> Self {
        FixPlan {
            title: title.into(),
            safety,
            steps,
            warning: None,
        }
    }

    pub fn with_warning(mut self, warning: impl Into<String>) -> Self {
        self.warning = Some(warning.into());
        self
    }

    /// All commands this plan would run, in order.
    pub fn preview(&self) -> Vec<String> {
        self.steps.iter().flat_map(|s| s.preview()).collect()
    }

    /// Like `preview`, with trash steps naming the given trash directory.
    pub fn preview_with_trash(&self, trash_dir: &std::path::Path) -> Vec<String> {
        self.steps
            .iter()
            .flat_map(|s| s.preview_with_trash(trash_dir))
            .collect()
    }

    pub fn is_irreversible(&self) -> bool {
        self.steps.iter().any(|s| s.is_irreversible())
    }

    pub fn paths_are_utf8(&self) -> bool {
        self.steps.iter().all(|s| s.paths_are_utf8())
    }
}

/// Minimal shell quoting for preview rendering (display only; execution uses
/// argv directly, never a shell).
pub fn shell_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_./:=@%+".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_renders_exact_commands() {
        let plan = FixPlan::new(
            "Vacuum journal",
            Safety::Safe,
            vec![FixStep::Command {
                program: "journalctl".into(),
                args: vec!["--vacuum-size=500M".into()],
                sudo: true,
                description: "Shrink the journal".into(),
                undo: None,
            }],
        );
        assert_eq!(plan.preview(), vec!["sudo journalctl --vacuum-size=500M"]);
        assert!(plan.is_irreversible());
    }

    #[test]
    fn trash_preview_mentions_restore() {
        let step = FixStep::Trash {
            paths: vec![PathBuf::from("/home/u/.cache/big app")],
            sudo: false,
            description: "Trash cache".into(),
        };
        let p = step.preview();
        assert!(p[0].contains("Trash/files"));
        assert!(p[0].contains("restorable"));
        assert!(p[0].contains("'/home/u/.cache/big app'"));
    }
}
