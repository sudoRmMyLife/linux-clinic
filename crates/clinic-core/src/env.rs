//! `clinic env`: your shell and search path, explained.
//!
//! The checkup judges the edges of account security (SSH key
//! permissions, listening ports, the host firewall), and the
//! users tool inventories who can log in. Nothing explained the
//! layer every command passes through first: the shell, the
//! PATH search order, the startup files, and the standard
//! environment variables programs quietly trust. When a command
//! "is not found", runs the wrong copy, or works in one terminal
//! and not another, the answer almost always lives here.
//!
//! The report reads the environment the clinic was started
//! with: PATH, SHELL, the login shell from the account record,
//! the startup files by size, the XDG folders, and the umask.
//! Two privacy edges are deliberate. Only a fixed list of
//! standard variables is ever shown, by name; the full
//! environment is never dumped, because environments routinely
//! carry tokens and keys. Startup file contents are never
//! read, only their sizes, and no shell code is ever run:
//! measuring startup time would mean executing the user's own
//! shell configuration, and a read-only doctor does not do
//! that.
//!
//! PATH entries are judged the way the shell judges them: in
//! order, first match wins. An empty entry (a leading, trailing,
//! or doubled colon) and a relative entry both mean "search the
//! folder I happen to be in", which lets a planted program in
//! the current folder run under a trusted name. A folder
//! writable by everyone has the same problem one step removed.
//! The env-path check scores those three cases; this tool
//! explains the whole path, including the harmless parts
//! (missing folders, duplicates, shadowed commands) that are
//! worth knowing about but deduct nothing.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::sys;
use crate::vitals::{Note, NoteLevel};

/// PATH entries analyzed at most. A longer PATH is counted in
/// the hidden total instead of being walked without bound.
const MAX_PATH_ANALYZED: usize = 1024;
/// PATH entries kept in the report at most.
const MAX_PATH_ENTRIES: usize = 64;
/// Directory entries read per PATH folder at most.
const MAX_DIR_ENTRIES: usize = 5000;
/// Shadowed commands kept in the report at most, before the
/// caller's --top cap.
const MAX_SHADOWED: usize = 200;
/// Startup files kept in the report at most.
const MAX_STARTUP_FILES: usize = 24;
/// Variable values are capped at this many characters.
const MAX_VALUE_CHARS: usize = 512;
/// Account file read cap, so a crafted file cannot make the
/// report allocate without bound.
const PASSWD_CAP: u64 = 4 * 1024 * 1024;
const STATUS_CAP: u64 = 64 * 1024;

/// The only variables the report ever shows, in display order,
/// each with the plain meaning printed next to it. Anything
/// else in the environment stays unread: environments carry
/// tokens, and a support report is no place for them.
pub const ALLOWED_VARS: &[(&str, &str)] = &[
    ("HOME", "your home folder"),
    ("USER", "your account name"),
    ("LOGNAME", "your account name (login name)"),
    ("SHELL", "your shell program"),
    ("LANG", "language and formats"),
    ("LC_ALL", "language override for all categories"),
    ("TERM", "terminal type"),
    ("EDITOR", "default text editor"),
    ("VISUAL", "default visual editor"),
    ("TMPDIR", "folder for temporary files"),
    ("XDG_CONFIG_HOME", "per-user configuration folder"),
    ("XDG_DATA_HOME", "per-user data folder"),
    ("XDG_CACHE_HOME", "per-user cache folder"),
    ("XDG_STATE_HOME", "per-user state folder"),
    (
        "XDG_RUNTIME_DIR",
        "per-user runtime folder (sockets and session files)",
    ),
    ("ZDOTDIR", "zsh configuration folder"),
];

/// Startup files looked for in the home folder, by the shell
/// that reads them. Only sizes are read, never contents.
const HOME_STARTUP_FILES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshenv",
    ".zprofile",
    ".zshrc",
    ".zlogin",
    ".config/fish/config.fish",
];

/// Startup files looked for in the system folders.
const SYSTEM_STARTUP_FILES: &[&str] = &[
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/zsh/zshrc",
    "/etc/fish/config.fish",
];

#[derive(Debug, Clone, Copy)]
pub struct EnvOptions {
    /// How many shadowed commands to list.
    pub top: usize,
}

impl Default for EnvOptions {
    fn default() -> Self {
        EnvOptions { top: 15 }
    }
}

/// What one PATH entry is, before the filesystem is consulted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PathEntryKind {
    /// An absolute folder path, judged against the filesystem.
    Absolute,
    /// An empty entry: the shell searches the current folder.
    Empty,
    /// A relative path: the shell searches relative to the
    /// current folder, so its meaning changes as you move.
    Relative,
}

/// Whether PATH was set at all in the starting environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PathState {
    Unset,
    Empty,
    Present,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathEntry {
    /// 1-based position in PATH order. The shell searches in
    /// this order and stops at the first match.
    pub position: usize,
    /// The entry as written in PATH. Empty for an empty entry.
    pub entry: String,
    pub kind: PathEntryKind,
    /// True when the folder exists. Null for empty and
    /// relative entries, whose target depends on the current
    /// folder and is not judged.
    pub exists: Option<bool>,
    /// True when the entry is a folder. Null like `exists`.
    pub is_directory: Option<bool>,
    /// Folder permissions as an octal string such as "0755".
    /// Null when the folder is missing or its permissions
    /// could not be read, and for empty and relative entries.
    pub mode: Option<String>,
    /// True when anyone can write into the folder. Null like
    /// `mode`.
    pub world_writable: Option<bool>,
    /// True when group members can write into the folder.
    /// Null like `mode`.
    pub group_writable: Option<bool>,
    /// True when the entry itself is a symbolic link. Judged
    /// for absolute entries only.
    pub symlink: bool,
    /// Position of the first entry with the same folder text,
    /// when this entry repeats an earlier one.
    pub duplicate_of: Option<usize>,
    /// The folder with every link resolved. Null when the
    /// folder is missing or cannot be resolved, and for empty
    /// and relative entries. Two entries with the same
    /// canonical folder are one folder listed twice (the
    /// merged /bin and /usr/bin on many systems).
    pub canonical: Option<String>,
    /// Commands found in the folder. Null when the folder was
    /// not scanned: missing, not a folder, unreadable, or an
    /// empty or relative entry.
    pub executable_count: Option<usize>,
    /// True when the folder held more entries than the scan
    /// cap, so the count and the shadowing read are floors.
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowedCommand {
    /// Command name found in more than one PATH folder.
    pub name: String,
    /// Folder whose copy runs: the first in PATH order.
    pub winner: String,
    pub winner_position: usize,
    /// Folders whose copies never run under this name, in
    /// PATH order.
    pub shadowed_in: Vec<String>,
    pub shadowed_positions: Vec<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellInfo {
    /// The SHELL variable as set. Null when unset.
    pub shell_env: Option<String>,
    /// Program name from SHELL ("bash", "zsh", ...). Null
    /// when SHELL is unset or carries no program name.
    pub shell_name: Option<String>,
    /// True when the SHELL program exists. Null when SHELL is
    /// unset or relative, so existence cannot be judged
    /// without depending on the current folder.
    pub shell_exists: Option<bool>,
    /// Login shell from the account record. Null when the
    /// record could not be read.
    pub login_shell: Option<String>,
    pub login_shell_name: Option<String>,
    /// True when SHELL and the login shell name the same
    /// program. Null when either side is unknown.
    pub matches: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupFile {
    /// Display path: home files use the ~ form, system files
    /// their real path.
    pub path: String,
    /// "home" or "system".
    pub scope: String,
    pub exists: bool,
    /// Size in bytes. Null when the file is missing or its
    /// size could not be read. Contents are never read.
    pub size_bytes: Option<u64>,
    pub symlink: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvVariable {
    pub name: String,
    /// Sanitized value, capped in length. Null when the
    /// variable is not set; an empty string means set but
    /// empty. Only the standard variables in the allowlist
    /// ever appear here.
    pub value: Option<String>,
    /// What the variable means, in plain words.
    pub meaning: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XdgDir {
    /// "config", "data", "cache", "state", or "runtime".
    pub name: String,
    /// The variable that can move this folder.
    pub variable: String,
    /// Resolved folder, home folders in the ~ form. Null
    /// when the runtime folder is unset or the home folder
    /// is unknown, so a default cannot be resolved.
    pub path: Option<String>,
    /// "environment" when the variable sets an absolute
    /// folder, "default" for the standard location (a
    /// relative variable value is ignored, as the XDG
    /// specification requires), "unset" for the runtime
    /// folder without a session value.
    pub source: String,
    pub exists: bool,
    /// Folder permissions as an octal string such as "0700".
    /// Null when the folder is missing or unreadable.
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvSummary {
    pub path_state: PathState,
    /// PATH entries analyzed (at most the analysis cap).
    pub path_entries: usize,
    /// Absolute entries that are missing or not folders.
    pub path_missing: usize,
    /// Entries repeating an earlier entry's folder text.
    pub path_duplicates: usize,
    /// Entries the checkup scores: empty, relative, or
    /// writable by everyone.
    pub path_risks: usize,
    /// Commands found in more than one PATH folder.
    pub shadowed_commands: usize,
    /// Startup files found, home and system together.
    pub startup_files_present: usize,
    /// The umask as an octal string such as "0022". Null
    /// when it could not be read.
    pub umask: Option<String>,
    /// Permissions new files start with, such as "0644".
    /// Null like `umask`.
    pub default_file_mode: Option<String>,
    /// Permissions new folders start with, such as "0755".
    /// Null like `umask`.
    pub default_dir_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvReport {
    /// JSON schema version for scripts and CI. Bumped only when a
    /// change breaks existing consumers; see docs/JSON.md.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub generated_at: String,
    /// One-line summary: "All quiet" or "Worth a look".
    pub verdict: String,
    pub notes: Vec<Note>,
    pub summary: EnvSummary,
    pub shell: ShellInfo,
    /// PATH entries in search order, capped; the rest are
    /// counted in `hidden_path_entries`.
    pub path_entries: Vec<PathEntry>,
    pub hidden_path_entries: usize,
    /// Shadowed commands by name, capped by --top; the rest
    /// are counted in `hidden_shadowed`.
    pub shadowed: Vec<ShadowedCommand>,
    pub hidden_shadowed: usize,
    pub startup_files: Vec<StartupFile>,
    pub variables: Vec<EnvVariable>,
    pub xdg_dirs: Vec<XdgDir>,
    /// Parts that could not be read on this system, with the
    /// reason.
    pub unavailable: Vec<String>,
}

fn default_schema_version() -> u32 {
    1
}

/// The PATH half of the report, shared with the env-path
/// check so the tool and the checkup can never disagree
/// about what an entry is.
#[derive(Debug, Clone)]
pub struct PathAnalysis {
    pub state: PathState,
    /// Entries analyzed, in PATH order (at most the analysis
    /// cap). The report stores the first 64 of these.
    pub entries: Vec<PathEntry>,
    /// Entries beyond the analysis cap.
    pub hidden_entries: usize,
    pub shadowed: Vec<ShadowedCommand>,
    pub hidden_shadowed: usize,
    pub shadowed_total: usize,
}

/// What the filesystem says about one PATH folder.
#[derive(Debug, Clone, Default)]
pub struct DirProbe {
    pub exists: bool,
    pub is_directory: bool,
    pub mode: Option<u32>,
    pub symlink: bool,
    pub canonical: Option<String>,
    /// Command names found, when scanning was requested and
    /// the folder could be listed.
    pub executables: Vec<String>,
    pub truncated: bool,
    /// True when the folder listing succeeded, or was not
    /// attempted for a folder that exists.
    pub readable: bool,
}

/// Probe one absolute PATH folder. The flag asks for the
/// command listing (the checkup skips it: it judges the
/// folders, not their contents).
pub type ProbeDirFn<'a> = &'a dyn Fn(&str, bool) -> DirProbe;
/// True when a program path exists (the SHELL program).
pub type FileExistsFn<'a> = &'a dyn Fn(&str) -> bool;
/// Startup file size and link state. None means the file
/// is not there at all.
pub type FileSizeFn<'a> = &'a dyn Fn(&str) -> Option<(Option<u64>, bool)>;
/// Folder permissions for an XDG folder. None means
/// missing or unreadable.
pub type DirModeFn<'a> = &'a dyn Fn(&str) -> Option<u32>;

/// Filesystem probes, injected so the analysis is testable
/// without touching a real PATH.
pub struct EnvProbes<'a> {
    pub probe_dir: ProbeDirFn<'a>,
    pub file_exists: FileExistsFn<'a>,
    pub file_size: FileSizeFn<'a>,
    pub dir_mode: DirModeFn<'a>,
}

/// Inputs for `collect_from`, gathered by `collect_env` on a
/// real machine and supplied directly by tests.
pub struct EnvInput {
    pub now_unix: u64,
    pub path_var: Option<String>,
    /// Trusted home folder. None when no safe home exists;
    /// startup files and XDG defaults then stay unresolved.
    pub home: Option<String>,
    pub login_shell: Option<String>,
    pub umask: Option<u32>,
    /// Allowlisted variables in display order: name and raw
    /// value (None when unset).
    pub vars: Vec<(String, Option<String>)>,
    /// Startup files to probe: real path and scope
    /// ("home" or "system").
    pub startup_candidates: Vec<(String, &'static str)>,
}

pub fn collect_env(options: &EnvOptions) -> EnvReport {
    let home = sys::home_dir_checked().map(|p| p.to_string_lossy().into_owned());
    let vars: Vec<(String, Option<String>)> = ALLOWED_VARS
        .iter()
        .map(|(name, _)| {
            (
                (*name).to_string(),
                std::env::var_os(name).map(|v| v.to_string_lossy().into_owned()),
            )
        })
        .collect();
    let mut startup_candidates: Vec<(String, &'static str)> = Vec::new();
    if let Some(home) = &home {
        for rel in HOME_STARTUP_FILES {
            startup_candidates.push((format!("{}/{}", home.trim_end_matches('/'), rel), "home"));
        }
        let zdotdir = vars
            .iter()
            .find(|(n, _)| n == "ZDOTDIR")
            .and_then(|(_, v)| v.clone());
        if let Some(zd) = zdotdir.filter(|v| v.starts_with('/')) {
            for name in [".zshenv", ".zprofile", ".zshrc", ".zlogin"] {
                startup_candidates.push((format!("{}/{}", zd.trim_end_matches('/'), name), "home"));
            }
        }
    }
    for path in SYSTEM_STARTUP_FILES {
        startup_candidates.push(((*path).to_string(), "system"));
    }
    let input = EnvInput {
        now_unix: sys::now_unix(),
        path_var: std::env::var_os("PATH").map(|v| v.to_string_lossy().into_owned()),
        home,
        login_shell: login_shell(),
        umask: read_umask(),
        vars,
        startup_candidates,
    };
    let probes = real_probes();
    collect_from(input, options, &probes)
}

/// The PATH analysis for the checkup: the PATH this process
/// was started with, judged without listing folder contents.
pub fn collect_path_analysis() -> PathAnalysis {
    let path_var = std::env::var_os("PATH").map(|v| v.to_string_lossy().into_owned());
    let probes = real_probes();
    analyze_path(path_var.as_deref(), 0, false, &probes)
}

fn real_probes() -> EnvProbes<'static> {
    EnvProbes {
        probe_dir: &probe_dir_real,
        file_exists: &|path: &str| Path::new(path).exists(),
        file_size: &file_size_real,
        dir_mode: &dir_mode_real,
    }
}

fn probe_dir_real(path: &str, scan_commands: bool) -> DirProbe {
    let p = Path::new(path);
    let link_meta = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(_) => return DirProbe::default(),
    };
    let symlink = link_meta.file_type().is_symlink();
    let meta = match std::fs::metadata(p) {
        Ok(m) => m,
        Err(_) => {
            // A broken link: something is there, but it is
            // not a usable folder.
            return DirProbe {
                exists: true,
                symlink,
                ..DirProbe::default()
            };
        }
    };
    let is_directory = meta.is_dir();
    let mode = Some(meta.permissions().mode() & 0o7777);
    let canonical = std::fs::canonicalize(p)
        .ok()
        .map(|c| c.to_string_lossy().into_owned());
    let mut executables = Vec::new();
    let mut truncated = false;
    let mut readable = is_directory;
    if scan_commands && is_directory {
        match std::fs::read_dir(p) {
            Ok(entries) => {
                let mut seen = 0usize;
                for entry in entries.flatten() {
                    seen += 1;
                    if seen > MAX_DIR_ENTRIES {
                        truncated = true;
                        break;
                    }
                    if let Ok(m) = entry.metadata() {
                        if m.is_file() && m.permissions().mode() & 0o111 != 0 {
                            executables.push(entry.file_name().to_string_lossy().into_owned());
                        }
                    }
                }
            }
            Err(_) => readable = false,
        }
    }
    DirProbe {
        exists: true,
        is_directory,
        mode,
        symlink,
        canonical,
        executables,
        truncated,
        readable,
    }
}

fn file_size_real(path: &str) -> Option<(Option<u64>, bool)> {
    let p = Path::new(path);
    let link_meta = std::fs::symlink_metadata(p).ok()?;
    let symlink = link_meta.file_type().is_symlink();
    let size = std::fs::metadata(p)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len());
    Some((size, symlink))
}

fn dir_mode_real(path: &str) -> Option<u32> {
    let meta = std::fs::metadata(path).ok()?;
    meta.is_dir().then(|| meta.permissions().mode() & 0o7777)
}

/// Login shell for this uid from the account record. An
/// empty shell field means /bin/sh, as the record format
/// defines it.
fn login_shell() -> Option<String> {
    let status = sys::read_capped(Path::new("/proc/self/status"), STATUS_CAP)?;
    let uid: u32 = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|v| v.parse().ok())?;
    let passwd = sys::read_capped(Path::new("/etc/passwd"), PASSWD_CAP)?;
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }
        if fields[2].parse::<u32>().ok() == Some(uid) {
            let shell = fields[6].trim();
            return Some(if shell.is_empty() {
                "/bin/sh".to_string()
            } else {
                shell.to_string()
            });
        }
    }
    None
}

/// The process umask from the kernel status record, read
/// without changing it.
fn read_umask() -> Option<u32> {
    let status = sys::read_capped(Path::new("/proc/self/status"), STATUS_CAP)?;
    parse_umask(&status)
}

fn parse_umask(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Umask:") {
            return u32::from_str_radix(rest.trim(), 8).ok();
        }
    }
    None
}

/// Split PATH into entries the way the shell does: every
/// colon separates, so a leading, trailing, or doubled colon
/// yields an empty entry.
fn split_path(path: &str) -> Vec<&str> {
    path.split(':').collect()
}

fn entry_kind(raw: &str) -> PathEntryKind {
    if raw.is_empty() {
        PathEntryKind::Empty
    } else if raw.starts_with('/') {
        PathEntryKind::Absolute
    } else {
        PathEntryKind::Relative
    }
}

/// Duplicate comparison key: the entry text with trailing
/// slashes trimmed (the root folder keeps its slash).
fn dup_key(raw: &str) -> &str {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() && raw.starts_with('/') {
        "/"
    } else {
        trimmed
    }
}

/// Analyze a PATH value. `top` caps the shadowed list;
/// `scan_commands` asks the probes for folder listings (the
/// checkup passes false: it judges folders, not contents).
pub fn analyze_path(
    path_var: Option<&str>,
    top: usize,
    scan_commands: bool,
    probes: &EnvProbes,
) -> PathAnalysis {
    let state = match path_var {
        None => PathState::Unset,
        Some("") => PathState::Empty,
        Some(_) => PathState::Present,
    };
    if state != PathState::Present {
        return PathAnalysis {
            state,
            entries: Vec::new(),
            hidden_entries: 0,
            shadowed: Vec::new(),
            hidden_shadowed: 0,
            shadowed_total: 0,
        };
    }
    let raw_entries = split_path(path_var.unwrap_or(""));
    let hidden_entries = raw_entries.len().saturating_sub(MAX_PATH_ANALYZED);
    let analyzed = &raw_entries[..raw_entries.len().min(MAX_PATH_ANALYZED)];

    let mut entries: Vec<PathEntry> = Vec::with_capacity(analyzed.len());
    let mut first_seen: HashMap<String, usize> = HashMap::new();
    // Command name -> (winner position, winner folder,
    // shadowed positions and folders), built over the first
    // folder per canonical target so merged-usr aliases do
    // not shadow themselves.
    let mut commands: HashMap<String, (usize, String, Vec<usize>, Vec<String>)> = HashMap::new();
    let mut scanned_canonicals: HashSet<String> = HashSet::new();

    for (idx, raw) in analyzed.iter().enumerate() {
        let position = idx + 1;
        let kind = entry_kind(raw);
        let key = dup_key(raw).to_string();
        let duplicate_of = match first_seen.get(&key) {
            Some(first) => Some(*first),
            None => {
                first_seen.insert(key, position);
                None
            }
        };
        let mut entry = PathEntry {
            position,
            entry: sys::sanitize_display(raw),
            kind,
            exists: None,
            is_directory: None,
            mode: None,
            world_writable: None,
            group_writable: None,
            symlink: false,
            duplicate_of,
            canonical: None,
            executable_count: None,
            truncated: false,
        };
        if kind == PathEntryKind::Absolute {
            let probe = (probes.probe_dir)(raw, scan_commands);
            entry.exists = Some(probe.exists);
            entry.is_directory = Some(probe.is_directory);
            entry.symlink = probe.symlink;
            entry.canonical = probe.canonical.clone();
            entry.truncated = probe.truncated;
            if let Some(mode) = probe.mode {
                entry.mode = Some(format!("{:04o}", mode));
                entry.world_writable = Some(mode & 0o002 != 0);
                entry.group_writable = Some(mode & 0o020 != 0);
            }
            if scan_commands && probe.is_directory && probe.readable {
                entry.executable_count = Some(probe.executables.len());
                let canonical_key = probe.canonical.clone().unwrap_or_else(|| raw.to_string());
                if scanned_canonicals.insert(canonical_key) {
                    for name in &probe.executables {
                        match commands.get_mut(name) {
                            Some((_, _, positions, folders)) => {
                                positions.push(position);
                                folders.push(raw.to_string());
                            }
                            None => {
                                commands.insert(
                                    name.clone(),
                                    (position, raw.to_string(), Vec::new(), Vec::new()),
                                );
                            }
                        }
                    }
                }
            }
        }
        entries.push(entry);
    }

    let mut shadowed_all: Vec<ShadowedCommand> = commands
        .into_iter()
        .filter(|(_, (_, _, positions, _))| !positions.is_empty())
        .map(
            |(name, (winner_position, winner, positions, folders))| ShadowedCommand {
                name,
                winner,
                winner_position,
                shadowed_in: folders,
                shadowed_positions: positions,
            },
        )
        .collect();
    shadowed_all.sort_by(|a, b| a.name.cmp(&b.name));
    let shadowed_total = shadowed_all.len();
    let keep = top.min(MAX_SHADOWED);
    let hidden_shadowed = shadowed_total.saturating_sub(keep);
    shadowed_all.truncate(keep);

    PathAnalysis {
        state,
        entries,
        hidden_entries,
        shadowed: shadowed_all,
        hidden_shadowed,
        shadowed_total,
    }
}

/// True when an entry is one the checkup scores: empty,
/// relative, or writable by everyone.
pub fn entry_is_risk(entry: &PathEntry) -> bool {
    entry.kind != PathEntryKind::Absolute || entry.world_writable == Some(true)
}

/// Program name from a shell path: the last component, with
/// a leading dash (login-shell argv style) removed.
fn shell_program_name(shell: &str) -> Option<String> {
    let base = shell.rsplit('/').next().unwrap_or("").trim();
    let base = base.strip_prefix('-').unwrap_or(base);
    if base.is_empty() {
        None
    } else {
        Some(sys::sanitize_display(base))
    }
}

/// Sanitize a variable value for display and JSON: control
/// characters become spaces, length is capped.
fn clean_value(raw: &str) -> String {
    let clean = sys::sanitize_display(raw);
    if clean.chars().count() > MAX_VALUE_CHARS {
        let capped: String = clean.chars().take(MAX_VALUE_CHARS).collect();
        format!("{}...", capped)
    } else {
        clean
    }
}

/// Home-relative display form: "~/.bashrc" for a file under
/// home, the real path otherwise.
fn display_path(path: &str, home: Option<&str>) -> String {
    if let Some(home) = home {
        let home = home.trim_end_matches('/');
        if path == home {
            return "~".to_string();
        }
        if let Some(rest) = path.strip_prefix(home).and_then(|r| r.strip_prefix('/')) {
            return format!("~/{}", rest);
        }
    }
    path.to_string()
}

fn var_value<'a>(vars: &'a [(String, Option<String>)], name: &str) -> Option<&'a str> {
    vars.iter()
        .find(|(n, _)| n == name)
        .and_then(|(_, v)| v.as_deref())
}

fn resolve_xdg(
    vars: &[(String, Option<String>)],
    home: Option<&str>,
    probes: &EnvProbes,
) -> (Vec<XdgDir>, Vec<String>) {
    // (name, variable, default suffix under home)
    let specs: [(&str, &str, Option<&str>); 5] = [
        ("config", "XDG_CONFIG_HOME", Some(".config")),
        ("data", "XDG_DATA_HOME", Some(".local/share")),
        ("cache", "XDG_CACHE_HOME", Some(".cache")),
        ("state", "XDG_STATE_HOME", Some(".local/state")),
        ("runtime", "XDG_RUNTIME_DIR", None),
    ];
    let mut dirs = Vec::new();
    let mut ignored_relative: Vec<String> = Vec::new();
    for (name, variable, suffix) in specs {
        let raw = var_value(vars, variable);
        let (path, source): (Option<String>, &'static str) = match raw {
            Some(v) if v.starts_with('/') => (Some(v.to_string()), "environment"),
            Some(v) if !v.is_empty() => {
                // The XDG specification says relative values
                // are ignored; the default applies.
                ignored_relative.push(variable.to_string());
                (default_xdg(home, suffix), "default")
            }
            _ => match suffix {
                Some(_) => (default_xdg(home, suffix), "default"),
                None => (None, "unset"),
            },
        };
        let (exists, mode) = match &path {
            Some(p) => match (probes.dir_mode)(p) {
                Some(m) => (true, Some(format!("{:04o}", m))),
                None => (false, None),
            },
            None => (false, None),
        };
        dirs.push(XdgDir {
            name: name.to_string(),
            variable: variable.to_string(),
            path: path.as_deref().map(|p| display_path(p, home)),
            source: source.to_string(),
            exists,
            mode,
        });
    }
    (dirs, ignored_relative)
}

fn default_xdg(home: Option<&str>, suffix: Option<&str>) -> Option<String> {
    match (home, suffix) {
        (Some(home), Some(suffix)) => Some(format!("{}/{}", home.trim_end_matches('/'), suffix)),
        _ => None,
    }
}

/// Default permissions for new files and folders under a
/// umask: files start from 0666, folders from 0777.
fn default_modes(umask: u32) -> (String, String) {
    (
        format!("{:04o}", 0o666 & !umask & 0o777),
        format!("{:04o}", 0o777 & !umask & 0o777),
    )
}

pub fn collect_from(input: EnvInput, options: &EnvOptions, probes: &EnvProbes) -> EnvReport {
    let now = input.now_unix;
    let analysis = analyze_path(input.path_var.as_deref(), options.top, true, probes);

    let shell_env_raw = var_value(&input.vars, "SHELL").map(|v| v.to_string());
    let shell_name = shell_env_raw.as_deref().and_then(shell_program_name);
    let shell_exists = match shell_env_raw.as_deref() {
        Some(v) if v.starts_with('/') => Some((probes.file_exists)(v)),
        _ => None,
    };
    let login_shell_name = input.login_shell.as_deref().and_then(shell_program_name);
    let matches = match (&shell_name, &login_shell_name) {
        (Some(a), Some(b)) => Some(a == b),
        _ => None,
    };
    let shell = ShellInfo {
        shell_env: shell_env_raw.as_deref().map(clean_value),
        shell_name,
        shell_exists,
        login_shell: input.login_shell.as_deref().map(clean_value),
        login_shell_name,
        matches,
    };

    let mut startup_files: Vec<StartupFile> = Vec::new();
    for (path, scope) in input.startup_candidates.iter().take(MAX_STARTUP_FILES) {
        let (exists, size_bytes, symlink) = match (probes.file_size)(path) {
            Some((size, symlink)) => (true, size, symlink),
            None => (false, None, false),
        };
        startup_files.push(StartupFile {
            path: display_path(path, input.home.as_deref()),
            scope: (*scope).to_string(),
            exists,
            size_bytes,
            symlink,
        });
    }
    let startup_present = startup_files.iter().filter(|f| f.exists).count();

    let variables: Vec<EnvVariable> = ALLOWED_VARS
        .iter()
        .map(|(name, meaning)| EnvVariable {
            name: (*name).to_string(),
            value: var_value(&input.vars, name).map(clean_value),
            meaning: (*meaning).to_string(),
        })
        .collect();

    let (xdg_dirs, ignored_relative) = resolve_xdg(&input.vars, input.home.as_deref(), probes);

    let (umask_text, file_mode, dir_mode) = match input.umask {
        Some(u) => {
            let (f, d) = default_modes(u);
            (Some(format!("{:04o}", u & 0o777)), Some(f), Some(d))
        }
        None => (None, None, None),
    };

    let summary = EnvSummary {
        path_state: analysis.state,
        path_entries: analysis.entries.len(),
        path_missing: analysis
            .entries
            .iter()
            .filter(|e| e.kind == PathEntryKind::Absolute && e.is_directory != Some(true))
            .count(),
        path_duplicates: analysis
            .entries
            .iter()
            .filter(|e| e.duplicate_of.is_some())
            .count(),
        path_risks: analysis.entries.iter().filter(|e| entry_is_risk(e)).count(),
        shadowed_commands: analysis.shadowed_total,
        startup_files_present: startup_present,
        umask: umask_text,
        default_file_mode: file_mode,
        default_dir_mode: dir_mode,
    };

    let mut unavailable: Vec<String> = Vec::new();
    if input.home.is_none() {
        unavailable.push(
            "startup files and default XDG folders: no safe home folder could be resolved"
                .to_string(),
        );
    }
    if input.login_shell.is_none() {
        unavailable.push("login shell: the account record could not be read".to_string());
    }
    if input.umask.is_none() {
        unavailable.push("umask: the kernel status record could not be read".to_string());
    }

    let (verdict, notes) = assess(
        &analysis,
        &shell,
        &startup_files,
        &xdg_dirs,
        &ignored_relative,
        &input.vars,
        input.umask,
    );

    let hidden_path_entries =
        analysis.hidden_entries + analysis.entries.len().saturating_sub(MAX_PATH_ENTRIES);
    let mut path_entries = analysis.entries;
    path_entries.truncate(MAX_PATH_ENTRIES);

    EnvReport {
        schema_version: 1,
        generated_at_unix: now,
        generated_at: sys::format_datetime_z(now),
        verdict,
        notes,
        summary,
        shell,
        path_entries,
        hidden_path_entries,
        shadowed: analysis.shadowed,
        hidden_shadowed: analysis.hidden_shadowed,
        startup_files,
        variables,
        xdg_dirs,
        unavailable,
    }
}

fn note(level: NoteLevel, text: String) -> Note {
    Note { level, text }
}

/// Startup file names each shell reads, for the "no startup
/// file" read. Matched by file name so ZDOTDIR copies count.
fn shell_startup_names(shell: &str) -> &'static [&'static str] {
    match shell {
        "bash" => &[".bashrc", ".bash_profile", ".bash_login", ".profile"],
        "zsh" => &[".zshenv", ".zprofile", ".zshrc", ".zlogin"],
        "fish" => &["config.fish"],
        "sh" | "dash" | "ash" => &[".profile"],
        _ => &[],
    }
}

fn assess(
    analysis: &PathAnalysis,
    shell: &ShellInfo,
    startup_files: &[StartupFile],
    xdg_dirs: &[XdgDir],
    ignored_relative: &[String],
    vars: &[(String, Option<String>)],
    umask: Option<u32>,
) -> (String, Vec<Note>) {
    let mut notes: Vec<Note> = Vec::new();

    match analysis.state {
        PathState::Unset => notes.push(note(
            NoteLevel::Look,
            "PATH is not set in the environment the clinic was started from, so command lookup falls back to a built-in default that may not match your shell. Set PATH in your shell startup file; `clinic env` lists those files below.".to_string(),
        )),
        PathState::Empty => notes.push(note(
            NoteLevel::Look,
            "PATH is set but empty, so the shell searches only the current folder. Set PATH in your shell startup file, for example to /usr/local/bin:/usr/bin:/bin plus your own bin folder.".to_string(),
        )),
        PathState::Present => {}
    }

    let current_dir: Vec<&PathEntry> = analysis
        .entries
        .iter()
        .filter(|e| e.kind != PathEntryKind::Absolute)
        .collect();
    if !current_dir.is_empty() {
        let named: Vec<String> = current_dir
            .iter()
            .take(3)
            .map(|e| {
                if e.kind == PathEntryKind::Empty {
                    format!("#{} (empty entry)", e.position)
                } else {
                    format!("#{} ({})", e.position, e.entry)
                }
            })
            .collect();
        notes.push(note(
            NoteLevel::Look,
            format!(
                "PATH searches the current folder ({}). A program planted in the folder you happen to be in can run under a trusted command name. Remove the empty or relative entry from PATH in your shell startup file; an empty entry comes from a leading, trailing, or doubled colon.",
                named.join(", ")
            ),
        ));
    }

    let writable: Vec<&PathEntry> = analysis
        .entries
        .iter()
        .filter(|e| e.world_writable == Some(true))
        .collect();
    if !writable.is_empty() {
        let named: Vec<String> = writable
            .iter()
            .take(3)
            .map(|e| format!("{} (#{})", e.entry, e.position))
            .collect();
        notes.push(note(
            NoteLevel::Look,
            format!(
                "Anyone can write into {} PATH folder(s): {}. A program planted there runs when you type its name, if no earlier folder provides it. Remove the write permission for others (chmod o-w) or take the folder out of PATH.",
                writable.len(),
                named.join(", ")
            ),
        ));
    }

    let missing: Vec<&PathEntry> = analysis
        .entries
        .iter()
        .filter(|e| e.kind == PathEntryKind::Absolute && e.is_directory != Some(true))
        .collect();
    if !missing.is_empty() {
        let named: Vec<String> = missing
            .iter()
            .take(3)
            .map(|e| format!("{} (#{})", e.entry, e.position))
            .collect();
        notes.push(note(
            NoteLevel::Watch,
            format!(
                "{} PATH entry(ies) name folders that are not there: {}. Harmless, but commands installed there will not be found; the entry is usually a leftover from software that moved.",
                missing.len(),
                named.join(", ")
            ),
        ));
    }

    let duplicates = analysis
        .entries
        .iter()
        .filter(|e| e.duplicate_of.is_some())
        .count();
    if duplicates > 0 {
        notes.push(note(
            NoteLevel::Watch,
            format!(
                "PATH lists the same folder more than once ({} repeat(s)). Harmless, and common when startup files layer, but the repeats do nothing: the first copy already wins.",
                duplicates
            ),
        ));
    }

    if analysis.shadowed_total > 0 {
        let examples: Vec<String> = analysis
            .shadowed
            .iter()
            .take(3)
            .map(|s| format!("{} ({} wins)", s.name, s.winner))
            .collect();
        notes.push(note(
            NoteLevel::Watch,
            format!(
                "{} command(s) exist in more than one PATH folder, so the first copy wins and the rest never run under that name: {}. Often deliberate (your own build ahead of the system one); worth knowing when a command behaves like a different version than expected.",
                analysis.shadowed_total,
                examples.join(", ")
            ),
        ));
    }

    if analysis.state == PathState::Present
        && current_dir.is_empty()
        && writable.is_empty()
        && missing.is_empty()
        && duplicates == 0
    {
        notes.push(note(
            NoteLevel::Good,
            format!(
                "PATH reads clean: {} folder(s), every one present, none writable by others, no repeats.",
                analysis.entries.len()
            ),
        ));
    }

    if shell.shell_exists == Some(false) {
        notes.push(note(
            NoteLevel::Look,
            format!(
                "SHELL points at {}, which does not exist. Programs that start your shell (terminals, editors, build tools) will fail until SHELL names an installed shell.",
                shell.shell_env.as_deref().unwrap_or("an unknown program")
            ),
        ));
    }
    if shell.matches == Some(false) {
        notes.push(note(
            NoteLevel::Watch,
            format!(
                "Your login shell is {} but SHELL says {}. Programs that spawn $SHELL will use {}; the mismatch usually comes from a session started without a login shell (a bare su, a service, or a terminal setting).",
                shell.login_shell_name.as_deref().unwrap_or("unknown"),
                shell.shell_name.as_deref().unwrap_or("unknown"),
                shell.shell_name.as_deref().unwrap_or("the SHELL value")
            ),
        ));
    }

    let lang_set = var_value(vars, "LANG").is_some_and(|v| !v.is_empty());
    let lc_all_set = var_value(vars, "LC_ALL").is_some_and(|v| !v.is_empty());
    if !lang_set && !lc_all_set {
        notes.push(note(
            NoteLevel::Watch,
            "Neither LANG nor LC_ALL is set, so programs fall back to the C locale (English messages, byte-wise sorting). Set LANG in your shell startup file or session settings; the checkup's time-locale check covers whether the locale is generated.".to_string(),
        ));
    }

    if !ignored_relative.is_empty() {
        notes.push(note(
            NoteLevel::Watch,
            format!(
                "{} holds a relative path, which the XDG specification says to ignore, so the default folder applies instead. Use an absolute path if you meant to move the folder.",
                ignored_relative.join(", ")
            ),
        ));
    }
    if let Some(runtime) = xdg_dirs.iter().find(|d| d.name == "runtime") {
        if runtime.source == "unset" {
            notes.push(note(
                NoteLevel::Watch,
                "XDG_RUNTIME_DIR is not set. Session programs that keep sockets there (audio, portals, keyrings) may fall back or fail; a login session normally sets it, so its absence usually means this shell started outside a session.".to_string(),
            ));
        } else if !runtime.exists {
            notes.push(note(
                NoteLevel::Watch,
                "XDG_RUNTIME_DIR names a folder that is not there. Session programs that keep sockets there (audio, portals, keyrings) may fail until the folder exists; logging out and back in recreates it.".to_string(),
            ));
        } else if let Some(mode) = &runtime.mode {
            if u32::from_str_radix(mode, 8).is_ok_and(|m| m & 0o077 != 0) {
                notes.push(note(
                    NoteLevel::Look,
                    format!(
                        "The runtime folder is {} instead of 0700, so other users can reach the session sockets inside it. It should be private to you: chmod 700 on the folder, and check why the session created it open.",
                        mode
                    ),
                ));
            }
        }
    }

    if let Some(u) = umask {
        let (file_mode, dir_mode) = default_modes(u);
        if u & 0o002 == 0 {
            notes.push(note(
                NoteLevel::Look,
                format!(
                    "New files start writable by everyone (umask {:04o}: files {}, folders {}). Anything you create is open to every local user until you tighten it. A umask of 0022 is the usual setting; it is set in your shell startup file or session defaults.",
                    u & 0o777,
                    file_mode,
                    dir_mode
                ),
            ));
        } else if u & 0o020 == 0 {
            notes.push(note(
                NoteLevel::Watch,
                format!(
                    "New files start writable by your group (umask {:04o}: files {}, folders {}). On systems with a private group per user this is the normal setup; with a shared group it means group members can edit your new files.",
                    u & 0o777,
                    file_mode,
                    dir_mode
                ),
            ));
        }
    }

    let effective_shell = shell
        .shell_name
        .as_deref()
        .or(shell.login_shell_name.as_deref());
    if let Some(name) = effective_shell {
        let wanted = shell_startup_names(name);
        if !wanted.is_empty() {
            let found = startup_files.iter().any(|f| {
                f.exists
                    && f.scope == "home"
                    && wanted.contains(&f.path.rsplit('/').next().unwrap_or(""))
            });
            if !found {
                notes.push(note(
                    NoteLevel::Watch,
                    format!(
                        "No startup file for {} was found in your home folder (looked for {}). PATH and variable changes usually go in one of those files; without one, every terminal starts from the system defaults.",
                        name,
                        wanted.join(", ")
                    ),
                ));
            }
        }
    }

    let verdict = if notes.iter().any(|n| n.level == NoteLevel::Look) {
        "Worth a look"
    } else {
        "All quiet"
    };
    (verdict.to_string(), notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(mode: u32, canonical: &str, executables: &[&str]) -> DirProbe {
        DirProbe {
            exists: true,
            is_directory: true,
            mode: Some(mode),
            symlink: false,
            canonical: Some(canonical.to_string()),
            executables: executables.iter().map(|s| s.to_string()).collect(),
            truncated: false,
            readable: true,
        }
    }

    fn probes() -> EnvProbes<'static> {
        EnvProbes {
            probe_dir: &|path: &str, _scan: bool| match path {
                "/usr/bin" => dir(0o755, "/usr/bin", &["ls", "python3", "sh"]),
                "/bin" => DirProbe {
                    symlink: true,
                    ..dir(0o755, "/usr/bin", &["ls", "python3", "sh"])
                },
                "/home/mehdi/.local/bin" => {
                    dir(0o755, "/home/mehdi/.local/bin", &["python3", "clinic"])
                }
                "/home/mehdi/bin" => dir(0o777, "/home/mehdi/bin", &["deploy"]),
                "/opt/tools" => dir(0o775, "/opt/tools", &["deploy"]),
                "/gone" => DirProbe::default(),
                "/etc/hosts" => DirProbe {
                    exists: true,
                    is_directory: false,
                    mode: Some(0o644),
                    ..DirProbe::default()
                },
                _ => DirProbe::default(),
            },
            file_exists: &|path: &str| path == "/bin/bash",
            file_size: &|path: &str| match path {
                "/home/mehdi/.bashrc" => Some((Some(2048), false)),
                "/home/mehdi/.profile" => Some((Some(512), true)),
                "/etc/profile" => Some((Some(1024), false)),
                _ => None,
            },
            dir_mode: &|path: &str| match path {
                "/home/mehdi/.config" => Some(0o755),
                "/run/user/1000" => Some(0o700),
                _ => None,
            },
        }
    }

    fn vars(pairs: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
        ALLOWED_VARS
            .iter()
            .map(|(name, _)| {
                let value = pairs
                    .iter()
                    .find(|(n, _)| n == name)
                    .and_then(|(_, v)| v.map(|s| s.to_string()));
                ((*name).to_string(), value)
            })
            .collect()
    }

    fn input(path: Option<&str>) -> EnvInput {
        EnvInput {
            now_unix: 1_796_601_600,
            path_var: path.map(|s| s.to_string()),
            home: Some("/home/mehdi".to_string()),
            login_shell: Some("/bin/bash".to_string()),
            umask: Some(0o022),
            vars: vars(&[
                ("HOME", Some("/home/mehdi")),
                ("SHELL", Some("/bin/bash")),
                ("LANG", Some("en_US.UTF-8")),
                ("XDG_RUNTIME_DIR", Some("/run/user/1000")),
            ]),
            startup_candidates: vec![
                ("/home/mehdi/.bashrc".to_string(), "home"),
                ("/home/mehdi/.profile".to_string(), "home"),
                ("/home/mehdi/.zshrc".to_string(), "home"),
                ("/etc/profile".to_string(), "system"),
            ],
        }
    }

    #[test]
    fn clean_path_reads_all_quiet() {
        let report = collect_from(
            input(Some("/home/mehdi/.local/bin:/usr/bin")),
            &EnvOptions::default(),
            &probes(),
        );
        assert_eq!(report.verdict, "All quiet");
        assert_eq!(report.summary.path_state, PathState::Present);
        assert_eq!(report.summary.path_entries, 2);
        assert_eq!(report.summary.path_risks, 0);
        assert_eq!(report.summary.path_missing, 0);
        // python3 in .local/bin shadows /usr/bin.
        assert_eq!(report.summary.shadowed_commands, 1);
        assert_eq!(report.shadowed[0].name, "python3");
        assert_eq!(report.shadowed[0].winner, "/home/mehdi/.local/bin");
        assert_eq!(report.shadowed[0].shadowed_in, vec!["/usr/bin".to_string()]);
        assert!(report.notes.iter().any(|n| n.level == NoteLevel::Good));
        assert!(report.notes.iter().any(|n| n.text.contains("python3")));
        assert_eq!(report.shell.matches, Some(true));
        assert_eq!(report.shell.shell_exists, Some(true));
        assert_eq!(report.summary.umask.as_deref(), Some("0022"));
        assert_eq!(report.summary.default_file_mode.as_deref(), Some("0644"));
        assert_eq!(report.summary.default_dir_mode.as_deref(), Some("0755"));
        assert_eq!(report.summary.startup_files_present, 3);
        assert!(report.unavailable.is_empty());
    }

    #[test]
    fn empty_and_relative_entries_are_risks() {
        let report = collect_from(
            input(Some(":/usr/bin:bin:.")),
            &EnvOptions::default(),
            &probes(),
        );
        assert_eq!(report.verdict, "Worth a look");
        assert_eq!(report.path_entries[0].kind, PathEntryKind::Empty);
        assert_eq!(report.path_entries[2].kind, PathEntryKind::Relative);
        assert_eq!(report.path_entries[3].kind, PathEntryKind::Relative);
        assert!(report.path_entries[0].exists.is_none());
        assert!(report.path_entries[0].executable_count.is_none());
        assert_eq!(report.summary.path_risks, 3);
        assert!(report
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Look && n.text.contains("current folder")));
    }

    #[test]
    fn world_writable_folder_is_a_risk() {
        let report = collect_from(
            input(Some("/home/mehdi/bin:/usr/bin")),
            &EnvOptions::default(),
            &probes(),
        );
        assert_eq!(report.verdict, "Worth a look");
        assert_eq!(report.path_entries[0].world_writable, Some(true));
        assert_eq!(report.path_entries[0].mode.as_deref(), Some("0777"));
        assert_eq!(report.summary.path_risks, 1);
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("Anyone can write")));
    }

    #[test]
    fn unset_and_empty_path_are_named() {
        let report = collect_from(input(None), &EnvOptions::default(), &probes());
        assert_eq!(report.summary.path_state, PathState::Unset);
        assert_eq!(report.verdict, "Worth a look");
        assert!(report.notes[0].text.contains("PATH is not set"));

        let report = collect_from(input(Some("")), &EnvOptions::default(), &probes());
        assert_eq!(report.summary.path_state, PathState::Empty);
        assert!(report.notes[0].text.contains("set but empty"));
    }

    #[test]
    fn duplicates_and_aliases_do_not_shadow_themselves() {
        let report = collect_from(
            input(Some("/usr/bin:/bin:/usr/bin/")),
            &EnvOptions::default(),
            &probes(),
        );
        assert_eq!(report.summary.path_duplicates, 1);
        assert_eq!(report.path_entries[2].duplicate_of, Some(1));
        assert_eq!(
            report.path_entries[1].canonical.as_deref(),
            Some("/usr/bin")
        );
        assert!(report.path_entries[1].symlink);
        // /bin is the same folder as /usr/bin: no shadowing.
        assert_eq!(report.summary.shadowed_commands, 0);
        assert_eq!(report.verdict, "All quiet");
    }

    #[test]
    fn missing_and_file_entries_are_watch_only() {
        let report = collect_from(
            input(Some("/gone:/etc/hosts:/usr/bin")),
            &EnvOptions::default(),
            &probes(),
        );
        assert_eq!(report.summary.path_missing, 2);
        assert_eq!(report.summary.path_risks, 0);
        assert_eq!(report.verdict, "All quiet");
        assert_eq!(report.path_entries[0].exists, Some(false));
        assert_eq!(report.path_entries[1].is_directory, Some(false));
        assert!(report
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Watch && n.text.contains("not there")));
    }

    #[test]
    fn shadowing_caps_and_counts() {
        let analysis = analyze_path(
            Some("/home/mehdi/.local/bin:/opt/tools:/usr/bin"),
            1,
            true,
            &probes(),
        );
        // deploy: /opt/tools wins over nothing earlier; python3
        // shadowed once. Only python3 is shadowed here.
        assert_eq!(analysis.shadowed_total, 1);
        let analysis = analyze_path(
            Some("/home/mehdi/bin:/opt/tools:/home/mehdi/.local/bin:/usr/bin"),
            1,
            true,
            &probes(),
        );
        assert_eq!(analysis.shadowed_total, 2);
        assert_eq!(analysis.shadowed.len(), 1);
        assert_eq!(analysis.hidden_shadowed, 1);
        assert_eq!(analysis.shadowed[0].name, "deploy");
        assert_eq!(analysis.shadowed[0].winner, "/home/mehdi/bin");
    }

    #[test]
    fn check_scan_skips_listings_but_judges_folders() {
        let analysis = analyze_path(Some("/home/mehdi/bin:/usr/bin"), 0, false, &probes());
        assert_eq!(analysis.entries[0].world_writable, Some(true));
        assert!(entry_is_risk(&analysis.entries[0]));
        assert!(!entry_is_risk(&analysis.entries[1]));
    }

    #[test]
    fn shell_mismatch_and_missing_shell_are_named() {
        let mut inp = input(Some("/usr/bin"));
        inp.vars = vars(&[
            ("SHELL", Some("/bin/zsh")),
            ("LANG", Some("en_US.UTF-8")),
            ("XDG_RUNTIME_DIR", Some("/run/user/1000")),
        ]);
        let report = collect_from(inp, &EnvOptions::default(), &probes());
        assert_eq!(report.shell.matches, Some(false));
        assert_eq!(report.shell.shell_exists, Some(false));
        assert_eq!(report.verdict, "Worth a look");
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("does not exist")));
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("login shell is bash")));
    }

    #[test]
    fn umask_reads_in_plain_words() {
        assert_eq!(parse_umask("Name:\tclinic\nUmask:\t0022\n"), Some(0o022));
        assert_eq!(parse_umask("Name:\tclinic\n"), None);
        let (f, d) = default_modes(0o077);
        assert_eq!((f.as_str(), d.as_str()), ("0600", "0700"));

        let mut inp = input(Some("/usr/bin"));
        inp.umask = Some(0o000);
        let report = collect_from(inp, &EnvOptions::default(), &probes());
        assert_eq!(report.verdict, "Worth a look");
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("writable by everyone")));

        let mut inp = input(Some("/usr/bin"));
        inp.umask = Some(0o002);
        let report = collect_from(inp, &EnvOptions::default(), &probes());
        assert_eq!(report.verdict, "All quiet");
        assert!(report
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Watch && n.text.contains("private group")));
    }

    #[test]
    fn xdg_defaults_relative_and_runtime() {
        let mut inp = input(Some("/usr/bin"));
        inp.vars = vars(&[
            ("SHELL", Some("/bin/bash")),
            ("LANG", Some("en_US.UTF-8")),
            ("XDG_CONFIG_HOME", Some("relative/config")),
            ("XDG_RUNTIME_DIR", Some("/run/user/1000")),
        ]);
        let report = collect_from(inp, &EnvOptions::default(), &probes());
        let config = report.xdg_dirs.iter().find(|d| d.name == "config").unwrap();
        assert_eq!(config.source, "default");
        assert_eq!(config.path.as_deref(), Some("~/.config"));
        assert!(config.exists);
        assert_eq!(config.mode.as_deref(), Some("0755"));
        let runtime = report
            .xdg_dirs
            .iter()
            .find(|d| d.name == "runtime")
            .unwrap();
        assert_eq!(runtime.source, "environment");
        assert_eq!(runtime.mode.as_deref(), Some("0700"));
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("XDG_CONFIG_HOME holds a relative path")));
        assert_eq!(report.verdict, "All quiet");
    }

    #[test]
    fn runtime_folder_open_to_others_is_a_look() {
        let probes = EnvProbes {
            dir_mode: &|path: &str| match path {
                "/run/user/1000" => Some(0o755),
                _ => None,
            },
            ..probes()
        };
        let report = collect_from(input(Some("/usr/bin")), &EnvOptions::default(), &probes);
        assert_eq!(report.verdict, "Worth a look");
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("instead of 0700")));
    }

    #[test]
    fn variables_stay_inside_the_allowlist() {
        let report = collect_from(input(Some("/usr/bin")), &EnvOptions::default(), &probes());
        let names: Vec<&str> = report.variables.iter().map(|v| v.name.as_str()).collect();
        let allowed: Vec<&str> = ALLOWED_VARS.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, allowed);
        assert!(!names.contains(&"AWS_SECRET_ACCESS_KEY"));
        // Unset variables are null, set-but-empty stay empty.
        let mut inp = input(Some("/usr/bin"));
        inp.vars = vars(&[("EDITOR", Some("")), ("SHELL", Some("/bin/bash"))]);
        let report = collect_from(inp, &EnvOptions::default(), &probes());
        let editor = report
            .variables
            .iter()
            .find(|v| v.name == "EDITOR")
            .unwrap();
        assert_eq!(editor.value.as_deref(), Some(""));
        let visual = report
            .variables
            .iter()
            .find(|v| v.name == "VISUAL")
            .unwrap();
        assert!(visual.value.is_none());
        // Control characters never reach the report.
        let cleaned = clean_value("a\u{1b}[31mb");
        assert!(!cleaned.contains('\u{1b}'));
    }

    #[test]
    fn startup_files_report_sizes_never_contents() {
        let report = collect_from(input(Some("/usr/bin")), &EnvOptions::default(), &probes());
        let bashrc = report
            .startup_files
            .iter()
            .find(|f| f.path == "~/.bashrc")
            .unwrap();
        assert!(bashrc.exists);
        assert_eq!(bashrc.size_bytes, Some(2048));
        let profile = report
            .startup_files
            .iter()
            .find(|f| f.path == "~/.profile")
            .unwrap();
        assert!(profile.symlink);
        let zshrc = report
            .startup_files
            .iter()
            .find(|f| f.path == "~/.zshrc")
            .unwrap();
        assert!(!zshrc.exists);
        assert!(zshrc.size_bytes.is_none());
    }

    #[test]
    fn missing_startup_file_for_the_shell_is_a_watch() {
        let probes = EnvProbes {
            file_size: &|_: &str| None,
            ..probes()
        };
        let report = collect_from(input(Some("/usr/bin")), &EnvOptions::default(), &probes);
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("No startup file for bash")));
    }

    #[test]
    fn no_home_names_the_gap() {
        let mut inp = input(Some("/usr/bin"));
        inp.home = None;
        inp.startup_candidates = vec![("/etc/profile".to_string(), "system")];
        let report = collect_from(inp, &EnvOptions::default(), &probes());
        assert!(report
            .unavailable
            .iter()
            .any(|u| u.contains("no safe home folder")));
        let config = report.xdg_dirs.iter().find(|d| d.name == "config").unwrap();
        assert!(config.path.is_none());
    }

    #[test]
    fn split_path_matches_shell_rules() {
        assert_eq!(split_path("/a:/b"), vec!["/a", "/b"]);
        assert_eq!(split_path(":/a:"), vec!["", "/a", ""]);
        assert_eq!(split_path("/a::/b"), vec!["/a", "", "/b"]);
        assert_eq!(entry_kind(""), PathEntryKind::Empty);
        assert_eq!(entry_kind("."), PathEntryKind::Relative);
        assert_eq!(entry_kind("./bin"), PathEntryKind::Relative);
        assert_eq!(entry_kind("/usr/bin"), PathEntryKind::Absolute);
    }
}
