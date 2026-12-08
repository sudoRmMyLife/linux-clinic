//! `clinic startup`: what starts when you log in, explained.
//!
//! The jobs tool explains work on a schedule and the services
//! tool explains systemd services, including the user-session
//! ones that start at login. Neither reads the other login
//! mechanism every desktop uses: autostart entries, the
//! `.desktop` files in the XDG autostart folders. When login
//! feels slow, a tray program appears from nowhere, or an app
//! that used to start by itself stopped, the answer usually
//! lives in one of those small files.
//!
//! The report follows the autostart rules the desktops
//! follow. Your own folder wins over the system folders file
//! by file: a file with the same name replaces the system
//! one, and a copy marked `Hidden=true` is the standard way
//! to switch a system entry off. Entries limited to another
//! desktop (`OnlyShowIn`, `NotShowIn`) do not start here.
//! An entry whose program no longer exists starts nothing,
//! silently, every login; those are the entries worth a
//! look, and this tool names them.
//!
//! The report only reads the entry files. It never runs the
//! programs they name, and it changes nothing: turning an
//! entry off stays a desktop settings choice, and the
//! report says how that choice is recorded.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::sys;
use crate::vitals::{Note, NoteLevel};

/// Autostart files examined per folder at most.
const MAX_FILES_PER_DIR: usize = 500;
/// Entries kept in the report at most.
const MAX_ENTRIES: usize = 200;
/// Entry file read cap, so a crafted file cannot make the
/// report allocate without bound.
const FILE_CAP: u64 = 256 * 1024;
/// Exec lines and names are capped at this many characters.
const MAX_TEXT_CHARS: usize = 512;

#[derive(Debug, Clone, Copy)]
pub struct StartupOptions;

impl Default for StartupOptions {
    fn default() -> Self {
        StartupOptions
    }
}

/// What one autostart entry does at login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupStatus {
    /// The entry starts its program at login.
    Starts,
    /// The entry would start, but its program does not
    /// exist, so nothing happens at login.
    Broken,
    /// The entry is switched off: marked hidden, or the
    /// GNOME enabled flag is false.
    Disabled,
    /// The entry is limited to a different desktop and
    /// does not start in this one.
    OtherDesktop,
    /// A file with the same name in a folder that wins
    /// replaces this one, so this copy never runs.
    Shadowed,
    /// The file cannot be an autostart entry: not an
    /// application, or no command to run.
    Invalid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupEntry {
    /// File name without the `.desktop` ending. Entries
    /// with the same id in different folders are one entry:
    /// the first folder in precedence order wins.
    pub id: String,
    /// Display name from the entry, sanitized. Falls back
    /// to the id when the entry names nothing.
    pub name: String,
    /// The entry file, home folders in the ~ form.
    pub file: String,
    /// "user" for your own autostart folder, "system" for
    /// the shared ones.
    pub scope: String,
    pub status: StartupStatus,
    /// The command the entry runs, sanitized and capped.
    /// Null when the entry carries no Exec line.
    pub exec: Option<String>,
    /// The program the command starts, after the `env`
    /// wrapper and field codes are set aside. Null when no
    /// program could be read from the command.
    pub program: Option<String>,
    /// True when the program exists and can run. Null when
    /// the entry does not reach the program question:
    /// switched off, for another desktop, replaced, or
    /// invalid, and when a relative program path cannot be
    /// judged without a home folder.
    pub program_found: Option<bool>,
    /// True when the entry is marked `Hidden=true`, the
    /// standard switch-off marker.
    pub hidden: bool,
    /// The GNOME enabled flag when the entry carries one:
    /// false switches the entry off on GNOME desktops.
    /// Null when the flag is absent.
    pub gnome_enabled: Option<bool>,
    /// Desktops the entry is limited to (`OnlyShowIn`).
    /// Empty when it starts on every desktop.
    pub only_show_in: Vec<String>,
    /// Desktops the entry avoids (`NotShowIn`).
    pub not_show_in: Vec<String>,
    /// Login delay in seconds (`X-GNOME-Autostart-Delay`).
    /// Null when the entry starts right away.
    pub delay_seconds: Option<u64>,
    /// The winning file that replaces this one. Set only
    /// for shadowed entries.
    pub shadowed_by: Option<String>,
    /// What this entry does at login, in plain words.
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupDirectory {
    /// The folder, home folders in the ~ form.
    pub path: String,
    /// "user" or "system".
    pub scope: String,
    /// True when the folder exists. A missing autostart
    /// folder is a normal state and simply holds no
    /// entries.
    pub present: bool,
    /// True when the folder exists and could be listed.
    pub readable: bool,
    /// Autostart files found in the folder.
    pub files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupSummary {
    /// Folders searched, in precedence order.
    pub directories: usize,
    /// Autostart files found across all folders.
    pub files: usize,
    /// Entries that start a program at login.
    pub starts: usize,
    /// Entries whose program is missing.
    pub broken: usize,
    /// Entries switched off.
    pub disabled: usize,
    /// Entries limited to another desktop.
    pub other_desktop: usize,
    /// Files replaced by a same-named file that wins.
    pub shadowed: usize,
    /// Files that cannot be autostart entries.
    pub invalid: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupReport {
    /// JSON schema version for scripts and CI. Bumped only when a
    /// change breaks existing consumers; see docs/JSON.md.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub generated_at: String,
    /// One-line summary: "All quiet" or "Worth a look".
    pub verdict: String,
    pub notes: Vec<Note>,
    /// The desktop names read from XDG_CURRENT_DESKTOP, in
    /// order. Empty when the session names no desktop, for
    /// example over a bare SSH connection.
    pub current_desktops: Vec<String>,
    pub summary: StartupSummary,
    pub directories: Vec<StartupDirectory>,
    /// Entries by status group (starting, broken, invalid,
    /// switched off, other desktop, replaced), then by
    /// name. At most 200 listed; the rest are counted in
    /// `hidden_entries`.
    pub entries: Vec<StartupEntry>,
    pub hidden_entries: usize,
    /// Parts that could not be read on this system, with the
    /// reason.
    pub unavailable: Vec<String>,
}

fn default_schema_version() -> u32 {
    1
}

/// Inputs for `collect_from`, gathered by `collect_startup`
/// on a real machine and supplied directly by tests.
pub struct StartupInput {
    pub now_unix: u64,
    /// Trusted home folder, for the ~ display form. None
    /// when no safe home exists.
    pub home: Option<String>,
    /// Autostart folders in precedence order: path and
    /// scope ("user" first, then "system").
    pub dirs: Vec<(String, &'static str)>,
    /// Desktop names from XDG_CURRENT_DESKTOP.
    pub current_desktops: Vec<String>,
}

/// What listing one autostart folder found. A missing
/// folder is a normal state (many systems have no user
/// autostart folder at all) and reads as no entries; an
/// unreadable one is a gap the report names.
#[derive(Debug, Clone)]
pub enum DirListing {
    Missing,
    Unreadable,
    Files(Vec<String>),
}

/// Filesystem probes, injected so classification is testable
/// without touching real autostart folders.
pub struct StartupProbes<'a> {
    /// File names in one folder, or why there are none.
    pub list_dir: &'a dyn Fn(&str) -> DirListing,
    /// One entry file's text. None when it cannot be read.
    pub read_file: &'a dyn Fn(&str) -> Option<String>,
    /// True when a program exists and can run: an absolute
    /// path as itself, a name through the search path, a
    /// relative path against the home folder. None when
    /// the program cannot be judged.
    pub program_found: &'a dyn Fn(&str) -> Option<bool>,
}

pub fn collect_startup(options: &StartupOptions) -> StartupReport {
    let home = sys::home_dir_checked().map(|p| p.to_string_lossy().into_owned());
    let mut dirs: Vec<(String, &'static str)> = Vec::new();
    if let Some(config_home) = config_home(home.as_deref()) {
        dirs.push((format!("{}/autostart", config_home), "user"));
    }
    for base in config_dirs() {
        let dir = format!("{}/autostart", base);
        if !dirs.iter().any(|(d, _)| *d == dir) {
            dirs.push((dir, "system"));
        }
    }
    let current_desktops = std::env::var("XDG_CURRENT_DESKTOP")
        .map(|v| {
            v.split(':')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let input = StartupInput {
        now_unix: sys::now_unix(),
        home: home.clone(),
        dirs,
        current_desktops,
    };
    let probes = StartupProbes {
        list_dir: &list_dir_real,
        read_file: &|path: &str| sys::read_capped(std::path::Path::new(path), FILE_CAP),
        program_found: &|program: &str| program_found_real(program, home.as_deref()),
    };
    collect_from(input, options, &probes)
}

/// The per-user config folder: XDG_CONFIG_HOME when it is
/// absolute, the standard ~/.config otherwise, as the XDG
/// specification requires.
fn config_home(home: Option<&str>) -> Option<String> {
    if let Ok(value) = std::env::var("XDG_CONFIG_HOME") {
        if value.starts_with('/') {
            return Some(value.trim_end_matches('/').to_string());
        }
    }
    home.map(|h| format!("{}/.config", h.trim_end_matches('/')))
}

/// The shared config folders: XDG_CONFIG_DIRS absolute
/// entries in order, /etc/xdg when the variable names none.
fn config_dirs() -> Vec<String> {
    let mut dirs: Vec<String> = std::env::var("XDG_CONFIG_DIRS")
        .map(|v| {
            v.split(':')
                .filter(|s| s.starts_with('/'))
                .map(|s| s.trim_end_matches('/').to_string())
                .collect()
        })
        .unwrap_or_default();
    if dirs.is_empty() {
        dirs.push("/etc/xdg".to_string());
    }
    dirs
}

fn list_dir_real(path: &str) -> DirListing {
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return DirListing::Missing,
        Err(_) => return DirListing::Unreadable,
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.ends_with(".desktop").then_some(name)
        })
        .collect();
    names.sort();
    DirListing::Files(names)
}

fn program_found_real(program: &str, home: Option<&str>) -> Option<bool> {
    use std::os::unix::fs::PermissionsExt;
    let runnable = |path: &std::path::Path| {
        std::fs::metadata(path)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    };
    if program.starts_with('/') {
        return Some(runnable(std::path::Path::new(program)));
    }
    if program.contains('/') {
        // A relative path runs from the desktop's working
        // folder, which is the home folder in practice.
        let home = home?;
        return Some(runnable(
            &std::path::Path::new(home).join(program.trim_start_matches("./")),
        ));
    }
    // A bare name is searched in PATH. Only absolute PATH
    // folders are judged: empty and relative entries depend
    // on the current folder, which a login desktop does not
    // share with this terminal.
    let path_var = std::env::var_os("PATH")?;
    for dir in path_var.to_string_lossy().split(':') {
        if dir.starts_with('/') && runnable(&std::path::Path::new(dir).join(program)) {
            return Some(true);
        }
    }
    Some(false)
}

/// One parsed entry file, before classification.
#[derive(Debug, Default)]
struct RawEntry {
    name: Option<String>,
    localized_name: Option<String>,
    entry_type: Option<String>,
    exec: Option<String>,
    try_exec: Option<String>,
    hidden: bool,
    gnome_enabled: Option<bool>,
    only_show_in: Vec<String>,
    not_show_in: Vec<String>,
    delay_seconds: Option<u64>,
}

fn parse_entry(text: &str) -> RawEntry {
    let mut raw = RawEntry::default();
    let mut in_entry_group = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(group) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            in_entry_group = group.trim() == "Desktop Entry";
            continue;
        }
        if !in_entry_group {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "Name" => raw.name = Some(value.to_string()),
            "Type" => raw.entry_type = Some(value.to_string()),
            "Exec" => raw.exec = Some(value.to_string()),
            "TryExec" => raw.try_exec = Some(value.to_string()),
            "Hidden" => raw.hidden = value.eq_ignore_ascii_case("true"),
            "X-GNOME-Autostart-enabled" => {
                raw.gnome_enabled = Some(value.eq_ignore_ascii_case("true"))
            }
            "OnlyShowIn" => raw.only_show_in = split_list(value),
            "NotShowIn" => raw.not_show_in = split_list(value),
            "X-GNOME-Autostart-Delay" => raw.delay_seconds = value.parse().ok(),
            _ => {
                if raw.localized_name.is_none() && key.starts_with("Name[") && key.ends_with(']') {
                    raw.localized_name = Some(value.to_string());
                }
            }
        }
    }
    raw
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Split an Exec line into arguments the way the desktop
/// entry format defines: double quotes group, backslash
/// escapes the next character inside quotes, and the field
/// codes (%f, %u, %i, ...) expand to file arguments an
/// autostart entry never receives, so they drop out.
fn exec_program(exec: &str) -> Option<String> {
    let args = split_exec(exec);
    let mut rest = args.as_slice();
    // An `env` wrapper sets variables for the real program:
    // skip it and its NAME=value assignments.
    if rest.first().map(|a| program_base(a)) == Some("env".to_string()) {
        rest = &rest[1..];
        while let Some(first) = rest.first() {
            if is_env_assignment(first) || first.starts_with('-') {
                rest = &rest[1..];
            } else {
                break;
            }
        }
    }
    rest.first().cloned()
}

fn split_exec(exec: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut chars = exec.chars().peekable();
    let mut quoted = false;
    let mut started = false;
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            '\\' if quoted => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
                started = true;
            }
            ' ' | '\t' if !quoted => {
                if started {
                    args.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            '%' if chars.peek().is_some() => {
                let code = chars.next().unwrap_or('%');
                if code == '%' {
                    current.push('%');
                    started = true;
                }
                // Other field codes name files or URLs the
                // autostart entry is not given; they expand
                // to nothing here.
            }
            _ => {
                current.push(c);
                started = true;
            }
        }
    }
    if started {
        args.push(current);
    }
    args.into_iter().filter(|a| !a.is_empty()).collect()
}

fn is_env_assignment(arg: &str) -> bool {
    let Some((name, _)) = arg.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(true)
}

fn program_base(program: &str) -> String {
    program.rsplit('/').next().unwrap_or(program).to_string()
}

fn cap_text(text: &str) -> String {
    let clean = sys::sanitize_display(text);
    if clean.chars().count() > MAX_TEXT_CHARS {
        let capped: String = clean.chars().take(MAX_TEXT_CHARS).collect();
        format!("{}...", capped)
    } else {
        clean
    }
}

fn display_path(path: &str, home: Option<&str>) -> String {
    if let Some(home) = home {
        let home = home.trim_end_matches('/');
        if let Some(rest) = path.strip_prefix(home) {
            if rest.is_empty() {
                return "~".to_string();
            }
            if rest.starts_with('/') {
                return format!("~{}", rest);
            }
        }
    }
    path.to_string()
}

fn status_rank(status: StartupStatus) -> usize {
    match status {
        StartupStatus::Starts => 0,
        StartupStatus::Broken => 1,
        StartupStatus::Invalid => 2,
        StartupStatus::Disabled => 3,
        StartupStatus::OtherDesktop => 4,
        StartupStatus::Shadowed => 5,
    }
}

pub fn collect_from(
    input: StartupInput,
    _options: &StartupOptions,
    probes: &StartupProbes,
) -> StartupReport {
    let mut unavailable: Vec<String> = Vec::new();
    let mut directories: Vec<StartupDirectory> = Vec::new();
    // id -> index of the winning entry in `entries`.
    let mut winners: HashMap<String, usize> = HashMap::new();
    // Winning entries first in discovery order; shadowed
    // files collect separately and merge before sorting.
    let mut entries: Vec<StartupEntry> = Vec::new();
    let mut shadowed: Vec<StartupEntry> = Vec::new();
    let mut files_total = 0usize;
    let mut hidden_entries = 0usize;

    for (dir, scope) in &input.dirs {
        let listed = (probes.list_dir)(dir);
        let mut files_here = 0usize;
        match &listed {
            DirListing::Files(names) => {
                let mut names: Vec<&String> = names
                    .iter()
                    .filter(|n| n.ends_with(".desktop") && !n.starts_with('.'))
                    .collect();
                names.sort();
                if names.len() > MAX_FILES_PER_DIR {
                    hidden_entries += names.len() - MAX_FILES_PER_DIR;
                    names.truncate(MAX_FILES_PER_DIR);
                }
                files_here = names.len();
                for name in names {
                    files_total += 1;
                    let id = name.trim_end_matches(".desktop").to_string();
                    let path = format!("{}/{}", dir.trim_end_matches('/'), name);
                    let display = display_path(&path, input.home.as_deref());
                    if let Some(&winner_idx) = winners.get(&id) {
                        let winner = &entries[winner_idx];
                        shadowed.push(StartupEntry {
                            id: id.clone(),
                            name: winner.name.clone(),
                            file: display,
                            scope: (*scope).to_string(),
                            status: StartupStatus::Shadowed,
                            exec: None,
                            program: None,
                            program_found: None,
                            hidden: false,
                            gnome_enabled: None,
                            only_show_in: Vec::new(),
                            not_show_in: Vec::new(),
                            delay_seconds: None,
                            shadowed_by: Some(winner.file.clone()),
                            reason: format!(
                                "Replaced by {}, which wins because its folder comes first. This copy never runs.",
                                winner.file
                            ),
                        });
                        continue;
                    }
                    let text = (probes.read_file)(&path);
                    let entry = classify(&id, display, scope, text.as_deref(), &input, probes);
                    winners.insert(id, entries.len());
                    entries.push(entry);
                }
            }
            DirListing::Missing => {
                // No folder, no entries: a normal state,
                // not a gap.
            }
            DirListing::Unreadable => {
                unavailable.push(format!(
                    "{} exists but could not be listed, so entries there are not counted.",
                    display_path(dir, input.home.as_deref())
                ));
            }
        }
        directories.push(StartupDirectory {
            path: display_path(dir, input.home.as_deref()),
            scope: (*scope).to_string(),
            present: !matches!(listed, DirListing::Missing),
            readable: matches!(listed, DirListing::Files(_)),
            files: files_here,
        });
    }

    entries.extend(shadowed);
    entries.sort_by(|a, b| {
        status_rank(a.status)
            .cmp(&status_rank(b.status))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
    if entries.len() > MAX_ENTRIES {
        hidden_entries += entries.len() - MAX_ENTRIES;
        entries.truncate(MAX_ENTRIES);
    }

    let count = |status: StartupStatus| entries.iter().filter(|e| e.status == status).count();
    let summary = StartupSummary {
        directories: directories.len(),
        files: files_total,
        starts: count(StartupStatus::Starts),
        broken: count(StartupStatus::Broken),
        disabled: count(StartupStatus::Disabled),
        other_desktop: count(StartupStatus::OtherDesktop),
        shadowed: count(StartupStatus::Shadowed),
        invalid: count(StartupStatus::Invalid),
    };

    let notes = build_notes(&entries, &summary, &input);
    let verdict = if notes.iter().any(|n| n.level == NoteLevel::Look) {
        "Worth a look".to_string()
    } else {
        "All quiet".to_string()
    };

    StartupReport {
        schema_version: 1,
        generated_at_unix: input.now_unix,
        generated_at: sys::format_datetime_z(input.now_unix),
        verdict,
        notes,
        current_desktops: input.current_desktops.clone(),
        summary,
        directories,
        entries,
        hidden_entries,
        unavailable,
    }
}

fn classify(
    id: &str,
    file: String,
    scope: &str,
    text: Option<&str>,
    input: &StartupInput,
    probes: &StartupProbes,
) -> StartupEntry {
    let base = StartupEntry {
        id: id.to_string(),
        name: id.to_string(),
        file: file.clone(),
        scope: scope.to_string(),
        status: StartupStatus::Invalid,
        exec: None,
        program: None,
        program_found: None,
        hidden: false,
        gnome_enabled: None,
        only_show_in: Vec::new(),
        not_show_in: Vec::new(),
        delay_seconds: None,
        shadowed_by: None,
        reason: String::new(),
    };
    let Some(text) = text else {
        return StartupEntry {
            reason: "The entry file could not be read, so the desktop skips it.".to_string(),
            ..base
        };
    };
    let raw = parse_entry(text);
    let name = cap_text(
        raw.name
            .as_deref()
            .or(raw.localized_name.as_deref())
            .unwrap_or(id),
    );
    let mut entry = StartupEntry {
        name,
        exec: raw.exec.as_deref().map(cap_text),
        hidden: raw.hidden,
        gnome_enabled: raw.gnome_enabled,
        only_show_in: raw.only_show_in.clone(),
        not_show_in: raw.not_show_in.clone(),
        delay_seconds: raw.delay_seconds.filter(|d| *d > 0),
        ..base
    };

    if let Some(kind) = &raw.entry_type {
        if !kind.eq_ignore_ascii_case("Application") {
            entry.reason = format!(
                "The entry declares Type={}, not an application, so the desktop does not autostart it.",
                cap_text(kind)
            );
            return entry;
        }
    }
    if raw.hidden {
        entry.status = StartupStatus::Disabled;
        entry.reason = if scope == "user" {
            "Switched off by your copy of this entry (Hidden=true). That marker is how desktops record turning a startup program off; deleting your copy would switch the system entry back on.".to_string()
        } else {
            "Switched off in the entry itself (Hidden=true), so it does not start at login."
                .to_string()
        };
        return entry;
    }
    if raw.gnome_enabled == Some(false) {
        entry.status = StartupStatus::Disabled;
        entry.reason =
            "Switched off by its GNOME enabled flag (X-GNOME-Autostart-enabled=false), so GNOME desktops skip it at login.".to_string();
        return entry;
    }
    if !input.current_desktops.is_empty() {
        let matches = |list: &[String]| {
            list.iter().any(|d| {
                input
                    .current_desktops
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(d))
            })
        };
        if !raw.only_show_in.is_empty() && !matches(&raw.only_show_in) {
            entry.status = StartupStatus::OtherDesktop;
            entry.reason = format!(
                "Limited to {} (OnlyShowIn), so it does not start in {}.",
                raw.only_show_in.join(", "),
                input.current_desktops.join(", ")
            );
            return entry;
        }
        if matches(&raw.not_show_in) {
            entry.status = StartupStatus::OtherDesktop;
            entry.reason = format!(
                "Marked to stay out of {} (NotShowIn), so it does not start in this desktop.",
                raw.not_show_in.join(", ")
            );
            return entry;
        }
    }
    let Some(exec) = raw.exec.as_deref().filter(|e| !e.trim().is_empty()) else {
        entry.reason =
            "The entry carries no Exec command, so there is nothing for the desktop to start."
                .to_string();
        return entry;
    };
    let program = exec_program(exec);
    entry.program = program.clone();
    let Some(program) = program else {
        entry.reason =
            "The Exec command names no program once its wrappers and field codes are set aside, so nothing starts.".to_string();
        return entry;
    };
    // TryExec is the program the desktop checks first: when
    // it is missing, the entry is skipped without a word.
    if let Some(try_exec) = raw.try_exec.as_deref().filter(|t| !t.trim().is_empty()) {
        let try_program = try_exec.trim().to_string();
        if (probes.program_found)(&try_program) == Some(false) {
            entry.status = StartupStatus::Broken;
            entry.program_found = Some(false);
            entry.reason = format!(
                "Its check program {} does not exist (TryExec), so the desktop silently skips this entry at every login. The program may have been uninstalled; removing the entry file ends the dead start.",
                cap_text(&try_program)
            );
            return entry;
        }
    }
    entry.program_found = (probes.program_found)(&program);
    match entry.program_found {
        Some(false) => {
            entry.status = StartupStatus::Broken;
            entry.reason = format!(
                "The program {} does not exist, so this entry starts nothing at login. The program may have been uninstalled or moved; removing the entry file ends the dead start.",
                cap_text(&program)
            );
        }
        Some(true) => {
            entry.status = StartupStatus::Starts;
            entry.reason = starts_reason(&entry, &program, input);
        }
        None => {
            entry.status = StartupStatus::Starts;
            entry.reason = format!(
                "Starts {} at login. The program path is relative and no home folder could be read, so its existence was not judged.",
                cap_text(&program)
            );
        }
    }
    entry
}

fn starts_reason(entry: &StartupEntry, program: &str, input: &StartupInput) -> String {
    let mut reason = format!("Starts {} at login.", cap_text(program));
    if let Some(delay) = entry.delay_seconds {
        reason.push_str(&format!(
            " It waits {} second{} after login before starting (a login delay the entry asks for).",
            delay,
            if delay == 1 { "" } else { "s" }
        ));
    }
    if !entry.only_show_in.is_empty() && input.current_desktops.is_empty() {
        reason.push_str(&format!(
            " It is limited to {}; the current desktop could not be read, so it is judged as starting.",
            entry.only_show_in.join(", ")
        ));
    }
    reason
}

fn build_notes(
    entries: &[StartupEntry],
    summary: &StartupSummary,
    input: &StartupInput,
) -> Vec<Note> {
    let mut notes = Vec::new();
    if summary.files == 0 {
        notes.push(Note {
            level: NoteLevel::Good,
            text: "No autostart entries were found: nothing extra starts when you log in. Systemd user services can still start at login; `clinic services` lists those.".to_string(),
        });
        return notes;
    }
    if summary.broken > 0 {
        let names: Vec<&str> = entries
            .iter()
            .filter(|e| e.status == StartupStatus::Broken)
            .take(3)
            .map(|e| e.name.as_str())
            .collect();
        notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "{} entr{} name{} a program that does not exist ({}), so {} start{} nothing at every login. The program was likely uninstalled or moved; removing the entry file ends the dead start.",
                summary.broken,
                if summary.broken == 1 { "y" } else { "ies" },
                if summary.broken == 1 { "s" } else { "" },
                names.join(", "),
                if summary.broken == 1 { "it" } else { "they" },
                if summary.broken == 1 { "s" } else { "" },
            ),
        });
    }
    if summary.invalid > 0 {
        notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "{} autostart file{} cannot start anything (not an application entry, or no command to run). The desktop skips {} silently; the entries below say which and why.",
                summary.invalid,
                if summary.invalid == 1 { "" } else { "s" },
                if summary.invalid == 1 { "it" } else { "them" },
            ),
        });
    }
    if summary.starts > 0 {
        let delayed = entries
            .iter()
            .filter(|e| e.status == StartupStatus::Starts && e.delay_seconds.is_some())
            .count();
        let mut text = format!(
            "{} program{} start{} at login. Each one adds its own startup time to login, so this list is the first place to look when login feels slow.",
            summary.starts,
            if summary.starts == 1 { "" } else { "s" },
            if summary.starts == 1 { "s" } else { "" },
        );
        if delayed > 0 {
            text.push_str(&format!(
                " {} of them wait{} before starting, which spreads the load.",
                delayed,
                if delayed == 1 { "s" } else { "" }
            ));
        }
        notes.push(Note {
            level: if summary.starts >= 15 {
                NoteLevel::Watch
            } else {
                NoteLevel::Good
            },
            text,
        });
    }
    if summary.disabled > 0 {
        notes.push(Note {
            level: NoteLevel::Good,
            text: format!(
                "{} entr{} switched off. A switched-off entry in your own folder is how desktops record your choice; deleting your copy would switch the system entry back on.",
                summary.disabled,
                if summary.disabled == 1 { "y is" } else { "ies are" },
            ),
        });
    }
    if summary.other_desktop > 0 {
        notes.push(Note {
            level: NoteLevel::Good,
            text: format!(
                "{} entr{} limited to another desktop and do{} not start here ({}). That is the entry working as written, not a fault.",
                summary.other_desktop,
                if summary.other_desktop == 1 { "y is" } else { "ies are" },
                if summary.other_desktop == 1 { "es" } else { "" },
                input.current_desktops.join(", "),
            ),
        });
    }
    if summary.shadowed > 0 {
        notes.push(Note {
            level: NoteLevel::Good,
            text: format!(
                "{} system file{} replaced by same-named copies in a folder that wins. Your copy is the one that counts; the replaced files never run.",
                summary.shadowed,
                if summary.shadowed == 1 { " is" } else { "s are" },
            ),
        });
    }
    if input.current_desktops.is_empty() && summary.files > 0 {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: "The current desktop could not be read (XDG_CURRENT_DESKTOP is unset, as over a bare SSH connection), so entries limited to one desktop are judged as starting. Run this in a desktop terminal for the exact read.".to_string(),
        });
    }
    if notes.is_empty() {
        notes.push(Note {
            level: NoteLevel::Good,
            text: "Every autostart entry reads clean: each one either starts a program that exists or is switched off on purpose.".to_string(),
        });
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(desktops: Vec<&str>) -> StartupInput {
        StartupInput {
            now_unix: 1_796_601_600,
            home: Some("/home/mehdi".to_string()),
            dirs: vec![
                ("/home/mehdi/.config/autostart".to_string(), "user"),
                ("/etc/xdg/autostart".to_string(), "system"),
            ],
            current_desktops: desktops.into_iter().map(|s| s.to_string()).collect(),
        }
    }

    fn report_with(
        files: &HashMap<String, String>,
        programs: &[&str],
        desktops: Vec<&str>,
    ) -> StartupReport {
        let list_dir = |dir: &str| {
            let prefix = format!("{}/", dir);
            // Tests that want a missing folder pass a
            // marker key; every other folder reads as
            // present, empty when it holds no fixtures.
            if files.contains_key(&format!("{}<missing>", prefix)) {
                return DirListing::Unreadable;
            }
            let mut names: Vec<String> = files
                .keys()
                .filter_map(|p| p.strip_prefix(&prefix).map(|s| s.to_string()))
                .filter(|n| !n.contains('/'))
                .collect();
            names.sort();
            DirListing::Files(names)
        };
        let read_file = |path: &str| files.get(path).cloned();
        let program_found = |program: &str| {
            if program.starts_with("relative/") {
                return None;
            }
            Some(programs.contains(&program))
        };
        let probes = StartupProbes {
            list_dir: &list_dir,
            read_file: &read_file,
            program_found: &program_found,
        };
        collect_from(input(desktops), &StartupOptions, &probes)
    }

    fn entry_text(extra: &str) -> String {
        format!(
            "[Desktop Entry]\nType=Application\nName=Fixture App\nExec=fixture-app --flag\n{}",
            extra
        )
    }

    fn report(files: HashMap<String, String>, desktops: Vec<&str>) -> StartupReport {
        let programs = ["fixture-app", "/usr/bin/fixture-app", "other-app"];
        report_with(&files, &programs, desktops)
    }

    #[test]
    fn starting_entry_reads_clean() {
        let mut files = HashMap::new();
        files.insert(
            "/etc/xdg/autostart/fixture.desktop".to_string(),
            entry_text(""),
        );
        let r = report(files, vec!["GNOME"]);
        assert_eq!(r.summary.starts, 1);
        assert_eq!(r.entries[0].status, StartupStatus::Starts);
        assert_eq!(r.entries[0].program.as_deref(), Some("fixture-app"));
        assert_eq!(r.entries[0].program_found, Some(true));
        assert_eq!(r.entries[0].file, "/etc/xdg/autostart/fixture.desktop");
        assert_eq!(r.verdict, "All quiet");
    }

    #[test]
    fn missing_program_is_broken_and_worth_a_look() {
        let mut files = HashMap::new();
        files.insert(
            "/home/mehdi/.config/autostart/gone.desktop".to_string(),
            "[Desktop Entry]\nType=Application\nName=Gone App\nExec=/opt/gone/gone\n".to_string(),
        );
        let r = report(files, vec!["GNOME"]);
        assert_eq!(r.summary.broken, 1);
        assert_eq!(r.entries[0].status, StartupStatus::Broken);
        assert_eq!(r.entries[0].program_found, Some(false));
        assert_eq!(r.entries[0].file, "~/.config/autostart/gone.desktop");
        assert_eq!(r.verdict, "Worth a look");
        assert!(r.notes.iter().any(|n| n.level == NoteLevel::Look));
    }

    #[test]
    fn hidden_user_copy_switches_the_system_entry_off() {
        let mut files = HashMap::new();
        files.insert(
            "/home/mehdi/.config/autostart/fixture.desktop".to_string(),
            entry_text("Hidden=true\n"),
        );
        files.insert(
            "/etc/xdg/autostart/fixture.desktop".to_string(),
            entry_text(""),
        );
        let r = report(files, vec!["GNOME"]);
        assert_eq!(r.summary.starts, 0);
        assert_eq!(r.summary.disabled, 1);
        assert_eq!(r.summary.shadowed, 1);
        let disabled = r
            .entries
            .iter()
            .find(|e| e.status == StartupStatus::Disabled)
            .expect("disabled entry");
        assert!(disabled.reason.contains("deleting your copy"));
        let shadowed = r
            .entries
            .iter()
            .find(|e| e.status == StartupStatus::Shadowed)
            .expect("shadowed entry");
        assert_eq!(
            shadowed.shadowed_by.as_deref(),
            Some("~/.config/autostart/fixture.desktop")
        );
        // A switched-off entry never reaches the program
        // question, even when its program is missing.
        assert_eq!(disabled.program_found, None);
    }

    #[test]
    fn user_copy_replaces_the_system_command() {
        let mut files = HashMap::new();
        files.insert(
            "/home/mehdi/.config/autostart/fixture.desktop".to_string(),
            "[Desktop Entry]\nType=Application\nName=Mine\nExec=other-app\n".to_string(),
        );
        files.insert(
            "/etc/xdg/autostart/fixture.desktop".to_string(),
            entry_text(""),
        );
        let r = report(files, vec!["GNOME"]);
        assert_eq!(r.summary.starts, 1);
        assert_eq!(r.entries[0].name, "Mine");
        assert_eq!(r.entries[0].program.as_deref(), Some("other-app"));
    }

    #[test]
    fn only_show_in_and_not_show_in_gate_by_desktop() {
        let mut files = HashMap::new();
        files.insert(
            "/etc/xdg/autostart/kde-only.desktop".to_string(),
            entry_text("OnlyShowIn=KDE;\n"),
        );
        files.insert(
            "/etc/xdg/autostart/not-gnome.desktop".to_string(),
            entry_text("NotShowIn=GNOME;\n"),
        );
        files.insert(
            "/etc/xdg/autostart/gnome-ok.desktop".to_string(),
            entry_text("OnlyShowIn=GNOME;Unity;\n"),
        );
        let r = report(files, vec!["GNOME"]);
        assert_eq!(r.summary.other_desktop, 2);
        assert_eq!(r.summary.starts, 1);
        let kde = r
            .entries
            .iter()
            .find(|e| e.id == "kde-only")
            .expect("kde entry");
        assert_eq!(kde.status, StartupStatus::OtherDesktop);
        assert_eq!(kde.program_found, None);
    }

    #[test]
    fn unknown_desktop_judges_limited_entries_as_starting() {
        let mut files = HashMap::new();
        files.insert(
            "/etc/xdg/autostart/kde-only.desktop".to_string(),
            entry_text("OnlyShowIn=KDE;\n"),
        );
        let r = report(files, vec![]);
        assert_eq!(r.summary.starts, 1);
        assert!(r.entries[0].reason.contains("could not be read"));
        assert!(r.notes.iter().any(|n| n.level == NoteLevel::Watch));
    }

    #[test]
    fn gnome_flag_and_delay_are_read() {
        let mut files = HashMap::new();
        files.insert(
            "/etc/xdg/autostart/off.desktop".to_string(),
            entry_text("X-GNOME-Autostart-enabled=false\n"),
        );
        files.insert(
            "/etc/xdg/autostart/slow.desktop".to_string(),
            entry_text("X-GNOME-Autostart-Delay=20\n"),
        );
        let r = report(files, vec!["GNOME"]);
        assert_eq!(r.summary.disabled, 1);
        assert_eq!(r.summary.starts, 1);
        let slow = r.entries.iter().find(|e| e.id == "slow").expect("slow");
        assert_eq!(slow.delay_seconds, Some(20));
        assert!(slow.reason.contains("20 seconds"));
    }

    #[test]
    fn try_exec_missing_skips_the_entry() {
        let mut files = HashMap::new();
        files.insert(
            "/etc/xdg/autostart/guarded.desktop".to_string(),
            entry_text("TryExec=/usr/bin/not-there\n"),
        );
        let r = report(files, vec!["GNOME"]);
        assert_eq!(r.summary.broken, 1);
        assert!(r.entries[0].reason.contains("TryExec"));
    }

    #[test]
    fn invalid_entries_name_their_reason() {
        let mut files = HashMap::new();
        files.insert(
            "/etc/xdg/autostart/link.desktop".to_string(),
            "[Desktop Entry]\nType=Link\nName=A Link\nURL=https://example.invalid\n".to_string(),
        );
        files.insert(
            "/etc/xdg/autostart/empty.desktop".to_string(),
            "[Desktop Entry]\nType=Application\nName=No Command\n".to_string(),
        );
        let r = report(files, vec!["GNOME"]);
        assert_eq!(r.summary.invalid, 2);
        assert_eq!(r.verdict, "Worth a look");
        let link = r.entries.iter().find(|e| e.id == "link").expect("link");
        assert!(link.reason.contains("Type=Link"));
    }

    #[test]
    fn exec_parsing_handles_quotes_env_and_field_codes() {
        assert_eq!(
            exec_program("\"/opt/my app/run\" --flag %u").as_deref(),
            Some("/opt/my app/run")
        );
        assert_eq!(
            exec_program("env FOO=1 BAR=two /usr/bin/fixture-app %F").as_deref(),
            Some("/usr/bin/fixture-app")
        );
        assert_eq!(
            exec_program("/usr/bin/env -i fixture-app").as_deref(),
            Some("fixture-app")
        );
        assert_eq!(
            exec_program("fixture-app %%").as_deref(),
            Some("fixture-app")
        );
        assert_eq!(exec_program(""), None);
        assert_eq!(exec_program("%u"), None);
    }

    #[test]
    fn names_are_sanitized_and_localized_names_fall_back() {
        let mut files = HashMap::new();
        files.insert(
            "/etc/xdg/autostart/evil.desktop".to_string(),
            "[Desktop Entry]\nType=Application\nName=Bad\u{1b}[31mName\nExec=fixture-app\n"
                .to_string(),
        );
        files.insert(
            "/etc/xdg/autostart/local.desktop".to_string(),
            "[Desktop Entry]\nType=Application\nName[fa]=Local Name\nExec=fixture-app\n"
                .to_string(),
        );
        let r = report(files, vec!["GNOME"]);
        let evil = r.entries.iter().find(|e| e.id == "evil").expect("evil");
        assert!(!evil.name.contains('\u{1b}'));
        let local = r.entries.iter().find(|e| e.id == "local").expect("local");
        assert_eq!(local.name, "Local Name");
    }

    #[test]
    fn unreadable_folder_is_named_not_hidden() {
        let mut files = HashMap::new();
        files.insert(
            "/home/mehdi/.config/autostart/<missing>".to_string(),
            String::new(),
        );
        files.insert(
            "/etc/xdg/autostart/fixture.desktop".to_string(),
            entry_text(""),
        );
        let r = report(files, vec!["GNOME"]);
        assert_eq!(r.summary.starts, 1);
        assert!(!r.directories[0].readable);
        assert!(r
            .unavailable
            .iter()
            .any(|u| u.contains("could not be listed")));
    }

    #[test]
    fn empty_folders_read_all_quiet() {
        let r = report(HashMap::new(), vec!["GNOME"]);
        assert_eq!(r.summary.files, 0);
        assert_eq!(r.verdict, "All quiet");
        assert!(r.notes[0].text.contains("clinic services"));
    }

    #[test]
    fn relative_program_without_judgment_still_starts() {
        let mut files = HashMap::new();
        files.insert(
            "/home/mehdi/.config/autostart/rel.desktop".to_string(),
            "[Desktop Entry]\nType=Application\nName=Rel\nExec=relative/tool\n".to_string(),
        );
        let r = report(files, vec!["GNOME"]);
        assert_eq!(r.entries[0].status, StartupStatus::Starts);
        assert_eq!(r.entries[0].program_found, None);
    }
}
