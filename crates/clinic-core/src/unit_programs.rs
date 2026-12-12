//! Enabled services: will the program systemd starts
//! still be there?
//!
//! A service is enabled when a link in a target's
//! `.wants` folder names it, so systemd starts it at
//! boot (or at login, for user services). The unit
//! file says which program to run. When that program
//! is uninstalled or moved and the unit file stays
//! enabled, nothing complains right away: the old
//! process may keep running from memory, or the
//! service sits stopped, and the failure lands at the
//! next boot or restart, when systemd tries to run a
//! program that is not there. The failed-units check
//! only sees services that already failed, and the
//! timers, autostart, and dead-jobs checks judge
//! their own schedules; nothing judged the program an
//! enabled service will run.
//!
//! The judge here is the filesystem, read the way
//! systemd reads it, and only proven states score:
//!
//! - Enabled services come from the `.wants` folders:
//!   the system scope in /etc, /usr/lib, and /lib, the
//!   user scope in ~/.config. A unit enabled for two
//!   targets counts once. The unit file is the enable
//!   link's target when it resolves to a file, else
//!   the first match in the scope's search folders,
//!   with the template file standing in for an
//!   instance. Drop-in files beside the unit file (and
//!   beside its template) apply after it, the way
//!   systemd layers them: an empty `ExecStart=` clears
//!   the commands listed so far, and a later command
//!   without a clear is added, because a one-shot
//!   service legitimately runs several.
//! - Every listed command is judged by its first
//!   word, with systemd's prefixes (`-`, `@`, `+`,
//!   `!`, `!!`, `:`) stripped. The `-` prefix only
//!   keeps systemd quiet about a failure; a missing
//!   main program still runs nothing, so it does not
//!   excuse the fault. Only absolute paths are judged:
//!   a path built from a variable or a specifier, or a
//!   bare name, cannot be proven either way and counts
//!   as unjudgeable, never as a fault.
//! - Deliberate states stay quiet. A masked unit (a
//!   link to /dev/null where the unit file or the
//!   enable link sits) is blocked on purpose. A
//!   `ConditionPathExists` or
//!   `ConditionPathIsExecutable` naming exactly the
//!   program is a guard the owner wrote, so the unit
//!   skipping itself when the program is gone is the
//!   design. `RootDirectory=` moves the program
//!   inside that folder, so it is judged there;
//!   `RootImage=` puts the program inside an image
//!   this check cannot look into, so the unit is
//!   unjudgeable.
//! - A fault is proven only by the filesystem: the
//!   program does not exist (a dangling link counts),
//!   it exists but cannot run (a directory, or no
//!   execute permission for anyone), or the enable
//!   link points at a unit file that no longer exists
//!   anywhere systemd looks. A program that cannot be
//!   examined for permission reasons is unjudgeable,
//!   never a fault, because the service may run as
//!   root and see what the clinic cannot.
//! - States the evidence cannot prove read as unknown
//!   with the reason named: a container, no systemd
//!   unit folders, no enabled services, or enabled
//!   services whose commands could none of them be
//!   judged. Unknown never claims clean.
//!
//! The unit-programs check scores this summary;
//! `clinic services` carries the same summary next to
//! the services it lists, so the tool and the checkup
//! never disagree.

use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;
use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The
/// services report treats this exact text as "not
/// collected".
pub const NOT_COLLECTED: &str = "Enabled service programs were not collected for this report.";

/// Most faults listed in the summary; the rest are
/// counted in `hidden_faults`.
const MAX_FAULTS: usize = 10;

/// Enabled units examined at most, both scopes
/// together. A machine enables dozens; a longer list
/// has a bigger story, and the rest count as
/// unjudged rather than silently passing.
const MAX_UNITS: usize = 2000;

/// `.wants` folders read at most, and entries read
/// inside them, so a hostile folder cannot make the
/// scan unbounded.
const MAX_WANTS_DIRS: usize = 512;
const MAX_WANTS_ENTRIES: usize = 20000;

/// Drop-in files read for one unit at most.
const MAX_DROPINS: usize = 64;

/// Unit and drop-in files read at most this far. A
/// longer file counts as unjudgeable instead of being
/// judged on a truncated read, because a clearing
/// `ExecStart=` could sit past the cut.
const MAX_FILE_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnitProgramsState {
    /// Every judged command names a program that
    /// exists and can run.
    Healthy,
    /// An enabled service names a program that is
    /// gone or cannot run, or its unit file is gone.
    Broken,
    /// The enabled services could not be judged.
    #[default]
    Unknown,
}

impl UnitProgramsState {
    pub fn label(&self) -> &'static str {
        match self {
            UnitProgramsState::Healthy => "healthy",
            UnitProgramsState::Broken => "broken",
            UnitProgramsState::Unknown => "could not be verified",
        }
    }
}

/// Which systemd manager owns the service: the system
/// manager, or the per-user manager that starts at
/// login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnitProgramScope {
    System,
    User,
}

impl UnitProgramScope {
    pub fn label(&self) -> &'static str {
        match self {
            UnitProgramScope::System => "system",
            UnitProgramScope::User => "user session",
        }
    }
}

/// What kind of fault one entry names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnitProgramFaultKind {
    /// The program the service runs does not exist.
    ProgramMissing,
    /// The program exists but cannot run: a
    /// directory, another non-file, or no execute
    /// permission for anyone.
    ProgramNotExecutable,
    /// The enable link points at a unit file that
    /// no longer exists anywhere systemd looks.
    UnitFileMissing,
}

/// One proven fault in an enabled service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitProgramFault {
    /// The enabled unit, such as `backup.service`.
    pub unit: String,
    pub scope: UnitProgramScope,
    pub kind: UnitProgramFaultKind,
    /// The program path judged. Null when the unit
    /// file itself is missing. With `RootDirectory=`
    /// set, this is the path inside that folder.
    pub program: Option<String>,
    /// The unit file the command was read from.
    /// Null when the unit file is missing.
    pub unit_file: Option<String>,
    /// The fault in plain words.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnitProgramsSummary {
    pub state: UnitProgramsState,
    /// Proven faults, system services first, at most
    /// 10.
    pub faults: Vec<UnitProgramFault>,
    /// Faults beyond the cap.
    pub hidden_faults: usize,
    pub container: bool,
    pub detail: String,
}

impl Default for UnitProgramsSummary {
    fn default() -> Self {
        UnitProgramsSummary {
            state: UnitProgramsState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            container: false,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

impl UnitProgramsSummary {
    /// Total proven faults, listed plus hidden.
    pub fn fault_count(&self) -> usize {
        self.faults.len() + self.hidden_faults
    }

    fn unknown(detail: String) -> Self {
        UnitProgramsSummary {
            detail,
            ..UnitProgramsSummary::default()
        }
    }
}

/// Where one scope keeps its enable links and unit
/// files. The real system fills these with systemd's
/// folders; tests point them at fixture folders.
struct ScopeRoots {
    scope: UnitProgramScope,
    /// Folders holding `.wants` folders, in
    /// precedence order.
    wants_parents: Vec<PathBuf>,
    /// Folders searched for a unit file by name, in
    /// precedence order.
    search_dirs: Vec<PathBuf>,
}

/// Collect the enabled service program summary for
/// the real system.
pub fn collect_unit_programs() -> UnitProgramsSummary {
    let system = ScopeRoots {
        scope: UnitProgramScope::System,
        wants_parents: vec![
            PathBuf::from("/etc/systemd/system"),
            PathBuf::from("/usr/lib/systemd/system"),
            PathBuf::from("/lib/systemd/system"),
        ],
        search_dirs: vec![
            PathBuf::from("/etc/systemd/system"),
            PathBuf::from("/run/systemd/system"),
            PathBuf::from("/usr/lib/systemd/system"),
            PathBuf::from("/lib/systemd/system"),
        ],
    };

    let home = sys::home_dir_checked();
    let mut user_wants: Vec<PathBuf> = Vec::new();
    let mut user_search: Vec<PathBuf> = Vec::new();
    if let Some(home) = &home {
        let config = home.join(".config").join("systemd").join("user");
        user_wants.push(config.clone());
        user_search.push(config);
    }
    user_search.extend(
        [
            "/etc/systemd/user",
            "/run/systemd/user",
            "/usr/lib/systemd/user",
            "/lib/systemd/user",
        ]
        .iter()
        .map(PathBuf::from),
    );
    let user = ScopeRoots {
        scope: UnitProgramScope::User,
        wants_parents: user_wants,
        search_dirs: user_search,
    };

    collect_from(&system, &user, in_container())
}

/// One enabled unit as discovery found it: its name
/// and the enable link that named it.
struct EnabledUnit {
    name: String,
    link: PathBuf,
}

/// What discovery gathered for one scope.
struct Discovered {
    units: Vec<EnabledUnit>,
    /// True when any unit folder of the scope exists.
    dirs_present: bool,
    /// Enable links and folders that could not be
    /// read, counted as unjudged.
    unreadable: usize,
}

/// Classify the enabled services under the given
/// roots. Pure over the filesystem under those roots,
/// so tests drive it with fixture folders.
fn collect_from(system: &ScopeRoots, user: &ScopeRoots, container: bool) -> UnitProgramsSummary {
    if container {
        return UnitProgramsSummary {
            container: true,
            ..UnitProgramsSummary::unknown(
                "running in a container; the container image owns the enabled services".to_string(),
            )
        };
    }

    let mut budget = Budget::default();
    let mut faults: Vec<UnitProgramFault> = Vec::new();
    let mut enabled = 0usize;
    let mut judged = 0usize;
    let mut unjudgeable = 0usize;
    let mut masked = 0usize;
    let mut dirs_present = false;

    for roots in [system, user] {
        let found = discover(roots, &mut budget);
        dirs_present = dirs_present || found.dirs_present;
        unjudgeable += found.unreadable;
        for unit in &found.units {
            enabled += 1;
            if budget.units >= MAX_UNITS {
                unjudgeable += 1;
                continue;
            }
            budget.units += 1;
            let verdict = judge_unit(roots, unit);
            judged += verdict.judged;
            unjudgeable += verdict.unjudgeable;
            if verdict.masked {
                masked += 1;
            }
            faults.extend(verdict.faults);
        }
    }
    if budget.truncated {
        unjudgeable += 1;
    }

    if !faults.is_empty() {
        faults.sort_by(|a, b| {
            scope_rank(a.scope)
                .cmp(&scope_rank(b.scope))
                .then(a.unit.cmp(&b.unit))
                .then(a.program.cmp(&b.program))
        });
        faults.dedup_by(|a, b| {
            a.unit == b.unit && a.scope == b.scope && a.kind == b.kind && a.program == b.program
        });
        let count = faults.len();
        let hidden_faults = count.saturating_sub(MAX_FAULTS);
        faults.truncate(MAX_FAULTS);
        return UnitProgramsSummary {
            state: UnitProgramsState::Broken,
            faults,
            hidden_faults,
            container: false,
            detail: if count == 1 {
                "1 enabled service cannot start as it stands, because the program or unit file it needs is gone or cannot run; the failure lands at the next start.".to_string()
            } else {
                format!(
                    "{} enabled service faults mean those services cannot start as they stand, because the programs or unit files they need are gone or cannot run; the failures land at the next start.",
                    count
                )
            },
        };
    }

    if !dirs_present {
        return UnitProgramsSummary::unknown(
            "no systemd unit folders were found on this machine, so the enabled services are not judged."
                .to_string(),
        );
    }
    if enabled == 0 {
        return UnitProgramsSummary::unknown(
            "no enabled services were found in the systemd unit folders, so there is nothing to judge and the enabled services are not called clean."
                .to_string(),
        );
    }
    if judged == 0 {
        return UnitProgramsSummary::unknown(format!(
            "{} enabled {} found, but none of their commands could be judged ({} unjudgeable{}), so the enabled services are not fully judged.",
            enabled,
            if enabled == 1 { "service" } else { "services" },
            unjudgeable,
            if masked > 0 {
                format!(", {} masked on purpose", masked)
            } else {
                String::new()
            }
        ));
    }

    let mut detail = format!(
        "checked {} enabled {}: every judged program exists and can run ({} {} judged",
        enabled,
        if enabled == 1 { "service" } else { "services" },
        judged,
        if judged == 1 { "command" } else { "commands" }
    );
    if unjudgeable > 0 {
        detail.push_str(&format!(
            ", {} could not be judged because the path is built from a variable or specifier, is a bare name, sits inside an image, or could not be examined",
            unjudgeable
        ));
    }
    if masked > 0 {
        detail.push_str(&format!(", {} masked on purpose", masked));
    }
    detail.push_str(").");
    UnitProgramsSummary {
        state: UnitProgramsState::Healthy,
        faults: Vec::new(),
        hidden_faults: 0,
        container: false,
        detail,
    }
}

fn scope_rank(scope: UnitProgramScope) -> u8 {
    match scope {
        UnitProgramScope::System => 0,
        UnitProgramScope::User => 1,
    }
}

/// Shared scan limits across both scopes.
#[derive(Default)]
struct Budget {
    units: usize,
    wants_dirs: usize,
    wants_entries: usize,
    truncated: bool,
}

/// Find the enabled services of one scope: the
/// `.service` links inside every `.wants` folder.
/// The same unit enabled for two targets, or named
/// by a higher-precedence folder and a vendor folder,
/// counts once; the first link found wins. Folders
/// that are the same folder through a merged /usr
/// link are read once.
fn discover(roots: &ScopeRoots, budget: &mut Budget) -> Discovered {
    let mut units: Vec<EnabledUnit> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut dirs_present = false;
    let mut unreadable = 0usize;

    for parent in dedupe_dirs(&roots.wants_parents) {
        if parent.is_dir() {
            dirs_present = true;
        }
        let Ok(entries) = std::fs::read_dir(&parent) else {
            continue;
        };
        let mut wants_dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".wants"))
                    && p.is_dir()
            })
            .collect();
        wants_dirs.sort();
        for wants in wants_dirs {
            if budget.wants_dirs >= MAX_WANTS_DIRS {
                budget.truncated = true;
                break;
            }
            budget.wants_dirs += 1;
            let Ok(entries) = std::fs::read_dir(&wants) else {
                unreadable += 1;
                continue;
            };
            let mut links: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            links.sort();
            for link in links {
                if budget.wants_entries >= MAX_WANTS_ENTRIES {
                    budget.truncated = true;
                    break;
                }
                budget.wants_entries += 1;
                let Some(name) = link.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !name.ends_with(".service") || name.len() <= ".service".len() {
                    continue;
                }
                if seen.insert(name.to_string()) {
                    units.push(EnabledUnit {
                        name: name.to_string(),
                        link,
                    });
                }
            }
        }
    }
    // A search folder with no enable links still
    // proves systemd keeps units here.
    if !dirs_present {
        dirs_present = roots.search_dirs.iter().any(|d| d.is_dir());
    }
    units.sort_by(|a, b| a.name.cmp(&b.name));
    Discovered {
        units,
        dirs_present,
        unreadable,
    }
}

/// Folders with duplicates and merged-/usr aliases
/// removed, order kept. Two spellings of one folder
/// share a canonical path; a folder that does not
/// exist keeps its spelling so the caller can still
/// tell it was looked for.
fn dedupe_dirs(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    for dir in dirs {
        let key = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
        if seen.insert(key) {
            out.push(dir.clone());
        }
    }
    out
}

/// The verdict on one enabled unit.
#[derive(Default)]
struct UnitVerdict {
    faults: Vec<UnitProgramFault>,
    /// Commands judged either way (present or
    /// faulted).
    judged: usize,
    unjudgeable: usize,
    masked: bool,
}

/// Judge one enabled unit: resolve its unit file,
/// layer the drop-ins, and judge every command.
fn judge_unit(roots: &ScopeRoots, unit: &EnabledUnit) -> UnitVerdict {
    let mut verdict = UnitVerdict::default();
    let search_dirs = dedupe_dirs(&roots.search_dirs);

    // Masked is deliberate, wherever the mask sits:
    // on the enable link, or on the first unit file
    // path systemd would load.
    if is_masked_link(&unit.link) || masked_in_search(&search_dirs, &unit.name) {
        verdict.masked = true;
        return verdict;
    }

    // A masked template blocks its instances the
    // same way, when no instance file of its own
    // answers first.
    if !std::fs::metadata(&unit.link).is_ok_and(|m| m.is_file())
        && find_in_search(&search_dirs, &unit.name).is_none()
    {
        if let Some(template) = template_name(&unit.name) {
            if masked_in_search(&search_dirs, &template) {
                verdict.masked = true;
                return verdict;
            }
        }
    }

    let Some(unit_file) = resolve_unit_file(&search_dirs, unit) else {
        verdict.judged += 1;
        verdict.faults.push(UnitProgramFault {
            unit: clean_unit(&unit.name),
            scope: roots.scope,
            kind: UnitProgramFaultKind::UnitFileMissing,
            program: None,
            unit_file: None,
            detail: format!(
                "it is enabled (the link at {}), but its unit file does not exist anywhere systemd looks, so systemd cannot load it and the service cannot start.",
                clean(&unit.link.to_string_lossy())
            ),
        });
        return verdict;
    };

    let Some(settings) = read_settings(&search_dirs, &unit.name, &unit_file) else {
        verdict.unjudgeable += 1;
        return verdict;
    };

    if settings.root_image {
        verdict.unjudgeable += 1;
        return verdict;
    }
    if settings.commands.is_empty() {
        verdict.unjudgeable += 1;
        return verdict;
    }

    for command in &settings.commands {
        judge_command(roots, unit, &unit_file, &settings, command, &mut verdict);
    }
    verdict
}

/// The unit file for an enabled unit: the enable
/// link's target when it resolves to a file, else
/// the first file of that name in the search
/// folders, else the template file for an instance.
fn resolve_unit_file(search_dirs: &[PathBuf], unit: &EnabledUnit) -> Option<PathBuf> {
    if std::fs::metadata(&unit.link).is_ok_and(|m| m.is_file()) {
        return Some(link_target_path(&unit.link));
    }
    if let Some(found) = find_in_search(search_dirs, &unit.name) {
        return Some(found);
    }
    if let Some(template) = template_name(&unit.name) {
        if masked_in_search(search_dirs, &template) {
            return None;
        }
        if let Some(found) = find_in_search(search_dirs, &template) {
            return Some(found);
        }
    }
    None
}

/// The path an enable link names, spelled the way
/// the link spells it: a relative target resolved
/// against the link's folder, with `.` and `..`
/// folded away. A plain file names itself.
fn link_target_path(link: &Path) -> PathBuf {
    let Ok(target) = std::fs::read_link(link) else {
        return link.to_path_buf();
    };
    let joined = if target.is_absolute() {
        target
    } else {
        match link.parent() {
            Some(parent) => parent.join(target),
            None => target,
        }
    };
    normalize(&joined)
}

/// Fold `.` and `..` components away without
/// touching the filesystem, so displayed paths stay
/// in the spelling the configuration used.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push("/");
    }
    out
}

/// True when the path is a link to /dev/null, the
/// mask systemd uses to block a unit on purpose.
fn is_masked_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
        && link_target_path(path) == Path::new("/dev/null")
}

/// True when the first place systemd would load this
/// name from is a mask. A mask in a lower folder
/// under a real file in a higher one blocks nothing.
fn masked_in_search(search_dirs: &[PathBuf], name: &str) -> bool {
    for dir in search_dirs {
        let candidate = dir.join(name);
        if std::fs::symlink_metadata(&candidate).is_ok() {
            return is_masked_link(&candidate);
        }
    }
    false
}

/// The first file of this name in the search folders,
/// in precedence order. A dangling link does not
/// count as found, so a real file in a lower folder
/// still answers.
fn find_in_search(search_dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    for dir in search_dirs {
        let candidate = dir.join(name);
        if std::fs::metadata(&candidate).is_ok_and(|m| m.is_file()) {
            return Some(candidate);
        }
    }
    None
}

/// The template name for an instance unit:
/// `foo@bar.service` runs from `foo@.service`.
fn template_name(unit: &str) -> Option<String> {
    let (prefix, rest) = unit.split_once('@')?;
    if prefix.is_empty() || rest == ".service" || !rest.ends_with(".service") {
        return None;
    }
    Some(format!("{}@.service", prefix))
}

/// The settings this check reads from a unit file
/// and its drop-ins, layered in systemd's order.
#[derive(Default)]
struct Settings {
    /// `ExecStart` values in order, clears applied.
    commands: Vec<String>,
    /// `ConditionPathExists` and
    /// `ConditionPathIsExecutable` values.
    conditions: Vec<String>,
    root_directory: Option<String>,
    root_image: bool,
}

/// Read the unit file and its drop-ins. None when a
/// file that must be read cannot be, or is longer
/// than the read cap: the unit is unjudgeable rather
/// than judged on a partial read.
fn read_settings(search_dirs: &[PathBuf], unit: &str, unit_file: &Path) -> Option<Settings> {
    let mut settings = Settings::default();
    apply_file(&mut settings, &read_unit_file(unit_file)?);
    for dropin in dropin_files(search_dirs, unit)? {
        // A drop-in linked to /dev/null masks that
        // drop-in name on purpose.
        if is_masked_link(&dropin) {
            continue;
        }
        apply_file(&mut settings, &read_unit_file(&dropin)?);
    }
    Some(settings)
}

fn read_unit_file(path: &Path) -> Option<String> {
    let len = std::fs::metadata(path).ok()?.len();
    if len > MAX_FILE_BYTES {
        return None;
    }
    sys::read_capped(path, MAX_FILE_BYTES)
}

/// Drop-in files for a unit, in the order systemd
/// applies them: by file name, with the
/// higher-precedence folder winning a repeated name.
/// The template's drop-ins layer with the instance's;
/// within one folder the instance wins a repeated
/// name.
fn dropin_files(search_dirs: &[PathBuf], unit: &str) -> Option<Vec<PathBuf>> {
    // name -> (folder rank, instance rank, path);
    // lower rank wins.
    let mut chosen: BTreeMap<String, (usize, usize, PathBuf)> = BTreeMap::new();
    let mut names: Vec<(String, usize)> = vec![(unit.to_string(), 0)];
    if let Some(template) = template_name(unit) {
        names.push((template, 1));
    }
    for (rank, dir) in search_dirs.iter().enumerate() {
        for (name, instance_rank) in &names {
            let dropin_dir = dir.join(format!("{}.d", name));
            let Ok(entries) = std::fs::read_dir(&dropin_dir) else {
                continue;
            };
            let mut files: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.ends_with(".conf"))
                        && (std::fs::metadata(p).is_ok_and(|m| m.is_file()) || is_masked_link(p))
                })
                .collect();
            files.sort();
            for file in files {
                let Some(file_name) = file.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let key = file_name.to_string();
                let candidate = (rank, *instance_rank, file);
                match chosen.get(&key) {
                    Some(existing) if (existing.0, existing.1) <= (rank, *instance_rank) => {}
                    _ => {
                        chosen.insert(key, candidate);
                    }
                }
            }
        }
    }
    if chosen.len() > MAX_DROPINS {
        return None;
    }
    Some(chosen.into_values().map(|(_, _, path)| path).collect())
}

/// Apply one unit or drop-in file's settings. Only
/// the sections and keys this check judges are read;
/// everything else is systemd's business.
fn apply_file(settings: &mut Settings, text: &str) {
    let mut section = String::new();
    for line in logical_lines(text) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match (section.as_str(), key) {
            ("Service", "ExecStart") => {
                if value.is_empty() {
                    settings.commands.clear();
                } else {
                    settings.commands.push(value.to_string());
                }
            }
            ("Unit", "ConditionPathExists") | ("Unit", "ConditionPathIsExecutable") => {
                if value.is_empty() {
                    settings.conditions.clear();
                } else {
                    settings.conditions.push(value.to_string());
                }
            }
            ("Service", "RootDirectory") => {
                settings.root_directory = if value.is_empty() {
                    None
                } else {
                    Some(value.to_string())
                };
            }
            ("Service", "RootImage") => {
                settings.root_image = !value.is_empty();
            }
            _ => {}
        }
    }
}

/// Unit file lines with continuations joined: a
/// trailing backslash carries the line onto the
/// next, replaced by a space the way systemd reads
/// it.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut current = String::new();
    for raw in text.lines() {
        let line = raw.trim_end();
        if let Some(stripped) = line.strip_suffix('\\') {
            current.push_str(stripped);
            current.push(' ');
        } else {
            current.push_str(line);
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// One command from an `ExecStart` value, split on
/// the semicolons systemd allows between commands
/// in one setting. Semicolons inside quotes belong
/// to the command.
fn split_commands(value: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                current.push(c);
                if c == '\\' && q == '"' {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => {
                    quote = Some(c);
                    current.push(c);
                }
                ';' => {
                    // A separator stands alone between
                    // spaces; a semicolon glued to a word
                    // is part of that word.
                    let before_space = current.ends_with(char::is_whitespace);
                    let after_space = chars.peek().is_some_and(|n| n.is_whitespace());
                    if before_space && after_space {
                        out.push(std::mem::take(&mut current));
                    } else {
                        current.push(c);
                    }
                }
                _ => current.push(c),
            },
        }
    }
    out.push(current);
    out.into_iter()
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
        .collect()
}

/// The first word of a command, with systemd's
/// prefixes stripped and simple quoting read.
/// Returns the program token and whether the `-`
/// prefix (ignore failure) was present. None when
/// the word cannot be read, such as an unclosed
/// quote.
fn first_token(command: &str) -> Option<(String, bool)> {
    let mut rest = command.trim_start();
    let mut ignore_failure = false;
    while let Some(c) = rest.chars().next() {
        if matches!(c, '-' | '@' | '+' | '!' | ':') {
            if c == '-' {
                ignore_failure = true;
            }
            rest = &rest[c.len_utf8()..];
        } else {
            break;
        }
    }
    if rest.is_empty() {
        return None;
    }
    let mut token = String::new();
    let mut quote: Option<char> = None;
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == '\\' && q == '"' {
                    token.push(chars.next()?);
                } else if c == q {
                    quote = None;
                } else {
                    token.push(c);
                }
            }
            None => match c {
                '"' | '\'' => quote = Some(c),
                '\\' => token.push(chars.next()?),
                c if c.is_whitespace() => break,
                _ => token.push(c),
            },
        }
    }
    if quote.is_some() || token.is_empty() {
        return None;
    }
    Some((token, ignore_failure))
}

/// Judge one `ExecStart` value: every command in
/// it, by the program path it names.
fn judge_command(
    roots: &ScopeRoots,
    unit: &EnabledUnit,
    unit_file: &Path,
    settings: &Settings,
    value: &str,
    verdict: &mut UnitVerdict,
) {
    for command in split_commands(value) {
        let Some((program, ignore_failure)) = first_token(&command) else {
            verdict.unjudgeable += 1;
            continue;
        };
        // A path built at start time, or a bare name
        // systemd resolves its own way, cannot be
        // proven from here.
        if program.contains('$') || program.contains('%') || !program.starts_with('/') {
            verdict.unjudgeable += 1;
            continue;
        }
        // A guard naming exactly this program is the
        // owner saying the service should skip itself
        // when the program is gone. A negated guard
        // says the opposite and excuses nothing.
        if settings.conditions.iter().any(|c| c == &program) {
            verdict.judged += 1;
            continue;
        }
        let judged_path = match &settings.root_directory {
            Some(root) => {
                if root.contains('$') || root.contains('%') || !root.starts_with('/') {
                    verdict.unjudgeable += 1;
                    continue;
                }
                Path::new(root).join(program.trim_start_matches('/'))
            }
            None => PathBuf::from(&program),
        };
        judge_program(
            roots,
            unit,
            unit_file,
            &program,
            &judged_path,
            ignore_failure,
            verdict,
        );
    }
}

/// Judge one program path against the filesystem.
fn judge_program(
    roots: &ScopeRoots,
    unit: &EnabledUnit,
    unit_file: &Path,
    program: &str,
    judged_path: &Path,
    ignore_failure: bool,
    verdict: &mut UnitVerdict,
) {
    use std::os::unix::fs::PermissionsExt;

    let shown = clean(&judged_path.to_string_lossy());
    let in_root = judged_path != Path::new(program);
    let root_note = if in_root {
        format!(
            " (the unit sets RootDirectory, so the program is looked for inside it; the unit file names {})",
            clean(program)
        )
    } else {
        String::new()
    };
    let quiet_note = if ignore_failure {
        " The '-' prefix on the command only keeps systemd quiet about the failure; nothing runs."
    } else {
        ""
    };
    let mut fault = |kind: UnitProgramFaultKind, detail: String| {
        verdict.judged += 1;
        verdict.faults.push(UnitProgramFault {
            unit: clean_unit(&unit.name),
            scope: roots.scope,
            kind,
            program: Some(shown.clone()),
            unit_file: Some(clean(&unit_file.to_string_lossy())),
            detail,
        });
    };

    match std::fs::metadata(judged_path) {
        Ok(meta) if meta.is_file() && meta.permissions().mode() & 0o111 != 0 => {
            verdict.judged += 1;
        }
        Ok(meta) => {
            let why = if meta.is_dir() {
                "it is a folder, not a program"
            } else if !meta.is_file() {
                "it is not a regular file"
            } else {
                "no execute permission is set on it for anyone"
            };
            fault(
                UnitProgramFaultKind::ProgramNotExecutable,
                format!(
                    "the program it runs, {}{}, exists but cannot run: {}. systemd cannot start this service until the program can run.{}",
                    shown, root_note, why, quiet_note
                ),
            );
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fault(
                UnitProgramFaultKind::ProgramMissing,
                format!(
                    "the program it runs, {}{}, does not exist, so systemd cannot start this service; the app was uninstalled or moved and the unit file stayed enabled.{}",
                    shown, root_note, quiet_note
                ),
            );
        }
        // Permission denied and every other error: the
        // service may see what the clinic cannot, so
        // this is unjudgeable, never a fault.
        Err(_) => {
            verdict.unjudgeable += 1;
        }
    }
}

/// Display-safe text from disk: control characters
/// stripped by the shared sanitizer, length capped
/// so a hostile name cannot flood the report.
fn clean(text: &str) -> String {
    let cleaned = sys::sanitize_display(text);
    cleaned.chars().take(200).collect()
}

/// A unit name for display. The cap matches the
/// longest name systemd allows, so a real name is
/// never shortened into a different unit's name.
fn clean_unit(text: &str) -> String {
    let cleaned = sys::sanitize_display(text);
    cleaned.chars().take(255).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    /// A fixture machine: system folders under
    /// `etc/` and `usr/lib/`, user folders under
    /// `home/.config/`, programs wherever a test puts
    /// them. Unit files name programs by absolute
    /// path inside the fixture, the way real unit
    /// files name absolute paths on the machine.
    struct Fixture {
        dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Fixture {
            let fixture = Fixture {
                dir: tempfile::tempdir().unwrap(),
            };
            for sub in [
                "etc/systemd/system",
                "run/systemd/system",
                "usr/lib/systemd/system",
                "lib/systemd/system",
                "home/.config/systemd/user",
                "etc/systemd/user",
                "run/systemd/user",
                "usr/lib/systemd/user",
                "lib/systemd/user",
                "bin",
            ] {
                std::fs::create_dir_all(fixture.path(sub)).unwrap();
            }
            fixture
        }

        fn path(&self, sub: &str) -> PathBuf {
            self.dir.path().join(sub)
        }

        fn write(&self, sub: &str, text: &str) -> PathBuf {
            let path = self.path(sub);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, text).unwrap();
            path
        }

        /// An executable program inside the fixture.
        fn program(&self, name: &str) -> PathBuf {
            let path = self.write(&format!("bin/{}", name), "#!/bin/sh\n");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        }

        fn system_unit(&self, name: &str, body: &str) -> PathBuf {
            self.write(&format!("etc/systemd/system/{}", name), body)
        }

        fn user_unit(&self, name: &str, body: &str) -> PathBuf {
            self.write(&format!("home/.config/systemd/user/{}", name), body)
        }

        /// Enable a system unit the usual way: a link
        /// in multi-user.target.wants pointing at the
        /// unit file in /etc.
        fn enable_system(&self, name: &str) {
            self.enable_system_in("multi-user.target.wants", name);
        }

        fn enable_system_in(&self, wants: &str, name: &str) {
            let dir = self.path(&format!("etc/systemd/system/{}", wants));
            std::fs::create_dir_all(&dir).unwrap();
            symlink(format!("../{}", name), dir.join(name)).unwrap();
        }

        fn enable_user(&self, name: &str) {
            let dir = self.path("home/.config/systemd/user/default.target.wants");
            std::fs::create_dir_all(&dir).unwrap();
            symlink(format!("../{}", name), dir.join(name)).unwrap();
        }

        fn collect(&self) -> UnitProgramsSummary {
            self.collect_container(false)
        }

        fn collect_container(&self, container: bool) -> UnitProgramsSummary {
            let system = ScopeRoots {
                scope: UnitProgramScope::System,
                wants_parents: vec![
                    self.path("etc/systemd/system"),
                    self.path("usr/lib/systemd/system"),
                    self.path("lib/systemd/system"),
                ],
                search_dirs: vec![
                    self.path("etc/systemd/system"),
                    self.path("run/systemd/system"),
                    self.path("usr/lib/systemd/system"),
                    self.path("lib/systemd/system"),
                ],
            };
            let user = ScopeRoots {
                scope: UnitProgramScope::User,
                wants_parents: vec![self.path("home/.config/systemd/user")],
                search_dirs: vec![
                    self.path("home/.config/systemd/user"),
                    self.path("etc/systemd/user"),
                    self.path("run/systemd/user"),
                    self.path("usr/lib/systemd/user"),
                    self.path("lib/systemd/user"),
                ],
            };
            collect_from(&system, &user, container)
        }
    }

    fn service(exec: &str) -> String {
        format!(
            "[Unit]\nDescription=Fixture\n\n[Service]\nExecStart={}\n",
            exec
        )
    }

    #[test]
    fn enabled_missing_program_is_a_system_fault() {
        let f = Fixture::new();
        let missing = f.path("bin/gone");
        f.system_unit("backup.service", &service(&missing.to_string_lossy()));
        f.enable_system("backup.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Broken);
        assert_eq!(s.faults.len(), 1);
        let fault = &s.faults[0];
        assert_eq!(fault.unit, "backup.service");
        assert_eq!(fault.scope, UnitProgramScope::System);
        assert_eq!(fault.kind, UnitProgramFaultKind::ProgramMissing);
        assert_eq!(
            fault.program.as_deref(),
            Some(missing.to_string_lossy().as_ref())
        );
        assert!(fault
            .unit_file
            .as_deref()
            .unwrap()
            .ends_with("etc/systemd/system/backup.service"));
    }

    #[test]
    fn enabled_missing_program_is_a_user_fault() {
        let f = Fixture::new();
        let missing = f.path("bin/gone");
        f.user_unit("sync.service", &service(&missing.to_string_lossy()));
        f.enable_user("sync.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Broken);
        assert_eq!(s.faults[0].scope, UnitProgramScope::User);
        assert_eq!(s.faults[0].kind, UnitProgramFaultKind::ProgramMissing);
    }

    #[test]
    fn healthy_enabled_services_pass() {
        let f = Fixture::new();
        let program = f.program("backup");
        f.system_unit(
            "backup.service",
            &service(&format!("{} --daily", program.display())),
        );
        f.enable_system("backup.service");
        let sync = f.program("sync");
        f.user_unit("sync.service", &service(&sync.to_string_lossy()));
        f.enable_user("sync.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Healthy);
        assert!(
            s.detail.contains("checked 2 enabled services"),
            "{}",
            s.detail
        );
    }

    #[test]
    fn masked_units_stay_quiet() {
        let f = Fixture::new();
        let missing = f.path("bin/gone");
        f.system_unit("backup.service", &service(&missing.to_string_lossy()));
        // Mask on the unit file path, enable link in
        // place: deliberate, so quiet beside a healthy
        // service.
        std::fs::remove_file(f.path("etc/systemd/system/backup.service")).unwrap();
        symlink("/dev/null", f.path("etc/systemd/system/backup.service")).unwrap();
        f.enable_system("backup.service");
        let program = f.program("sync");
        f.system_unit("sync.service", &service(&program.to_string_lossy()));
        f.enable_system("sync.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Healthy);
        assert!(s.detail.contains("1 masked on purpose"), "{}", s.detail);

        // A mask on the enable link itself is quiet
        // the same way.
        let f = Fixture::new();
        f.system_unit("backup.service", &service(&missing.to_string_lossy()));
        let dir = f.path("etc/systemd/system/multi-user.target.wants");
        std::fs::create_dir_all(&dir).unwrap();
        symlink("/dev/null", dir.join("backup.service")).unwrap();
        let program = f.program("sync");
        f.system_unit("sync.service", &service(&program.to_string_lossy()));
        f.enable_system("sync.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Healthy);
    }

    #[test]
    fn dangling_enable_link_is_a_fault() {
        let f = Fixture::new();
        // Enabled, but the unit file was deleted with
        // the app and exists nowhere systemd looks.
        f.enable_system("backup.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Broken);
        assert_eq!(s.faults[0].kind, UnitProgramFaultKind::UnitFileMissing);
        assert_eq!(s.faults[0].program, None);
        assert_eq!(s.faults[0].unit_file, None);
    }

    #[test]
    fn dropin_reset_to_an_existing_program_clears_the_fault() {
        let f = Fixture::new();
        let missing = f.path("bin/gone");
        let program = f.program("backup");
        f.system_unit("backup.service", &service(&missing.to_string_lossy()));
        f.enable_system("backup.service");
        f.write(
            "etc/systemd/system/backup.service.d/override.conf",
            &format!("[Service]\nExecStart=\nExecStart={}\n", program.display()),
        );
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Healthy);
    }

    #[test]
    fn dropin_appending_a_missing_program_faults() {
        let f = Fixture::new();
        let program = f.program("backup");
        let missing = f.path("bin/gone");
        f.system_unit(
            "backup.service",
            &format!("[Service]\nType=oneshot\nExecStart={}\n", program.display()),
        );
        f.enable_system("backup.service");
        f.write(
            "etc/systemd/system/backup.service.d/extra.conf",
            &format!("[Service]\nExecStart={}\n", missing.display()),
        );
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Broken);
        assert_eq!(s.faults.len(), 1);
        assert_eq!(
            s.faults[0].program.as_deref(),
            Some(missing.to_string_lossy().as_ref())
        );
    }

    #[test]
    fn prefixes_are_stripped_and_dash_does_not_excuse() {
        let f = Fixture::new();
        let missing = f.path("bin/gone");
        f.system_unit(
            "backup.service",
            &service(&format!("-{} --daily", missing.display())),
        );
        f.enable_system("backup.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Broken);
        assert!(
            s.faults[0].detail.contains("only keeps systemd quiet"),
            "{}",
            s.faults[0].detail
        );

        let f = Fixture::new();
        let program = f.program("backup");
        for prefix in ["@", "+", "!", "!!", ":", "-+!", "@-"] {
            f.system_unit(
                "backup.service",
                &service(&format!("{}{} arg0", prefix, program.display())),
            );
            if !f
                .path("etc/systemd/system/multi-user.target.wants/backup.service")
                .exists()
            {
                f.enable_system("backup.service");
            }
            let s = f.collect();
            assert_eq!(s.state, UnitProgramsState::Healthy, "prefix {}", prefix);
        }
    }

    #[test]
    fn quoted_program_paths_are_read() {
        let f = Fixture::new();
        let program = f.program("my backup");
        f.system_unit(
            "backup.service",
            &service(&format!("\"{}\" --daily", program.display())),
        );
        f.enable_system("backup.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Healthy);

        let f = Fixture::new();
        let missing = f.path("bin/my gone");
        f.system_unit(
            "backup.service",
            &service(&format!("'{}' --daily", missing.display())),
        );
        f.enable_system("backup.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Broken);
        assert_eq!(
            s.faults[0].program.as_deref(),
            Some(missing.to_string_lossy().as_ref())
        );
    }

    #[test]
    fn variable_specifier_and_relative_paths_are_unjudgeable() {
        for exec in ["/opt/$APP/run", "/opt/%i/run", "backup --daily"] {
            let f = Fixture::new();
            f.system_unit("backup.service", &service(exec));
            f.enable_system("backup.service");
            let s = f.collect();
            assert_eq!(s.state, UnitProgramsState::Unknown, "{}", exec);
            assert_eq!(s.fault_count(), 0);
            assert!(
                s.detail.contains("none of their commands could be judged"),
                "{}",
                s.detail
            );
        }

        // Beside a judged healthy command, the summary
        // is healthy and names the unjudgeable count.
        let f = Fixture::new();
        let program = f.program("sync");
        f.system_unit("backup.service", &service("/opt/$APP/run"));
        f.enable_system("backup.service");
        f.system_unit("sync.service", &service(&program.to_string_lossy()));
        f.enable_system("sync.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Healthy);
        assert!(s.detail.contains("1 could not be judged"), "{}", s.detail);
    }

    #[test]
    fn root_directory_resolves_the_program_inside_it() {
        let f = Fixture::new();
        let root = f.path("rootfs");
        let inside = root.join("usr/bin/backup");
        std::fs::create_dir_all(inside.parent().unwrap()).unwrap();
        std::fs::write(&inside, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&inside, std::fs::Permissions::from_mode(0o755)).unwrap();
        f.system_unit(
            "backup.service",
            &format!(
                "[Service]\nRootDirectory={}\nExecStart=/usr/bin/backup\n",
                root.display()
            ),
        );
        f.enable_system("backup.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Healthy);

        std::fs::remove_file(&inside).unwrap();
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Broken);
        assert_eq!(
            s.faults[0].program.as_deref(),
            Some(inside.to_string_lossy().as_ref())
        );
        assert!(
            s.faults[0].detail.contains("RootDirectory"),
            "{}",
            s.faults[0].detail
        );
    }

    #[test]
    fn root_image_units_are_unjudgeable() {
        let f = Fixture::new();
        let missing = f.path("bin/gone");
        f.system_unit(
            "backup.service",
            &format!(
                "[Service]\nRootImage=/var/lib/images/backup.raw\nExecStart={}\n",
                missing.display()
            ),
        );
        f.enable_system("backup.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Unknown);
        assert_eq!(s.fault_count(), 0);
    }

    #[test]
    fn condition_guard_on_the_program_stays_quiet() {
        let f = Fixture::new();
        let missing = f.path("bin/gone");
        for condition in ["ConditionPathExists", "ConditionPathIsExecutable"] {
            f.system_unit(
                "backup.service",
                &format!(
                    "[Unit]\n{}={}\n\n[Service]\nExecStart={}\n",
                    condition,
                    missing.display(),
                    missing.display()
                ),
            );
            if !f
                .path("etc/systemd/system/multi-user.target.wants/backup.service")
                .exists()
            {
                f.enable_system("backup.service");
            }
            let s = f.collect();
            assert_eq!(s.state, UnitProgramsState::Healthy, "{}", condition);
        }

        // A negated guard says the opposite and
        // excuses nothing.
        f.system_unit(
            "backup.service",
            &format!(
                "[Unit]\nConditionPathExists=!{}\n\n[Service]\nExecStart={}\n",
                missing.display(),
                missing.display()
            ),
        );
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Broken);
    }

    #[test]
    fn template_instance_runs_from_the_template_file() {
        let f = Fixture::new();
        let missing = f.path("bin/gone");
        f.system_unit("worker@.service", &service(&missing.to_string_lossy()));
        let dir = f.path("etc/systemd/system/multi-user.target.wants");
        std::fs::create_dir_all(&dir).unwrap();
        symlink("../worker@.service", dir.join("worker@nightly.service")).unwrap();
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Broken);
        assert_eq!(s.faults[0].unit, "worker@nightly.service");

        // The instance link dangles, but the template
        // file in the search folders still answers.
        let f = Fixture::new();
        let program = f.program("worker");
        f.write(
            "usr/lib/systemd/system/worker@.service",
            &service(&program.to_string_lossy()),
        );
        let dir = f.path("etc/systemd/system/multi-user.target.wants");
        std::fs::create_dir_all(&dir).unwrap();
        symlink("../worker@.service", dir.join("worker@nightly.service")).unwrap();
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Healthy);
    }

    #[test]
    fn not_executable_and_directory_programs_fault() {
        let f = Fixture::new();
        let program = f.write("bin/backup", "#!/bin/sh\n");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o644)).unwrap();
        f.system_unit("backup.service", &service(&program.to_string_lossy()));
        f.enable_system("backup.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Broken);
        assert_eq!(s.faults[0].kind, UnitProgramFaultKind::ProgramNotExecutable);
        assert!(
            s.faults[0].detail.contains("no execute permission"),
            "{}",
            s.faults[0].detail
        );

        let f = Fixture::new();
        let folder = f.path("bin/backup");
        std::fs::create_dir_all(&folder).unwrap();
        f.system_unit("backup.service", &service(&folder.to_string_lossy()));
        f.enable_system("backup.service");
        let s = f.collect();
        assert_eq!(s.faults[0].kind, UnitProgramFaultKind::ProgramNotExecutable);
        assert!(
            s.faults[0].detail.contains("it is a folder"),
            "{}",
            s.faults[0].detail
        );
    }

    #[test]
    fn dangling_program_link_is_missing() {
        let f = Fixture::new();
        let link = f.path("bin/backup");
        symlink(f.path("bin/gone"), &link).unwrap();
        f.system_unit("backup.service", &service(&link.to_string_lossy()));
        f.enable_system("backup.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Broken);
        assert_eq!(s.faults[0].kind, UnitProgramFaultKind::ProgramMissing);
    }

    #[test]
    fn container_is_unknown() {
        let f = Fixture::new();
        let missing = f.path("bin/gone");
        f.system_unit("backup.service", &service(&missing.to_string_lossy()));
        f.enable_system("backup.service");
        let s = f.collect_container(true);
        assert_eq!(s.state, UnitProgramsState::Unknown);
        assert!(s.container);
        assert_eq!(s.fault_count(), 0);
    }

    #[test]
    fn no_unit_folders_and_no_enabled_services_are_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let missing = |scope| ScopeRoots {
            scope,
            wants_parents: vec![dir.path().join("nope")],
            search_dirs: vec![dir.path().join("nope")],
        };
        let s = collect_from(
            &missing(UnitProgramScope::System),
            &missing(UnitProgramScope::User),
            false,
        );
        assert_eq!(s.state, UnitProgramsState::Unknown);
        assert!(s.detail.contains("no systemd unit folders"), "{}", s.detail);

        let f = Fixture::new();
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Unknown);
        assert!(s.detail.contains("no enabled services"), "{}", s.detail);
    }

    #[test]
    fn faults_cap_with_a_hidden_count_system_first() {
        let f = Fixture::new();
        for n in 1..=13 {
            let name = format!("svc{:02}.service", n);
            f.system_unit(&name, &service(&f.path("bin/gone").to_string_lossy()));
            f.enable_system(&name);
        }
        let missing = f.path("bin/gone");
        f.user_unit("sync.service", &service(&missing.to_string_lossy()));
        f.enable_user("sync.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Broken);
        assert_eq!(s.faults.len(), MAX_FAULTS);
        assert_eq!(s.hidden_faults, 4);
        assert_eq!(s.fault_count(), 14);
        assert!(s.faults.iter().all(|x| x.scope == UnitProgramScope::System));
    }

    #[test]
    fn hostile_names_are_sanitized() {
        let f = Fixture::new();
        let missing = f.path("bin/gone\u{7}bell");
        f.system_unit("backup.service", &service(&missing.to_string_lossy()));
        f.enable_system("backup.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Broken);
        assert!(!s.faults[0].program.as_deref().unwrap().contains('\u{7}'));
        assert!(!s.faults[0].detail.contains('\u{7}'));
    }

    #[test]
    fn unit_enabled_for_two_targets_counts_once() {
        let f = Fixture::new();
        let missing = f.path("bin/gone");
        f.system_unit("backup.service", &service(&missing.to_string_lossy()));
        f.enable_system_in("multi-user.target.wants", "backup.service");
        f.enable_system_in("graphical.target.wants", "backup.service");
        let s = f.collect();
        assert_eq!(s.fault_count(), 1);
    }

    #[test]
    fn vendor_wants_enable_services() {
        let f = Fixture::new();
        let missing = f.path("bin/gone");
        f.write(
            "usr/lib/systemd/system/backup.service",
            &service(&missing.to_string_lossy()),
        );
        let dir = f.path("usr/lib/systemd/system/multi-user.target.wants");
        std::fs::create_dir_all(&dir).unwrap();
        symlink("../backup.service", dir.join("backup.service")).unwrap();
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Broken);
        assert_eq!(s.faults[0].scope, UnitProgramScope::System);
    }

    #[test]
    fn continuations_comments_and_semicolons_are_read() {
        let f = Fixture::new();
        let program = f.program("backup");
        let other = f.program("sync");
        f.system_unit(
            "backup.service",
            &format!(
                "# a comment\n; another\n[Service]\nType=oneshot\nExecStart={} \\\n    --daily ; {}\n",
                program.display(),
                other.display()
            ),
        );
        f.enable_system("backup.service");
        let s = f.collect();
        assert_eq!(s.state, UnitProgramsState::Healthy);
        assert!(s.detail.contains("2 commands judged"), "{}", s.detail);
    }
}
