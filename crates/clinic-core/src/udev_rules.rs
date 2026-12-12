//! Admin-written udev rules: do the helper programs
//! they name still exist, and does the loader read
//! the files at all?
//!
//! The udev rules an owner writes by hand (the
//! `*.rules` files in /etc/udev/rules.d,
//! /run/udev/rules.d, and /usr/local/lib/udev/rules.d,
//! where guides tell owners to set device
//! permissions, symlinks, and renames) can name
//! helper programs: `RUN+=` runs one when a device
//! event matches, `PROGRAM==` tests the device with
//! one, and `IMPORT{program}=` imports device
//! properties from one. When the named program no
//! longer exists (uninstalled, moved, a guide
//! written for another distro) or cannot run, udev
//! fails the rule in silence: the device appears,
//! the permission or symlink the rule was for
//! quietly never happens, and nothing the owner
//! sees says why. A rule file whose name does not
//! end in `.rules` is never read at all, so its
//! rules never even fail.
//!
//! The judge here reads the folders the way the
//! loader reads them, and only proven states score:
//!
//! - The rules folders are read in precedence
//!   order (/etc, /run, /usr/local/lib, /usr/lib,
//!   and /lib under udev/rules.d); a file with the
//!   same name in an earlier folder masks the later
//!   ones, and a link to /dev/null is a deliberate
//!   mask that stays quiet. Files are deduplicated
//!   by their real path, so the merged /usr/lib and
//!   /lib folders do not double count.
//! - Only the admin folders (/etc, /run, and
//!   /usr/local/lib) are judged for faults. The
//!   vendor folders (/usr/lib and /lib) ship rules
//!   for hardware and software that may not be
//!   installed on this machine, so a vendor rule
//!   naming a missing helper is deliberate and must
//!   never score. Masking still applies across all
//!   folders, so an admin file masking a vendor
//!   file is judged once, as admin.
//! - In an admin `.rules` file, each program named
//!   by `RUN+=`, `RUN=`, `RUN:=` (never
//!   `RUN{builtin}`, which names a built-in, not a
//!   program file), `PROGRAM==`, `PROGRAM!=`, or
//!   `IMPORT{program}=` is judged: the program is
//!   the first word of the quoted value, and
//!   arguments after it are never carried. An
//!   absolute path must exist as a regular
//!   executable file, following links, so a
//!   dangling link is missing and a folder at the
//!   path is not a runnable program. A bare name is
//!   resolved the way udev resolves it, in
//!   /usr/lib/udev and then /lib/udev. A program
//!   written with `$` or `%` substitutions, a
//!   relative path with a slash, or characters
//!   outside a plain path set counts as
//!   unjudgeable, never as a fault, because the
//!   name the loader would run cannot be proven
//!   from the file alone.
//! - A non-`.rules` file in an admin folder is a
//!   fault only when it contains a udev-looking
//!   assignment (a known rule key with a rule
//!   operator and a quoted value) and its name is
//!   not a README or a backup name, because only
//!   then is it proven that rules were written
//!   where the loader never looks. A prose note is
//!   not proof.
//! - States the evidence cannot prove read as
//!   unknown with the reason named: a container
//!   (the host owns the devices), no udev rules
//!   folders at all, or an admin rule file that
//!   could not be read. No admin rules written at
//!   all is healthy: nothing written, nothing
//!   broken. Unknown never claims clean.
//!
//! The udev-rules check scores this summary;
//! `clinic hardware` carries the same summary
//! beside the machine it describes, because device
//! rules are part of how the hardware behaves, so
//! the tool and the checkup never disagree.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;
use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The
/// hardware report treats this exact text as "not
/// collected".
pub const NOT_COLLECTED: &str = "Device rules (udev) were not collected for this report.";

/// Most faults listed in the summary; the rest are
/// counted in `hidden_faults`.
const MAX_FAULTS: usize = 10;

/// Rule entries examined at most across every
/// folder. A real machine has a few hundred vendor
/// files at most; a longer list counts the rest as
/// unjudgeable rather than scanning without bound.
const MAX_ENTRIES: usize = 1024;

/// Rule files read at most this far. A longer file
/// counts as unreadable instead of being judged on
/// a truncated read, because a fault could sit past
/// the cut.
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// The udev rules folders in precedence order,
/// relative to the root, with whether the folder
/// holds admin-written rules: a file in an earlier
/// folder masks a file with the same name in a
/// later one, and only the admin folders are judged
/// for faults.
const RULES_DIRS: &[(&str, bool)] = &[
    ("etc/udev/rules.d", true),
    ("run/udev/rules.d", true),
    ("usr/local/lib/udev/rules.d", true),
    ("usr/lib/udev/rules.d", false),
    ("lib/udev/rules.d", false),
];

/// The folders udev searches for a bare helper
/// name, relative to the root, in search order.
const HELPER_DIRS: &[&str] = &["usr/lib/udev", "lib/udev"];

/// Rule keys that make a line look like a udev
/// rule when they carry a rule operator and a
/// quoted value.
const RULE_KEYS: &[&str] = &[
    "SUBSYSTEM",
    "KERNEL",
    "ACTION",
    "ATTR",
    "ATTRS",
    "ENV",
    "TAG",
    "SYMLINK",
    "MODE",
    "OWNER",
    "GROUP",
    "RUN",
    "PROGRAM",
    "IMPORT",
    "GOTO",
    "LABEL",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UdevRulesState {
    /// Every judged helper exists and can run, or
    /// no admin rules are written at all.
    Healthy,
    /// A written rule names a helper that cannot
    /// run, or a rule file is never read.
    Broken,
    /// The admin-written udev rules could not be
    /// judged.
    #[default]
    Unknown,
}

impl UdevRulesState {
    pub fn label(&self) -> &'static str {
        match self {
            UdevRulesState::Healthy => "healthy",
            UdevRulesState::Broken => "broken",
            UdevRulesState::Unknown => "could not be verified",
        }
    }
}

/// What kind of fault one entry names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UdevRulesFaultKind {
    /// The rule names a helper program that does
    /// not exist.
    ProgramMissing,
    /// The helper program exists but cannot run:
    /// no execute permission, or the path is a
    /// folder or another non-program file.
    ProgramNotExecutable,
    /// The file sits in an admin rules folder but
    /// its name does not end in `.rules`, so the
    /// loader never reads it.
    IgnoredFile,
}

/// One proven fault in the admin-written udev
/// rules. Arguments written after the program name
/// are never carried: the file, line, and program
/// are enough to find it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdevRulesFault {
    pub kind: UdevRulesFaultKind,
    /// The rule file the fault is in.
    pub file: String,
    /// The line the fault is on. For an ignored
    /// file, the first rule-looking line in it.
    pub line: Option<u64>,
    /// The helper program, or the rule key that
    /// proves an ignored file holds rules.
    pub subject: Option<String>,
    /// The fault in plain words.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdevRulesSummary {
    pub state: UdevRulesState,
    /// Proven faults, in file and line order, at
    /// most 10.
    pub faults: Vec<UdevRulesFault>,
    /// Faults beyond the cap.
    pub hidden_faults: usize,
    /// Helper programs judged: the program exists
    /// and can run, or is proven missing or not
    /// executable.
    pub helpers_checked: usize,
    /// Admin rule files read and judged.
    pub files_checked: usize,
    /// Helpers and entries that could not be judged
    /// either way (substitutions in the program
    /// name, relative paths, names outside the
    /// plain set, entries past the scan bound).
    /// Counted, never faulted.
    pub unjudgeable: usize,
    pub detail: String,
}

impl Default for UdevRulesSummary {
    fn default() -> Self {
        UdevRulesSummary {
            state: UdevRulesState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            helpers_checked: 0,
            files_checked: 0,
            unjudgeable: 0,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

impl UdevRulesSummary {
    /// Total proven faults, listed plus hidden.
    pub fn fault_count(&self) -> usize {
        self.faults.len() + self.hidden_faults
    }

    fn unknown(detail: String) -> Self {
        UdevRulesSummary {
            detail,
            ..UdevRulesSummary::default()
        }
    }
}

/// Collect the udev-rules summary for the real
/// system.
pub fn collect_udev_rules() -> UdevRulesSummary {
    evaluate(Path::new("/"), in_container())
}

/// One admin rule file the loader would read, as
/// discovery found it.
struct Candidate {
    /// Path under the root, for reading.
    path: PathBuf,
    /// Display path, root-relative with a leading
    /// slash, sanitized.
    display: String,
}

/// One helper program named by a rule.
struct Helper {
    file: String,
    line: u64,
    /// The key that named it, in plain words for
    /// the fault detail.
    role: &'static str,
    program: String,
}

/// Classify the admin-written udev rules under
/// `root`. Pure over the filesystem under that
/// root, so tests drive it with fixture folders.
/// `container` says the host owns the devices.
pub fn evaluate(root: &Path, container: bool) -> UdevRulesSummary {
    if container {
        return UdevRulesSummary::unknown(
            "running in a container; the host owns the devices and their rules, so the admin-written udev rules are not judged.".to_string(),
        );
    }

    let mut faults: Vec<UdevRulesFault> = Vec::new();
    let mut unreadable: Vec<String> = Vec::new();
    let mut unjudgeable = 0usize;
    let mut entries_seen = 0usize;
    let mut truncated = false;
    let mut folders_found = 0usize;

    // Discovery: the rules folders in precedence
    // order. Same-name files in later folders are
    // masked; /dev/null links mask on purpose; the
    // same real file reached twice is judged once.
    // Vendor files take part in masking but are
    // never read or judged.
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut seen_names: HashSet<std::ffi::OsString> = HashSet::new();
    let mut seen_real: HashSet<PathBuf> = HashSet::new();

    for (dir_rel, admin) in RULES_DIRS {
        let dir = root.join(dir_rel);
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => {
                folders_found += 1;
                entries
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                // The folder exists but cannot be
                // listed. An admin folder in that
                // state leaves rules unjudged; a
                // vendor folder cannot mask an admin
                // file, so it changes nothing.
                folders_found += 1;
                if *admin {
                    unreadable.push(format!("/{} could not be read", dir_rel));
                }
                continue;
            }
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if entries_seen >= MAX_ENTRIES {
                truncated = true;
                break;
            }
            entries_seen += 1;
            let Some(name) = path.file_name().map(|n| n.to_os_string()) else {
                continue;
            };
            if !seen_names.insert(name.clone()) {
                // Masked by the same name in an
                // earlier folder; the loader never
                // reads it.
                continue;
            }
            if !admin {
                // A vendor file: it masks the same
                // name in later folders, and that is
                // all. Its helpers are never judged.
                continue;
            }
            let name_text = name.to_string_lossy().into_owned();
            let display = format!("/{}/{}", dir_rel, clean(&name_text));
            if is_dev_null_mask(root, &path) {
                // A deliberate mask: this name is
                // blocked on purpose, and it masks
                // the same name in later folders.
                continue;
            }
            let is_rules = name_text.ends_with(".rules");
            match std::fs::metadata(&path) {
                Ok(meta) if meta.is_file() => {}
                Ok(meta) if meta.is_dir() => {
                    if is_rules {
                        // A folder where the loader
                        // expects a file: it cannot be
                        // read as rules.
                        unreadable.push(format!("{} could not be read", display));
                    }
                    continue;
                }
                Ok(_) => continue,
                Err(_) => {
                    // A dangling link or an entry that
                    // cannot be examined. Only a
                    // .rules name proves the loader
                    // would try to read it.
                    if is_rules {
                        unreadable.push(format!("{} could not be read", display));
                    }
                    continue;
                }
            }
            if is_rules {
                push_candidate(&mut candidates, &mut seen_real, path, display);
            } else if !is_quiet_name(&name_text) {
                // Not read by the loader. It is a
                // fault only when it provably holds
                // rules.
                if let Some((line, key)) = first_rule_line(&path) {
                    faults.push(UdevRulesFault {
                        kind: UdevRulesFaultKind::IgnoredFile,
                        file: display.clone(),
                        line: Some(line),
                        subject: Some(key.clone()),
                        detail: format!(
                            "this file sits in /{} but its name does not end in .rules, so the loader never reads it and the rules in it, starting with the {} assignment on line {}, never take effect.",
                            dir_rel, key, line
                        ),
                    });
                }
            }
        }
        if truncated {
            break;
        }
    }

    if truncated {
        unjudgeable += 1;
    }

    if folders_found == 0 {
        return UdevRulesSummary::unknown(
            "no udev rules folders were found (/etc/udev/rules.d, /run/udev/rules.d, /usr/local/lib/udev/rules.d, /usr/lib/udev/rules.d, and /lib/udev/rules.d are all absent), so the admin-written udev rules are not judged.".to_string(),
        );
    }

    // Read every admin rule file's helpers.
    let mut helpers: Vec<Helper> = Vec::new();
    let mut files_checked = 0usize;
    for candidate in &candidates {
        let text = match read_rules(&candidate.path) {
            Some(text) => text,
            None => {
                unreadable.push(format!("{} could not be read", candidate.display));
                continue;
            }
        };
        files_checked += 1;
        for (index, raw) in text.lines().enumerate() {
            for (role, program) in line_helpers(raw) {
                helpers.push(Helper {
                    file: candidate.display.clone(),
                    line: index as u64 + 1,
                    role,
                    program,
                });
            }
        }
    }

    // Judge each named helper against the files
    // that exist.
    let mut helpers_checked = 0usize;
    for helper in &helpers {
        match judge_helper(root, &helper.program) {
            HelperVerdict::Runs => helpers_checked += 1,
            HelperVerdict::Unjudgeable => unjudgeable += 1,
            HelperVerdict::Missing(detail) => {
                helpers_checked += 1;
                faults.push(UdevRulesFault {
                    kind: UdevRulesFaultKind::ProgramMissing,
                    file: helper.file.clone(),
                    line: Some(helper.line),
                    subject: Some(clean(&helper.program)),
                    detail: format!(
                        "{} the helper program {}, but {}, so the rule quietly does nothing when a device event matches it and the device setup it was for never happens.",
                        helper.role,
                        clean(&helper.program),
                        detail
                    ),
                });
            }
            HelperVerdict::NotExecutable(detail) => {
                helpers_checked += 1;
                faults.push(UdevRulesFault {
                    kind: UdevRulesFaultKind::ProgramNotExecutable,
                    file: helper.file.clone(),
                    line: Some(helper.line),
                    subject: Some(clean(&helper.program)),
                    detail: format!(
                        "{} the helper program {}, but {}, so udev cannot run it and the device setup the rule was for quietly never happens.",
                        helper.role,
                        clean(&helper.program),
                        detail
                    ),
                });
            }
        }
    }

    faults.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then(a.line.unwrap_or(u64::MAX).cmp(&b.line.unwrap_or(u64::MAX)))
            .then(a.subject.cmp(&b.subject))
    });
    faults.dedup_by(|a, b| {
        a.kind == b.kind && a.file == b.file && a.line == b.line && a.subject == b.subject
    });

    if !faults.is_empty() {
        let count = faults.len();
        let hidden_faults = count.saturating_sub(MAX_FAULTS);
        faults.truncate(MAX_FAULTS);
        let mut detail = if count == 1 {
            "the admin-written udev rules have 1 fault, so device setup written in them quietly never happens.".to_string()
        } else {
            format!(
                "the admin-written udev rules have {} faults, so device setup written in them quietly never happens.",
                count
            )
        };
        if !unreadable.is_empty() {
            detail.push_str(&format!(
                " {} also could not be read, so the list may not be complete.",
                unreadable[0]
            ));
        }
        return UdevRulesSummary {
            state: UdevRulesState::Broken,
            faults,
            hidden_faults,
            helpers_checked,
            files_checked,
            unjudgeable,
            detail,
        };
    }

    if !unreadable.is_empty() {
        return UdevRulesSummary {
            state: UdevRulesState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            helpers_checked,
            files_checked,
            unjudgeable,
            detail: format!(
                "{}, so the admin-written udev rules are not fully judged.",
                unreadable[0]
            ),
        };
    }

    let detail = if files_checked == 0 && unjudgeable == 0 {
        "no admin-written udev rules were found in /etc/udev/rules.d, /run/udev/rules.d, or /usr/local/lib/udev/rules.d; nothing is written, so nothing is broken.".to_string()
    } else if helpers_checked == 0 {
        let mut detail = format!(
            "checked {} admin udev rule {}: no helper programs are named, and nothing provably broken was written.",
            files_checked,
            if files_checked == 1 { "file" } else { "files" }
        );
        if unjudgeable > 0 {
            detail.push_str(&format!(
                " {} {} could not be judged either way and {} not counted as broken.",
                unjudgeable,
                if unjudgeable == 1 {
                    "helper"
                } else {
                    "helpers"
                },
                if unjudgeable == 1 { "is" } else { "are" }
            ));
        }
        detail
    } else {
        let mut detail = format!(
            "checked {} helper {} named in {} admin udev rule {}: every helper exists and can run.",
            helpers_checked,
            if helpers_checked == 1 {
                "program"
            } else {
                "programs"
            },
            files_checked,
            if files_checked == 1 { "file" } else { "files" }
        );
        if unjudgeable > 0 {
            detail.push_str(&format!(
                " {} {} could not be judged either way and {} not counted as broken.",
                unjudgeable,
                if unjudgeable == 1 {
                    "helper"
                } else {
                    "helpers"
                },
                if unjudgeable == 1 { "is" } else { "are" }
            ));
        }
        detail
    };
    UdevRulesSummary {
        state: UdevRulesState::Healthy,
        faults: Vec::new(),
        hidden_faults: 0,
        helpers_checked,
        files_checked,
        unjudgeable,
        detail,
    }
}

/// Add a candidate unless the same real file was
/// already reached under another name.
fn push_candidate(
    candidates: &mut Vec<Candidate>,
    seen_real: &mut HashSet<PathBuf>,
    path: PathBuf,
    display: String,
) {
    let real = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    if seen_real.insert(real) {
        candidates.push(Candidate { path, display });
    }
}

/// True when `path` is a link to /dev/null: the
/// deliberate mask that blocks a rule file name.
fn is_dev_null_mask(root: &Path, path: &Path) -> bool {
    let Ok(target) = std::fs::read_link(path) else {
        return false;
    };
    if target == Path::new("/dev/null") {
        return true;
    }
    // A relative link to the root's own dev/null.
    let joined = if target.is_absolute() {
        target
    } else {
        path.parent()
            .map(|parent| parent.join(&target))
            .unwrap_or(target)
    };
    match (
        std::fs::canonicalize(&joined),
        std::fs::canonicalize(root.join("dev/null")),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Names in an admin rules folder that stay quiet
/// even when the file holds rules: READMEs and the
/// backup names editors and package managers leave
/// behind, which nobody expects the loader to read.
fn is_quiet_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("readme")
        || name.ends_with('~')
        || lower.ends_with(".bak")
        || lower.ends_with(".orig")
        || lower.ends_with(".rpmnew")
        || lower.ends_with(".rpmsave")
        || lower.contains(".dpkg-")
}

/// Read a rule file whole, or None when it cannot
/// be read or is longer than the cap.
fn read_rules(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > MAX_FILE_BYTES {
        return None;
    }
    sys::read_capped(path, MAX_FILE_BYTES)
}

/// One assignment from a rule line: the key as
/// written (with any `{...}` part), the operator,
/// and the quoted value when the value is quoted.
struct Assignment {
    key: String,
    operator: &'static str,
    value: Option<String>,
}

/// Split one rule line into its assignments. A rule
/// is a comma-separated list of key, operator, and
/// quoted value; commas inside quotes or braces do
/// not split. Blank lines and comment lines hold
/// no assignments.
fn line_assignments(raw: &str) -> Vec<Assignment> {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') {
        return Vec::new();
    }
    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut brace_depth = 0usize;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_quotes => {
                current.push(c);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(c);
            }
            '{' if !in_quotes => {
                brace_depth += 1;
                current.push(c);
            }
            '}' if !in_quotes => {
                brace_depth = brace_depth.saturating_sub(1);
                current.push(c);
            }
            ',' if !in_quotes && brace_depth == 0 => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    parts.push(current);

    parts
        .iter()
        .filter_map(|part| parse_assignment(part))
        .collect()
}

/// Parse one `KEY operator "value"` piece. The
/// operator is the first of `==`, `!=`, `+=`, `:=`,
/// or `=` outside the key's braces; the value is
/// the first quoted string after it, when quoted.
fn parse_assignment(part: &str) -> Option<Assignment> {
    let part = part.trim();
    let bytes = part.as_bytes();
    let mut brace_depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b'=' | b'!' | b'+' | b':' if brace_depth == 0 => {
                let rest = &part[i..];
                let operator = ["==", "!=", "+=", ":=", "="]
                    .iter()
                    .find(|op| rest.starts_with(**op))?;
                let key = part[..i].trim().to_string();
                if key.is_empty() {
                    return None;
                }
                let value = quoted_value(rest[operator.len()..].trim_start());
                return Some(Assignment {
                    key,
                    operator,
                    value,
                });
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The contents of a leading quoted string, with
/// backslash escapes resolved, or None when the
/// text does not start with a closed quote.
fn quoted_value(text: &str) -> Option<String> {
    let mut chars = text.chars();
    if chars.next() != Some('"') {
        return None;
    }
    let mut value = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(value),
            '\\' => {
                let next = chars.next()?;
                value.push(next);
            }
            _ => value.push(c),
        }
    }
    None
}

/// The helper programs one rule line names, with
/// the role each key plays in plain words. The
/// program is the first word of the quoted value;
/// arguments after it are dropped here and never
/// carried. `RUN{builtin}` names a built-in, not
/// a program file, and stays out.
fn line_helpers(raw: &str) -> Vec<(&'static str, String)> {
    let mut helpers = Vec::new();
    for assignment in line_assignments(raw) {
        let role = match (assignment.key.as_str(), assignment.operator) {
            ("RUN", "+=") | ("RUN", "=") | ("RUN", ":=") => "runs",
            ("PROGRAM", "==") | ("PROGRAM", "!=") => "tests the device with",
            ("IMPORT{program}", "=") => "imports device properties from",
            _ => continue,
        };
        let Some(value) = assignment.value else {
            continue;
        };
        let program = value
            .split_whitespace()
            .next()
            .map(|word| word.to_string())
            .unwrap_or_default();
        helpers.push((role, program));
    }
    helpers
}

/// The first rule-looking line in a file the loader
/// never reads: a known rule key with a rule
/// operator and a quoted value. Returns the line
/// number and the key. A prose note fails that
/// test, because a sentence about rules is not
/// proof rules were written there.
fn first_rule_line(path: &Path) -> Option<(u64, String)> {
    let text = read_rules(path)?;
    for (index, raw) in text.lines().enumerate() {
        for assignment in line_assignments(raw) {
            let base = assignment.key.split('{').next().unwrap_or(&assignment.key);
            if RULE_KEYS.contains(&base) && assignment.value.is_some() {
                return Some((index as u64 + 1, base.to_string()));
            }
        }
    }
    None
}

/// What judging one named helper found.
enum HelperVerdict {
    /// The program exists and can run.
    Runs,
    /// The name cannot be proven either way from
    /// the file alone.
    Unjudgeable,
    /// The program does not exist; the text says
    /// where it was looked for.
    Missing(String),
    /// The program exists but cannot run; the text
    /// says why.
    NotExecutable(String),
}

/// Whether a program name can be judged: only the
/// plain path characters. A name with `$` or `%`
/// substitutions, shell characters, or glob
/// characters cannot be proven either way here,
/// and neither can a relative path with a slash,
/// because where udev would look for it is not
/// proven from the rule alone.
fn program_judgeable(program: &str) -> bool {
    !program.is_empty()
        && program.len() <= 512
        && program != "."
        && program != ".."
        && program != "/"
        && program
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | '@'))
        && (program.starts_with('/') || !program.contains('/'))
}

/// Judge one named helper against the files under
/// `root`: an absolute path as written, a bare name
/// in the folders udev searches.
fn judge_helper(root: &Path, program: &str) -> HelperVerdict {
    if !program_judgeable(program) {
        return HelperVerdict::Unjudgeable;
    }
    if let Some(rest) = program.strip_prefix('/') {
        let path = root.join(rest);
        return judge_path(&path, &clean(program), "no such program exists");
    }
    // A bare name: udev searches its helper folders
    // in order and runs the first match, so the
    // first folder holding the name decides.
    for dir_rel in HELPER_DIRS {
        let path = root.join(dir_rel).join(program);
        if std::fs::symlink_metadata(&path).is_ok() {
            let display = format!("/{}/{}", dir_rel, clean(program));
            return judge_path(&path, &display, "the program it resolves to does not exist");
        }
    }
    HelperVerdict::Missing(
        "no program by that name exists in /usr/lib/udev or /lib/udev, the folders udev searches for a bare helper name"
            .to_string(),
    )
}

/// Judge one resolved program path: it must be a
/// regular executable file, following links. A
/// dangling link is missing; a folder or another
/// non-program file cannot run.
fn judge_path(path: &Path, display: &str, missing: &str) -> HelperVerdict {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => {
            if meta.permissions().mode() & 0o111 != 0 {
                HelperVerdict::Runs
            } else {
                HelperVerdict::NotExecutable(format!(
                    "{} exists but is not executable (no execute permission)",
                    display
                ))
            }
        }
        Ok(meta) if meta.is_dir() => HelperVerdict::NotExecutable(format!(
            "{} is a folder, not a program that can run",
            display
        )),
        Ok(_) => HelperVerdict::NotExecutable(format!(
            "{} is not a regular file that can run as a program",
            display
        )),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            // The program may exist behind a folder
            // this account cannot search, and udev
            // runs as root, so nothing is proven.
            HelperVerdict::Unjudgeable
        }
        Err(_) => {
            if std::fs::symlink_metadata(path).is_ok() {
                HelperVerdict::Missing(format!("{} is a link whose target does not exist", display))
            } else {
                HelperVerdict::Missing(missing.to_string())
            }
        }
    }
}

/// Display-safe text from a rule file: control
/// characters stripped by the shared sanitizer,
/// length capped so a hostile name cannot flood
/// the report.
fn clean(text: &str) -> String {
    let cleaned = sys::sanitize_display(text);
    cleaned.chars().take(200).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A fixture root with the admin and vendor
    /// rules folders present and empty.
    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (dir_rel, _) in RULES_DIRS {
            std::fs::create_dir_all(dir.path().join(dir_rel)).unwrap();
        }
        dir
    }

    fn write(root: &Path, rel: &str, body: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
    }

    fn write_program(root: &Path, rel: &str, executable: bool) {
        write(root, rel, "#!/bin/sh\n");
        let mode = if executable { 0o755 } else { 0o644 };
        std::fs::set_permissions(root.join(rel), std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn run(dir: &tempfile::TempDir) -> UdevRulesSummary {
        evaluate(dir.path(), false)
    }

    #[test]
    fn healthy_absolute_helper_passes() {
        let dir = fixture();
        write_program(dir.path(), "usr/local/bin/fix-perms", true);
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "SUBSYSTEM==\"usb\", RUN+=\"/usr/local/bin/fix-perms\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Healthy);
        assert_eq!(s.helpers_checked, 1);
        assert_eq!(s.files_checked, 1);
        assert!(
            s.detail.contains("checked 1 helper program"),
            "{}",
            s.detail
        );
    }

    #[test]
    fn healthy_bare_helper_in_the_udev_folder_passes() {
        let dir = fixture();
        write_program(dir.path(), "usr/lib/udev/my-helper", true);
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "KERNEL==\"sd*\", PROGRAM==\"my-helper\", IMPORT{program}=\"my-helper\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Healthy);
        assert_eq!(s.helpers_checked, 2);
    }

    #[test]
    fn bare_helper_in_the_lib_folder_passes() {
        let dir = fixture();
        write_program(dir.path(), "lib/udev/my-helper", true);
        write(
            dir.path(),
            "run/udev/rules.d/99-device.rules",
            "RUN=\"my-helper\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Healthy);
        assert_eq!(s.helpers_checked, 1);
    }

    #[test]
    fn missing_absolute_helper_is_a_fault_with_file_line_and_name() {
        let dir = fixture();
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "# my device\nSUBSYSTEM==\"usb\", RUN+=\"/usr/local/bin/gone-helper\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Broken);
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.faults[0].kind, UdevRulesFaultKind::ProgramMissing);
        assert_eq!(s.faults[0].file, "/etc/udev/rules.d/99-device.rules");
        assert_eq!(s.faults[0].line, Some(2));
        assert_eq!(
            s.faults[0].subject.as_deref(),
            Some("/usr/local/bin/gone-helper")
        );
        assert!(
            s.faults[0].detail.contains("no such program exists"),
            "{}",
            s.faults[0].detail
        );
    }

    #[test]
    fn not_executable_helper_is_a_fault() {
        let dir = fixture();
        write_program(dir.path(), "usr/local/bin/fix-perms", false);
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "RUN:=\"/usr/local/bin/fix-perms\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Broken);
        assert_eq!(s.faults[0].kind, UdevRulesFaultKind::ProgramNotExecutable);
        assert!(
            s.faults[0].detail.contains("not executable"),
            "{}",
            s.faults[0].detail
        );
    }

    #[test]
    fn folder_at_the_program_path_cannot_run() {
        let dir = fixture();
        std::fs::create_dir_all(dir.path().join("usr/local/bin/fix-perms")).unwrap();
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "RUN+=\"/usr/local/bin/fix-perms\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Broken);
        assert_eq!(s.faults[0].kind, UdevRulesFaultKind::ProgramNotExecutable);
        assert!(
            s.faults[0].detail.contains("is a folder"),
            "{}",
            s.faults[0].detail
        );
    }

    #[test]
    fn dangling_link_helper_is_missing() {
        let dir = fixture();
        std::fs::create_dir_all(dir.path().join("usr/local/bin")).unwrap();
        std::os::unix::fs::symlink(
            "/opt/gone/fix-perms",
            dir.path().join("usr/local/bin/fix-perms"),
        )
        .unwrap();
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "RUN+=\"/usr/local/bin/fix-perms\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Broken);
        assert_eq!(s.faults[0].kind, UdevRulesFaultKind::ProgramMissing);
        assert!(
            s.faults[0]
                .detail
                .contains("link whose target does not exist"),
            "{}",
            s.faults[0].detail
        );
    }

    #[test]
    fn link_to_an_executable_helper_passes() {
        let dir = fixture();
        write_program(dir.path(), "opt/tools/fix-perms", true);
        std::fs::create_dir_all(dir.path().join("usr/local/bin")).unwrap();
        std::os::unix::fs::symlink(
            "../../../opt/tools/fix-perms",
            dir.path().join("usr/local/bin/fix-perms"),
        )
        .unwrap();
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "RUN+=\"/usr/local/bin/fix-perms\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Healthy);
        assert_eq!(s.helpers_checked, 1);
    }

    #[test]
    fn bare_missing_helper_names_both_search_folders() {
        let dir = fixture();
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "PROGRAM!=\"gone-helper\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Broken);
        assert_eq!(s.faults[0].kind, UdevRulesFaultKind::ProgramMissing);
        assert_eq!(s.faults[0].subject.as_deref(), Some("gone-helper"));
        assert!(
            s.faults[0].detail.contains("/usr/lib/udev or /lib/udev"),
            "{}",
            s.faults[0].detail
        );
        assert!(
            s.faults[0].detail.contains("tests the device with"),
            "{}",
            s.faults[0].detail
        );
    }

    #[test]
    fn bare_not_executable_helper_is_a_fault() {
        let dir = fixture();
        write_program(dir.path(), "usr/lib/udev/my-helper", false);
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "IMPORT{program}=\"my-helper\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Broken);
        assert_eq!(s.faults[0].kind, UdevRulesFaultKind::ProgramNotExecutable);
        assert!(
            s.faults[0].detail.contains("/usr/lib/udev/my-helper"),
            "{}",
            s.faults[0].detail
        );
        assert!(
            s.faults[0]
                .detail
                .contains("imports device properties from"),
            "{}",
            s.faults[0].detail
        );
    }

    #[test]
    fn substitutions_and_relative_paths_are_unjudgeable() {
        let dir = fixture();
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "RUN+=\"/usr/local/bin/fix-$env{ID}\"\n\
             RUN+=\"/usr/local/bin/fix-%k\"\n\
             RUN+=\"bin/fix-perms\"\n\
             RUN+=\"./fix-perms\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Healthy);
        assert_eq!(s.helpers_checked, 0);
        assert_eq!(s.unjudgeable, 4);
    }

    #[test]
    fn run_builtin_and_other_keys_are_not_helpers() {
        let dir = fixture();
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "SUBSYSTEM==\"usb\", RUN{builtin}+=\"kmod load gone_module\", \
             ENV{MY_HELPER}=\"/gone/helper\", ATTR{power/control}=\"auto\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Healthy);
        assert_eq!(s.helpers_checked, 0);
        assert_eq!(s.unjudgeable, 0);
    }

    #[test]
    fn arguments_after_the_program_are_never_carried() {
        let dir = fixture();
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "RUN+=\"/usr/local/bin/gone-helper secret_option=1\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Broken);
        assert!(
            !s.faults[0].detail.contains("secret_option"),
            "no arguments carried"
        );
        assert_eq!(
            s.faults[0].subject.as_deref(),
            Some("/usr/local/bin/gone-helper")
        );
    }

    #[test]
    fn vendor_rule_missing_helper_stays_quiet() {
        let dir = fixture();
        write(
            dir.path(),
            "usr/lib/udev/rules.d/60-vendor.rules",
            "RUN+=\"/usr/lib/vendor/gone-helper\"\n",
        );
        write(
            dir.path(),
            "lib/udev/rules.d/61-vendor.rules",
            "RUN+=\"gone-helper\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Healthy);
        assert_eq!(s.helpers_checked, 0);
        assert_eq!(s.files_checked, 0);
    }

    #[test]
    fn admin_file_masking_a_vendor_file_is_judged_once_as_admin() {
        let dir = fixture();
        write(
            dir.path(),
            "etc/udev/rules.d/60-device.rules",
            "RUN+=\"/usr/local/bin/gone-helper\"\n",
        );
        write(
            dir.path(),
            "usr/lib/udev/rules.d/60-device.rules",
            "RUN+=\"/usr/lib/vendor/also-gone\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Broken);
        assert_eq!(s.fault_count(), 1);
        assert_eq!(s.files_checked, 1);
        assert_eq!(
            s.faults[0].subject.as_deref(),
            Some("/usr/local/bin/gone-helper")
        );
    }

    #[test]
    fn earlier_folder_masks_the_same_name_later() {
        let dir = fixture();
        write_program(dir.path(), "usr/local/bin/fix-perms", true);
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "RUN+=\"/usr/local/bin/fix-perms\"\n",
        );
        write(
            dir.path(),
            "run/udev/rules.d/99-device.rules",
            "RUN+=\"/usr/local/bin/gone-helper\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Healthy);
        assert_eq!(s.files_checked, 1);
        assert_eq!(s.helpers_checked, 1);
    }

    #[test]
    fn dev_null_mask_is_quiet_and_masks_later_folders() {
        let dir = fixture();
        std::os::unix::fs::symlink(
            "/dev/null",
            dir.path().join("etc/udev/rules.d/99-device.rules"),
        )
        .unwrap();
        write(
            dir.path(),
            "usr/lib/udev/rules.d/99-device.rules",
            "RUN+=\"/usr/lib/vendor/gone-helper\"\n",
        );
        write(
            dir.path(),
            "run/udev/rules.d/99-device.rules",
            "RUN+=\"/usr/local/bin/gone-helper\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Healthy);
        assert_eq!(s.files_checked, 0);
        assert_eq!(s.helpers_checked, 0);
    }

    #[test]
    fn same_real_file_reached_twice_is_judged_once() {
        let dir = fixture();
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "RUN+=\"/usr/local/bin/gone-helper\"\n",
        );
        std::os::unix::fs::symlink(
            "../../../../../etc/udev/rules.d/99-device.rules",
            dir.path().join("usr/local/lib/udev/rules.d/98-link.rules"),
        )
        .unwrap();
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Broken);
        assert_eq!(s.fault_count(), 1);
        assert_eq!(s.files_checked, 1);
    }

    #[test]
    fn ignored_non_rules_file_with_rules_is_a_fault() {
        let dir = fixture();
        write(
            dir.path(),
            "etc/udev/rules.d/99-device",
            "# my device\nSUBSYSTEM==\"usb\", MODE=\"0666\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Broken);
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.faults[0].kind, UdevRulesFaultKind::IgnoredFile);
        assert_eq!(s.faults[0].file, "/etc/udev/rules.d/99-device");
        assert_eq!(s.faults[0].line, Some(2));
        assert_eq!(s.faults[0].subject.as_deref(), Some("SUBSYSTEM"));
    }

    #[test]
    fn prose_note_and_quiet_names_stay_quiet() {
        let dir = fixture();
        write(
            dir.path(),
            "etc/udev/rules.d/notes.txt",
            "remember: the MODE = fast setting broke the printer,\n\
             and SUBSYSTEM stuff is in the guide.\n",
        );
        for name in [
            "README.rules.txt",
            "99-device.rules.bak",
            "99-device.rules.orig",
            "99-device.rules.dpkg-old",
            "99-device.rules.rpmnew",
            "99-device.rules.rpmsave",
            "99-device.rules~",
        ] {
            write(
                dir.path(),
                &format!("etc/udev/rules.d/{}", name),
                "SUBSYSTEM==\"usb\", RUN+=\"/gone/helper\"\n",
            );
        }
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Healthy);
        assert_eq!(s.files_checked, 0);
    }

    #[test]
    fn vendor_ignored_file_stays_quiet() {
        let dir = fixture();
        write(
            dir.path(),
            "usr/lib/udev/rules.d/60-vendor",
            "SUBSYSTEM==\"usb\", MODE=\"0666\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Healthy);
    }

    #[test]
    fn unreadable_admin_rule_file_is_unknown_not_clean() {
        let dir = fixture();
        // A folder with a .rules name cannot be read
        // as rules, on any account.
        std::fs::create_dir_all(dir.path().join("etc/udev/rules.d/99-device.rules")).unwrap();
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Unknown);
        assert!(s.detail.contains("could not be read"), "{}", s.detail);
    }

    #[test]
    fn oversize_admin_rule_file_is_unknown_not_clean() {
        let dir = fixture();
        let body = format!("# {}\n", "x".repeat(MAX_FILE_BYTES as usize));
        write(dir.path(), "etc/udev/rules.d/99-device.rules", &body);
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Unknown);
        assert!(s.detail.contains("could not be read"), "{}", s.detail);
    }

    #[test]
    fn faults_elsewhere_still_score_beside_an_unreadable_file() {
        let dir = fixture();
        std::fs::create_dir_all(dir.path().join("etc/udev/rules.d/98-broken.rules")).unwrap();
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "RUN+=\"/usr/local/bin/gone-helper\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Broken);
        assert_eq!(s.fault_count(), 1);
        assert!(s.detail.contains("could not be read"), "{}", s.detail);
    }

    #[test]
    fn no_rules_folders_at_all_is_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Unknown);
        assert!(
            s.detail.contains("no udev rules folders were found"),
            "{}",
            s.detail
        );
    }

    #[test]
    fn no_admin_rules_is_healthy() {
        let dir = fixture();
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Healthy);
        assert_eq!(s.files_checked, 0);
        assert!(
            s.detail.contains("no admin-written udev rules were found"),
            "{}",
            s.detail
        );

        // Vendor folders alone are also healthy:
        // nothing admin-written, nothing broken.
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "usr/lib/udev/rules.d/60-vendor.rules",
            "RUN+=\"/usr/lib/vendor/gone-helper\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Healthy);
        assert_eq!(s.files_checked, 0);
    }

    #[test]
    fn admin_rules_without_helpers_are_healthy() {
        let dir = fixture();
        write(
            dir.path(),
            "usr/local/lib/udev/rules.d/99-device.rules",
            "SUBSYSTEM==\"usb\", MODE=\"0666\", SYMLINK+=\"mydevice\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Healthy);
        assert_eq!(s.files_checked, 1);
        assert_eq!(s.helpers_checked, 0);
        assert!(
            s.detail.contains("no helper programs are named"),
            "{}",
            s.detail
        );
    }

    #[test]
    fn container_is_unknown_with_the_host_named() {
        let dir = fixture();
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "RUN+=\"/usr/local/bin/gone-helper\"\n",
        );
        let s = evaluate(dir.path(), true);
        assert_eq!(s.state, UdevRulesState::Unknown);
        assert!(s.detail.contains("host owns"), "{}", s.detail);
    }

    #[test]
    fn faults_cap_with_a_hidden_count() {
        let dir = fixture();
        let mut body = String::new();
        for n in 1..=13 {
            body.push_str(&format!("RUN+=\"/usr/local/bin/gone-helper-{}\"\n", n));
        }
        write(dir.path(), "etc/udev/rules.d/99-device.rules", &body);
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Broken);
        assert_eq!(s.faults.len(), MAX_FAULTS);
        assert_eq!(s.hidden_faults, 3);
        assert_eq!(s.fault_count(), 13);
        assert_eq!(s.helpers_checked, 13);
    }

    #[test]
    fn hostile_names_are_sanitized_and_capped() {
        let dir = fixture();
        let long_name = format!("99-{}.rules", "a".repeat(240));
        write(
            dir.path(),
            &format!("etc/udev/rules.d/{}", long_name),
            "RUN+=\"/usr/local/bin/gone-helper\"\n",
        );
        write(
            dir.path(),
            "etc/udev/rules.d/98-bell\u{7}.rules",
            "RUN+=\"/usr/local/bin/gone-helper\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Broken);
        assert_eq!(s.faults.len(), 2);
        for fault in &s.faults {
            assert!(fault.file.chars().count() <= 220, "{}", fault.file);
            assert!(!fault.file.contains('\u{7}'));
        }
    }

    #[test]
    fn quoted_commas_and_braces_do_not_split_assignments() {
        let dir = fixture();
        write_program(dir.path(), "usr/local/bin/fix-perms", true);
        write(
            dir.path(),
            "etc/udev/rules.d/99-device.rules",
            "ATTR{product}==\"a,b{c}\", RUN += \"/usr/local/bin/fix-perms\" , MODE=\"0666\"\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, UdevRulesState::Healthy);
        assert_eq!(s.helpers_checked, 1);
    }
}
