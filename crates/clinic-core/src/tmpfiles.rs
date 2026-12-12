//! Temporary file rules: will the runtime folders
//! and files the machine promises actually be made?
//!
//! systemd-tmpfiles creates and cleans the runtime
//! folders and files a machine needs (/run sockets
//! and locks, /tmp and /var/tmp aging, log files with
//! the right owner) from the `*.conf` files in the
//! tmpfiles.d folders, at boot and again on a
//! cleanup timer. Each line names a type, a path,
//! and optionally a mode, an owner, a group, an age,
//! and an argument. The setup goes stale in silence:
//! a package is removed and its snippet still names
//! the user it created, a mode or age is mistyped in
//! an edit, a copy source moves. systemd skips the
//! line, logs a complaint nobody reads, and the
//! folder a service needs is missing or owned by the
//! wrong account when the service starts. A file in
//! an admin tmpfiles.d folder whose name does not
//! end in `.conf` is never read at all, so its lines
//! never even fail.
//!
//! This module reads the configuration the way
//! systemd-tmpfiles reads it and judges only proven
//! states:
//!
//! - The tmpfiles.d folders are read in precedence
//!   order; a file with the same name in an earlier
//!   folder masks the later ones, and a link to
//!   /dev/null is a deliberate mask that stays quiet.
//!   Files are deduplicated by their real path, so
//!   the merged /usr/lib and /lib folders do not
//!   double count. Only `*.conf` files are read by
//!   systemd. No configuration files at all is
//!   healthy: nothing is created or cleaned this
//!   way, so nothing is broken.
//! - A line is judged on what can be proven from
//!   the line itself and the accounts that exist: a
//!   type systemd does not know, a line with no path
//!   field, a path that is not absolute, a mode that
//!   is not octal, an age that is not a time span, a
//!   user or group that provably does not exist, and
//!   a copy line whose source file is gone. Each is
//!   a line systemd skips, so the folder, file, or
//!   cleanup it promises does not happen.
//! - An account exists when the local account files
//!   name it, when a sysusers.d line defines it (the
//!   account may be created at boot before tmpfiles
//!   runs), or when the system account lookup
//!   (getent) resolves it. When the lookup cannot
//!   answer and the local files do not name the
//!   account, the field counts as unjudgeable, never
//!   as a fault, because a network account service
//!   could be the one that resolves it.
//! - Deliberate states stay quiet. Adjust-only
//!   lines (the ones that only fix mode, owner, or
//!   attributes when the path already exists) naming
//!   a path that does not exist are stock vendor
//!   practice, and so are symlink targets, exclusion
//!   and removal paths, and paths written with
//!   specifiers or glob patterns: none of them prove
//!   anything is broken. A copy line with no source
//!   named uses the factory tree, and a source under
//!   a runtime folder or the factory tree may
//!   legitimately appear later, so both count as
//!   unjudgeable. The argument of every other line
//!   (file contents, ACLs, attributes) is never
//!   carried.
//! - A non-`.conf` file is a fault only in the
//!   admin folders (/etc and /run), only when its
//!   name is not a README or a backup name, and
//!   only when it holds at least one line shaped
//!   like a tmpfiles entry, because only then is it
//!   proven that rules were written where systemd
//!   never looks. Vendor folders ship files for
//!   software that may not be installed, so a stray
//!   vendor file stays quiet.
//! - A container and a configuration file that
//!   cannot be read read as unknown with the reason
//!   named. Unknown never claims clean.
//!
//! The tmpfiles check scores this summary; `clinic
//! boot` carries the same summary beside the boot
//! timing, because boot is when these rules first
//! run, so the tool and the checkup never disagree.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;
use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The boot
/// report treats this exact text as "not collected".
pub const NOT_COLLECTED: &str = "Temporary file rules were not collected for this report.";

/// Most faults listed in the summary; the rest are
/// counted in `hidden_faults`.
const MAX_FAULTS: usize = 10;

/// Entries examined at most across every folder. A
/// real machine has a few hundred; a longer list
/// counts the rest as unjudgeable rather than
/// scanning without bound.
const MAX_ENTRIES: usize = 2048;

/// Directory entries examined at most across every
/// folder, config files and stray files counted.
const MAX_FILES: usize = 512;

/// Config files read at most this far. A longer file
/// counts as unreadable instead of being judged on a
/// truncated read, because a fault could sit past
/// the cut.
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// Account lookups through getent at most, distinct
/// names counted. Only names the configuration
/// actually writes are ever looked up.
const MAX_LOOKUPS: usize = 128;

/// The tmpfiles.d folders in precedence order,
/// relative to the root: a file in an earlier folder
/// masks a file with the same name in a later one.
/// The first two are the admin folders.
const TMPFILES_D_DIRS: &[&str] = &[
    "etc/tmpfiles.d",
    "run/tmpfiles.d",
    "usr/local/lib/tmpfiles.d",
    "usr/lib/tmpfiles.d",
    "lib/tmpfiles.d",
];

/// The sysusers.d folders in precedence order,
/// relative to the root. A user or group a line
/// here defines counts as existing, because
/// systemd-sysusers creates it at boot.
const SYSUSERS_D_DIRS: &[&str] = &[
    "etc/sysusers.d",
    "run/sysusers.d",
    "usr/local/lib/sysusers.d",
    "usr/lib/sysusers.d",
    "lib/sysusers.d",
];

/// The entry types systemd-tmpfiles knows. Anything
/// else in the first field is a line systemd skips.
const KNOWN_TYPES: &str = "fFwdDvqQpLcbCxXrRzZtThHaAe";

/// Modifier characters that may follow the type
/// letter: boot-only, truncate or force, ignore
/// errors, only-if-absent, adjust-only-when-older,
/// and the credential form.
const TYPE_MODIFIERS: &str = "!+-=~^";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TmpfilesState {
    /// Every judged entry is a line systemd can
    /// apply, or no rules are written at all.
    Healthy,
    /// A written line or file never takes effect.
    Broken,
    /// The tmpfiles configuration could not be
    /// judged.
    #[default]
    Unknown,
}

impl TmpfilesState {
    pub fn label(&self) -> &'static str {
        match self {
            TmpfilesState::Healthy => "healthy",
            TmpfilesState::Broken => "broken",
            TmpfilesState::Unknown => "could not be verified",
        }
    }
}

/// What kind of fault one entry names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TmpfilesFaultKind {
    /// The type field names no type systemd knows,
    /// or carries a modifier systemd does not know.
    UnknownType,
    /// The line has a type but no path field.
    MalformedLine,
    /// The path field is not an absolute path.
    RelativePath,
    /// The mode field is not an octal mode.
    BadMode,
    /// The age field is not a time span systemd
    /// understands.
    BadAge,
    /// The user field names an account that does
    /// not exist.
    MissingUser,
    /// The group field names a group that does not
    /// exist.
    MissingGroup,
    /// A copy line names a source file that does
    /// not exist.
    MissingCopySource,
    /// The file sits in an admin tmpfiles.d folder
    /// but its name does not end in `.conf`, so
    /// systemd never reads it.
    IgnoredFile,
}

/// One proven fault in the tmpfiles configuration.
/// The argument a line carries (file contents, ACLs,
/// attributes) is never carried; the one exception
/// is a copy line's source path, which is the
/// subject of its fault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TmpfilesFault {
    pub kind: TmpfilesFaultKind,
    /// The config file the fault is in.
    pub file: String,
    /// The line the fault is on. For an ignored
    /// file, the first entry-shaped line in it.
    pub line: Option<u64>,
    /// The path or account name the fault is about.
    pub subject: Option<String>,
    /// The fault in plain words.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TmpfilesSummary {
    pub state: TmpfilesState,
    /// Proven faults, in file and line order, at
    /// most 10.
    pub faults: Vec<TmpfilesFault>,
    /// Faults beyond the cap.
    pub hidden_faults: usize,
    /// Entries judged: lines that name a type, in
    /// files systemd reads.
    pub entries_checked: usize,
    /// Config files read and judged.
    pub files_checked: usize,
    /// Entries and fields that could not be judged
    /// either way (a specifier account, an account
    /// the lookup could not answer for, a copy
    /// source under a runtime folder, entries past
    /// the scan bound). Counted, never faulted.
    pub unjudgeable: usize,
    pub detail: String,
}

impl Default for TmpfilesSummary {
    fn default() -> Self {
        TmpfilesSummary {
            state: TmpfilesState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            entries_checked: 0,
            files_checked: 0,
            unjudgeable: 0,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

impl TmpfilesSummary {
    /// Total proven faults, listed plus hidden.
    pub fn fault_count(&self) -> usize {
        self.faults.len() + self.hidden_faults
    }

    fn unknown(detail: String) -> Self {
        TmpfilesSummary {
            detail,
            ..TmpfilesSummary::default()
        }
    }
}

/// An account lookup for names the local account
/// files and sysusers.d do not name: the database
/// ("passwd" or "group") and the name go in, and
/// the answer is `Some(true)` when the account
/// exists, `Some(false)` when it provably does not,
/// and `None` when the lookup cannot answer, which
/// counts as unjudgeable and never as a fault.
pub type AccountLookup<'a> = dyn Fn(&str, &str) -> Option<bool> + 'a;

/// Collect the tmpfiles summary for the real system.
pub fn collect_tmpfiles() -> TmpfilesSummary {
    // getent answers through whatever account
    // services the machine is configured with, so a
    // network account counts as existing. Answers
    // are cached per name and the number of lookups
    // is bounded; only names the configuration
    // writes are ever asked about. A getent that
    // cannot run answers None, which the judge
    // counts as unjudgeable.
    let cache: RefCell<HashMap<(String, String), Option<bool>>> = RefCell::new(HashMap::new());
    let lookup = |database: &str, name: &str| -> Option<bool> {
        let key = (database.to_string(), name.to_string());
        if let Some(answer) = cache.borrow().get(&key) {
            return *answer;
        }
        if cache.borrow().len() >= MAX_LOOKUPS {
            return None;
        }
        let answer = sys::run_capture_timeout(
            "getent",
            &[database, name],
            std::time::Duration::from_secs(2),
        )
        .map(|out| out.success);
        cache.borrow_mut().insert(key, answer);
        answer
    };
    evaluate(Path::new("/"), in_container(), &lookup)
}

/// One config file systemd would read, as discovery
/// found it.
struct Candidate {
    /// Path under the root, for reading.
    path: PathBuf,
    /// Display path, root-relative with a leading
    /// slash, sanitized.
    display: String,
}

/// The account names that provably exist without
/// asking the system lookup: the local account
/// files plus the sysusers.d definitions.
#[derive(Default)]
struct KnownAccounts {
    users: HashSet<String>,
    groups: HashSet<String>,
}

/// Classify the tmpfiles configuration under `root`.
/// Pure over the filesystem under that root plus the
/// injected account `lookup`, so tests drive it with
/// fixture folders. `container` says the host owns
/// the runtime folders.
pub fn evaluate(root: &Path, container: bool, lookup: &AccountLookup) -> TmpfilesSummary {
    if container {
        return TmpfilesSummary::unknown(
            "running in a container; the host owns the runtime folders, so the tmpfiles configuration is not judged."
                .to_string(),
        );
    }

    let mut faults: Vec<TmpfilesFault> = Vec::new();
    let mut unreadable: Vec<String> = Vec::new();
    let mut unjudgeable = 0usize;
    let mut files_seen = 0usize;
    let mut truncated = false;

    // Discovery: the tmpfiles.d folders in
    // precedence order. Same-name files in later
    // folders are masked; /dev/null links mask on
    // purpose; the same real file reached twice is
    // judged once.
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut seen_names: HashSet<std::ffi::OsString> = HashSet::new();
    let mut seen_real: HashSet<PathBuf> = HashSet::new();

    for (index, dir_rel) in TMPFILES_D_DIRS.iter().enumerate() {
        let admin = index < 2;
        let dir = root.join(dir_rel);
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                unreadable.push(format!("/{} could not be read", dir_rel));
                continue;
            }
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if files_seen >= MAX_FILES {
                truncated = true;
                break;
            }
            files_seen += 1;
            let Some(name) = path.file_name().map(|n| n.to_os_string()) else {
                continue;
            };
            if !seen_names.insert(name.clone()) {
                // Masked by the same name in an earlier
                // folder; systemd never reads it.
                continue;
            }
            let name_text = name.to_string_lossy().into_owned();
            let display = format!("/{}/{}", dir_rel, clean(&name_text));
            if is_dev_null_mask(root, &path) {
                // A deliberate mask: this name is
                // blocked on purpose, and it masks the
                // same name in later folders.
                continue;
            }
            let is_conf = name_text.ends_with(".conf");
            match std::fs::metadata(&path) {
                Ok(meta) if meta.is_file() => {}
                Ok(meta) if meta.is_dir() => {
                    if is_conf {
                        // A folder where systemd expects
                        // a file: it cannot be read as
                        // configuration.
                        unreadable.push(format!("{} could not be read", display));
                    }
                    continue;
                }
                Ok(_) => continue,
                Err(_) => {
                    // A dangling link or an entry that
                    // cannot be examined. Only a .conf
                    // name proves systemd would try to
                    // read it.
                    if is_conf {
                        unjudgeable += 1;
                    }
                    continue;
                }
            }
            if is_conf {
                push_candidate(&mut candidates, &mut seen_real, path, display);
            } else if admin && !is_quiet_name(&name_text) {
                // Not read by systemd. In an admin
                // folder it is a fault only when it
                // provably holds entries; vendor
                // folders ship files for software that
                // may not be installed, so a stray
                // vendor file stays quiet.
                if let Some((line, subject)) = first_entry(&path) {
                    faults.push(TmpfilesFault {
                        kind: TmpfilesFaultKind::IgnoredFile,
                        file: display.clone(),
                        line: Some(line),
                        subject: Some(clean(&subject)),
                        detail: format!(
                            "this file sits in /{} but its name does not end in .conf, so systemd never reads it and the rules it writes, starting with {}, never run at boot or on the cleanup timer.",
                            dir_rel,
                            clean(&subject)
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

    // Judge every candidate file's entries against
    // the accounts that exist.
    let accounts = known_accounts(root);
    let mut entries_checked = 0usize;
    let mut files_checked = 0usize;
    let mut entries_truncated = false;
    for candidate in &candidates {
        let text = match read_config(&candidate.path) {
            Some(text) => text,
            None => {
                unreadable.push(format!("{} could not be read", candidate.display));
                continue;
            }
        };
        files_checked += 1;
        for (index, raw) in text.lines().enumerate() {
            let Some(fields) = parse_line(raw) else {
                continue;
            };
            if entries_checked >= MAX_ENTRIES {
                entries_truncated = true;
                break;
            }
            entries_checked += 1;
            judge_entry(
                root,
                &candidate.display,
                index as u64 + 1,
                &fields,
                &accounts,
                lookup,
                &mut faults,
                &mut unjudgeable,
            );
        }
        if entries_truncated {
            unjudgeable += 1;
            break;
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
            "the tmpfiles configuration has 1 fault, so a rule systemd should apply at boot or on its cleanup timer is skipped, or a file is never read."
                .to_string()
        } else {
            format!(
                "the tmpfiles configuration has {} faults, so rules systemd should apply at boot or on its cleanup timer are skipped, or files are never read.",
                count
            )
        };
        if !unreadable.is_empty() {
            detail.push_str(&format!(
                " {} also could not be read, so the list may not be complete.",
                unreadable[0]
            ));
        }
        return TmpfilesSummary {
            state: TmpfilesState::Broken,
            faults,
            hidden_faults,
            entries_checked,
            files_checked,
            unjudgeable,
            detail,
        };
    }

    if !unreadable.is_empty() {
        return TmpfilesSummary {
            state: TmpfilesState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            entries_checked,
            files_checked,
            unjudgeable,
            detail: format!(
                "{}, so the tmpfiles configuration is not fully judged.",
                unreadable[0]
            ),
        };
    }

    let detail = if files_checked == 0 && unjudgeable == 0 {
        "no tmpfiles configuration files were found in the tmpfiles.d folders; nothing is created or cleaned this way, so nothing is broken."
            .to_string()
    } else if entries_checked == 0 {
        format!(
            "no tmpfiles entries were found in {} {}; nothing is written, so nothing is broken.",
            files_checked,
            if files_checked == 1 { "file" } else { "files" }
        )
    } else {
        let mut detail = format!(
            "checked {} {} in {} {}: every judged entry names a type systemd knows, an absolute path, a valid mode and age, and accounts that exist.",
            entries_checked,
            if entries_checked == 1 {
                "entry"
            } else {
                "entries"
            },
            files_checked,
            if files_checked == 1 { "file" } else { "files" }
        );
        if unjudgeable > 0 {
            detail.push_str(&format!(
                " {} {} could not be judged either way and {} not counted as broken.",
                unjudgeable,
                if unjudgeable == 1 { "field" } else { "fields" },
                if unjudgeable == 1 { "is" } else { "are" }
            ));
        }
        detail
    };
    TmpfilesSummary {
        state: TmpfilesState::Healthy,
        faults: Vec::new(),
        hidden_faults: 0,
        entries_checked,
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
/// deliberate mask that blocks a config name.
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

/// Names in a tmpfiles.d folder that stay quiet
/// even when the file holds entries: READMEs and
/// the backup names editors and package managers
/// leave behind, which nobody expects systemd to
/// read.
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

/// Read a config file whole, or None when it cannot
/// be read or is longer than the cap.
fn read_config(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > MAX_FILE_BYTES {
        return None;
    }
    sys::read_capped(path, MAX_FILE_BYTES)
}

/// One parsed line: the first six fields (type,
/// path, mode, user, group, age) as far as they are
/// written, plus the argument, which is the rest of
/// the line and is only ever read for a copy line's
/// source path.
struct Entry {
    fields: Vec<String>,
    argument: Option<String>,
}

/// Parse one line into its fields. Blank lines and
/// lines starting with `#` return None. The first
/// six fields are tokenized honoring double quotes
/// and backslash escapes, because a path with
/// spaces is written quoted; the argument is the
/// rest of the line, taken whole.
fn parse_line(raw: &str) -> Option<Entry> {
    let line = raw.trim_start();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut fields = Vec::new();
    let mut rest = line;
    while fields.len() < 6 {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let (field, tail) = take_field(rest);
        fields.push(field);
        rest = tail;
    }
    let argument = {
        let tail = rest.trim();
        if tail.is_empty() {
            None
        } else {
            Some(tail.to_string())
        }
    };
    Some(Entry { fields, argument })
}

/// Take one field off the front of `text`, honoring
/// a double-quoted field and backslash escapes, and
/// return it with the remainder. Escapes follow the
/// usual systemd spelling: `\x20` is a space, `\"`
/// and `\\` are themselves, and any other escaped
/// character stands for itself.
fn take_field(text: &str) -> (String, &str) {
    let bytes = text.as_bytes();
    let mut field = String::new();
    let mut i = 0usize;
    let quoted = bytes.first() == Some(&b'"');
    if quoted {
        i = 1;
    }
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c == '\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1] as char;
            if next == 'x' && i + 3 < bytes.len() {
                if let Ok(value) = u8::from_str_radix(&text[i + 2..i + 4], 16) {
                    field.push(value as char);
                    i += 4;
                    continue;
                }
            }
            field.push(match next {
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                other => other,
            });
            i += 2;
            continue;
        }
        if quoted && c == '"' {
            i += 1;
            break;
        }
        if !quoted && c.is_whitespace() {
            break;
        }
        // Copy the whole UTF-8 character, not one
        // byte of it.
        let ch_len = text[i..].chars().next().map_or(1, char::len_utf8);
        field.push_str(&text[i..i + ch_len]);
        i += ch_len;
    }
    (field, &text[i..])
}

/// The first entry-shaped line in a file systemd
/// never reads, when the file provably holds rules:
/// a line whose type systemd knows and whose path
/// is absolute. Returns the line number and the
/// path it names.
fn first_entry(path: &Path) -> Option<(u64, String)> {
    let text = read_config(path)?;
    for (index, raw) in text.lines().enumerate() {
        let Some(entry) = parse_line(raw) else {
            continue;
        };
        if entry.fields.len() >= 2
            && known_type(&entry.fields[0])
            && entry.fields[1].starts_with('/')
        {
            return Some((index as u64 + 1, entry.fields[1].clone()));
        }
    }
    None
}

/// Whether a type field is one systemd knows: a
/// known type letter followed only by known
/// modifier characters.
fn known_type(field: &str) -> bool {
    let mut chars = field.chars();
    match chars.next() {
        Some(first) if KNOWN_TYPES.contains(first) => chars.all(|c| TYPE_MODIFIERS.contains(c)),
        _ => false,
    }
}

/// Judge one entry, pushing a fault for every
/// proven problem on the line. A line systemd
/// cannot read at all (unknown type, no path, a
/// relative path) earns that one fault and no
/// more, because systemd skips the whole line.
#[allow(clippy::too_many_arguments)]
fn judge_entry(
    root: &Path,
    file: &str,
    line: u64,
    entry: &Entry,
    accounts: &KnownAccounts,
    lookup: &AccountLookup,
    faults: &mut Vec<TmpfilesFault>,
    unjudgeable: &mut usize,
) {
    let mut fault = |kind: TmpfilesFaultKind, subject: Option<String>, detail: String| {
        faults.push(TmpfilesFault {
            kind,
            file: file.to_string(),
            line: Some(line),
            subject: subject.map(|s| clean(&s)),
            detail,
        });
    };

    let type_field = &entry.fields[0];
    if !known_type(type_field) {
        fault(
            TmpfilesFaultKind::UnknownType,
            Some(type_field.clone()),
            format!(
                "names the type {}, which systemd does not know, so systemd skips the whole line and the rule it writes never runs.",
                clean(type_field)
            ),
        );
        return;
    }
    let kind = type_field.chars().next().unwrap_or(' ');
    if entry.fields.len() < 2 {
        fault(
            TmpfilesFaultKind::MalformedLine,
            None,
            "names a type but no path, so systemd skips the line and the rule it was meant to write never runs."
                .to_string(),
        );
        return;
    }
    let path = &entry.fields[1];
    if !path.starts_with('/') && !path.starts_with('%') {
        fault(
            TmpfilesFaultKind::RelativePath,
            Some(path.clone()),
            format!(
                "names the path {}, which is not an absolute path, so systemd skips the line and the rule it writes never runs.",
                clean(path)
            ),
        );
        return;
    }

    // The mode, user, group, and age fields may be
    // omitted, and a dash means the default. A
    // leading colon on the mode, user, or group is
    // systemd's spelling for applying the value
    // only in the cases it documents, so the value
    // after it is what gets judged.
    if let Some(mode) = entry.fields.get(2) {
        let mode = mode.strip_prefix(':').unwrap_or(mode);
        if mode != "-" && !valid_mode(mode) {
            fault(
                TmpfilesFaultKind::BadMode,
                Some(path.clone()),
                format!(
                    "gives {} the mode {}, which is not an octal mode systemd understands, so systemd skips the line and the rule it writes never runs.",
                    clean(path),
                    clean(mode)
                ),
            );
        }
    }
    if let Some(user) = entry.fields.get(3) {
        judge_account(
            user.strip_prefix(':').unwrap_or(user),
            true,
            path,
            accounts,
            lookup,
            &mut fault,
            unjudgeable,
        );
    }
    if let Some(group) = entry.fields.get(4) {
        judge_account(
            group.strip_prefix(':').unwrap_or(group),
            false,
            path,
            accounts,
            lookup,
            &mut fault,
            unjudgeable,
        );
    }
    if let Some(age) = entry.fields.get(5) {
        if age != "-" && age != "0" && !valid_age(age) {
            fault(
                TmpfilesFaultKind::BadAge,
                Some(path.clone()),
                format!(
                    "gives {} the age {}, which is not a time span systemd understands, so systemd skips the line and the cleanup it promises never runs.",
                    clean(path),
                    clean(age)
                ),
            );
        }
    }

    if kind == 'C' {
        judge_copy_source(
            root,
            path,
            entry.argument.as_deref(),
            &mut fault,
            unjudgeable,
        );
    }
}

/// Judge one user or group field. A dash, a number,
/// and a name the local files or sysusers.d define
/// are quiet. A specifier, a name outside the plain
/// account-name set, and a name the lookup cannot
/// answer for count as unjudgeable. Only a name the
/// lookup proves missing is a fault.
#[allow(clippy::too_many_arguments)]
fn judge_account(
    name: &str,
    user: bool,
    path: &str,
    accounts: &KnownAccounts,
    lookup: &AccountLookup,
    fault: &mut dyn FnMut(TmpfilesFaultKind, Option<String>, String),
    unjudgeable: &mut usize,
) {
    if name == "-" || name.is_empty() {
        return;
    }
    if name.chars().all(|c| c.is_ascii_digit()) {
        // A numeric id needs no account to exist.
        return;
    }
    let known = if user {
        &accounts.users
    } else {
        &accounts.groups
    };
    if known.contains(name) {
        return;
    }
    if name.contains('%') || !account_name_plain(name) {
        *unjudgeable += 1;
        return;
    }
    match lookup(if user { "passwd" } else { "group" }, name) {
        Some(true) => {}
        Some(false) => {
            let (kind, what) = if user {
                (TmpfilesFaultKind::MissingUser, "user")
            } else {
                (TmpfilesFaultKind::MissingGroup, "group")
            };
            fault(
                kind,
                Some(name.to_string()),
                format!(
                    "gives {} to the {} {}, but no such {} exists on this machine, so systemd skips the line and the rule it writes never runs.",
                    clean(path),
                    what,
                    clean(name),
                    what
                ),
            );
        }
        None => *unjudgeable += 1,
    }
}

/// Whether a name is in the plain account-name set,
/// so it is safe to hand to the lookup and a
/// misparsed field is never faulted.
fn account_name_plain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '$'))
}

/// Judge a copy line's source. No source named (or
/// a dash) means the factory tree, a source under
/// a runtime folder or the factory tree may appear
/// later, and a specifier or glob source cannot be
/// proven either way: all count as unjudgeable. A
/// plain absolute source that does not exist is a
/// fault, because the copy systemd promises cannot
/// happen.
fn judge_copy_source(
    root: &Path,
    path: &str,
    argument: Option<&str>,
    fault: &mut dyn FnMut(TmpfilesFaultKind, Option<String>, String),
    unjudgeable: &mut usize,
) {
    let Some(argument) = argument else {
        *unjudgeable += 1;
        return;
    };
    // The source may be written quoted when it holds
    // spaces; take the first field of the argument.
    let (source, _) = take_field(argument.trim_start());
    if source == "-" || source.is_empty() {
        *unjudgeable += 1;
        return;
    }
    if !source.starts_with('/')
        || source.contains('%')
        || source.contains(['*', '?', '['])
        || under_runtime(&source)
    {
        *unjudgeable += 1;
        return;
    }
    match std::fs::metadata(root.join(source.trim_start_matches('/'))) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fault(
                TmpfilesFaultKind::MissingCopySource,
                Some(source.clone()),
                format!(
                    "copies {} to {}, but the source does not exist, so systemd cannot make the copy and {} is never created from it.",
                    clean(&source),
                    clean(path),
                    clean(path)
                ),
            );
        }
        Err(_) => *unjudgeable += 1,
    }
}

/// Folders whose contents are made at runtime or
/// supplied by a factory reset, so a copy source
/// under one may legitimately appear later.
fn under_runtime(path: &str) -> bool {
    ["/run", "/dev", "/proc", "/sys", "/tmp", "/.extra"]
        .iter()
        .any(|prefix| path == *prefix || path.starts_with(&format!("{}/", prefix)))
}

/// Whether a mode field is an octal mode systemd
/// understands: an optional `~` mask prefix, then
/// three or four octal digits.
fn valid_mode(mode: &str) -> bool {
    let digits = mode.strip_prefix('~').unwrap_or(mode);
    (digits.len() == 3 || digits.len() == 4) && digits.chars().all(|c| ('0'..='7').contains(&c))
}

/// Whether an age field is a time span systemd
/// understands: one or more number-and-unit groups
/// back to back, such as `10d`, `1w2d`, or `30min`.
/// Anything matching that shape passes; the judge
/// only faults what systemd would reject.
fn valid_age(age: &str) -> bool {
    const UNITS: &[&str] = &[
        "seconds", "second", "minutes", "minute", "hours", "hour", "days", "day", "weeks", "week",
        "months", "month", "years", "year", "sec", "min", "hr", "us", "ms", "s", "m", "h", "d",
        "w", "M", "y",
    ];
    let mut rest = age;
    let mut groups = 0usize;
    while !rest.is_empty() {
        let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return false;
        }
        rest = &rest[digits..];
        match UNITS.iter().find(|unit| rest.starts_with(**unit)) {
            Some(unit) => {
                rest = &rest[unit.len()..];
                groups += 1;
            }
            None => return false,
        }
    }
    groups > 0
}

/// The account names the local files and sysusers.d
/// define under `root`. Unreadable pieces simply
/// contribute nothing; the lookup then decides, and
/// a name nobody can answer for is unjudgeable.
fn known_accounts(root: &Path) -> KnownAccounts {
    let mut accounts = KnownAccounts::default();
    for (rel, set) in [
        ("etc/passwd", &mut accounts.users),
        ("etc/group", &mut accounts.groups),
    ] {
        if let Some(text) = read_config(&root.join(rel)) {
            for line in text.lines() {
                if let Some((name, _)) = line.split_once(':') {
                    if !name.is_empty() {
                        set.insert(name.to_string());
                    }
                }
            }
        }
    }

    // sysusers.d definitions, read with the same
    // precedence and masking as the tmpfiles.d
    // folders. A `u` line defines a user and the
    // group of the same name; a `g` line defines a
    // group.
    let mut seen_names: HashSet<std::ffi::OsString> = HashSet::new();
    let mut seen_real: HashSet<PathBuf> = HashSet::new();
    let mut files_seen = 0usize;
    for dir_rel in SYSUSERS_D_DIRS {
        let Ok(entries) = std::fs::read_dir(root.join(dir_rel)) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if files_seen >= MAX_FILES {
                return accounts;
            }
            files_seen += 1;
            let Some(name) = path.file_name().map(|n| n.to_os_string()) else {
                continue;
            };
            if !seen_names.insert(name.clone()) {
                continue;
            }
            if !name.to_string_lossy().ends_with(".conf") || is_dev_null_mask(root, &path) {
                continue;
            }
            let real = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if !seen_real.insert(real) {
                continue;
            }
            let Some(text) = read_config(&path) else {
                continue;
            };
            for raw in text.lines() {
                let Some(entry) = parse_line(raw) else {
                    continue;
                };
                if entry.fields.len() < 2 {
                    continue;
                }
                let name = entry.fields[1].trim_matches('"').to_string();
                match entry.fields[0].trim_end_matches('!') {
                    "u" => {
                        accounts.users.insert(name.clone());
                        accounts.groups.insert(name);
                    }
                    "g" => {
                        accounts.groups.insert(name);
                    }
                    _ => {}
                }
            }
        }
    }
    accounts
}

/// Display-safe text from a config file: control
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
    use std::fs;

    /// A lookup that proves every name it is asked
    /// about missing, the way getent answers on a
    /// machine with no such account.
    fn missing(_database: &str, _name: &str) -> Option<bool> {
        Some(false)
    }

    /// A lookup that cannot answer at all, the way a
    /// machine without getent reads.
    fn unavailable(_database: &str, _name: &str) -> Option<bool> {
        None
    }

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "clinic-tmpfiles-{}-{}",
                std::process::id(),
                name
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("etc/tmpfiles.d")).unwrap();
            fs::write(
                root.join("etc/passwd"),
                "root:x:0:0:root:/root:/bin/sh\nsyslog:x:101:102::/home/syslog:/usr/sbin/nologin\n",
            )
            .unwrap();
            fs::write(root.join("etc/group"), "root:x:0:\nadm:x:4:\n").unwrap();
            Fixture { root }
        }

        fn write(&self, rel: &str, text: &str) {
            let path = self.root.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        fn evaluate(&self) -> TmpfilesSummary {
            evaluate(&self.root, false, &missing)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn sound_configuration_is_healthy() {
        let f = Fixture::new("sound");
        f.write(
            "etc/tmpfiles.d/app.conf",
            "# a comment\n\nd /run/app 0755 syslog adm 10d\nz /var/log/app.log 0640 syslog adm -\nL /run/app.sock - - - - /run/real.sock\nx /tmp/app-*\n",
        );
        f.write(
            "usr/lib/tmpfiles.d/vendor.conf",
            "d /run/vendor 0755 root root -\n",
        );
        let s = f.evaluate();
        assert_eq!(s.state, TmpfilesState::Healthy, "{}", s.detail);
        assert_eq!(s.entries_checked, 5);
        assert_eq!(s.files_checked, 2);
    }

    #[test]
    fn no_configuration_is_healthy_and_empty() {
        let f = Fixture::new("none");
        let s = f.evaluate();
        assert_eq!(s.state, TmpfilesState::Healthy);
        assert_eq!(s.files_checked, 0);
        assert!(s.detail.contains("no tmpfiles configuration files"));
    }

    #[test]
    fn masking_and_dev_null_mask_are_quiet() {
        let f = Fixture::new("masking");
        // The admin file masks the vendor file of
        // the same name, whose line would fault.
        f.write("etc/tmpfiles.d/app.conf", "d /run/app 0755 root root -\n");
        f.write(
            "usr/lib/tmpfiles.d/app.conf",
            "d /run/app 0755 goneuser root -\n",
        );
        // A /dev/null link masks the vendor file on
        // purpose.
        #[cfg(unix)]
        {
            fs::create_dir_all(f.root.join("usr/lib/tmpfiles.d")).unwrap();
            f.write(
                "usr/lib/tmpfiles.d/off.conf",
                "d /run/off 0755 goneuser root -\n",
            );
            std::os::unix::fs::symlink("/dev/null", f.root.join("etc/tmpfiles.d/off.conf"))
                .unwrap();
        }
        let s = f.evaluate();
        assert_eq!(s.state, TmpfilesState::Healthy, "{:?}", s.faults);
        assert_eq!(s.files_checked, 1);
    }

    #[test]
    fn unknown_type_and_malformed_line_score() {
        let f = Fixture::new("type");
        f.write(
            "etc/tmpfiles.d/app.conf",
            "k /run/app 0755 root root -\nd\nD? /run/other 0755 root root -\n",
        );
        let s = f.evaluate();
        let kinds: Vec<_> = s.faults.iter().map(|x| x.kind).collect();
        assert_eq!(
            kinds,
            vec![
                TmpfilesFaultKind::UnknownType,
                TmpfilesFaultKind::MalformedLine,
                TmpfilesFaultKind::UnknownType
            ]
        );
    }

    #[test]
    fn relative_path_scores_and_specifier_is_quiet() {
        let f = Fixture::new("relative");
        f.write(
            "etc/tmpfiles.d/app.conf",
            "d run/app 0755 root root -\nd /run/%u/app 0755 root root -\nh /var/log/journal/%m - - - - +C\n",
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 1, "{:?}", s.faults);
        assert_eq!(s.faults[0].kind, TmpfilesFaultKind::RelativePath);
        assert_eq!(s.faults[0].subject.as_deref(), Some("run/app"));
    }

    #[test]
    fn bad_mode_scores_and_mask_mode_is_quiet() {
        let f = Fixture::new("mode");
        f.write(
            "etc/tmpfiles.d/app.conf",
            "d /run/a 0888 root root -\nd /run/b abc root root -\nZ /run/c ~2750 root root -\nd /run/d 755 root root -\nd /run/e - root root -\nd- /root :0700 root :root -\n",
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 2, "{:?}", s.faults);
        assert!(s
            .faults
            .iter()
            .all(|x| x.kind == TmpfilesFaultKind::BadMode));
    }

    #[test]
    fn bad_age_scores_and_time_spans_are_quiet() {
        let f = Fixture::new("age");
        f.write(
            "etc/tmpfiles.d/app.conf",
            "d /tmp/a 1777 root root 10x\nd /tmp/b 1777 root root abc\nd /tmp/c 1777 root root -5d\nd /tmp/d 1777 root root 10d\nd /tmp/e 1777 root root 1w2d\nd /tmp/f 1777 root root 30min\nd /tmp/g 1777 root root 0\nd /tmp/h 1777 root root -\n",
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 3, "{:?}", s.faults);
        assert!(s.faults.iter().all(|x| x.kind == TmpfilesFaultKind::BadAge));
    }

    #[test]
    fn missing_user_and_group_score() {
        let f = Fixture::new("accounts");
        f.write(
            "etc/tmpfiles.d/app.conf",
            "d /run/a 0755 goneuser root -\nd /run/b 0755 root gonegroup -\nd /run/c 0755 1000 1000 -\nd /run/d 0755 - - -\nd /run/e 0755 %u root -\n",
        );
        let s = f.evaluate();
        let kinds: Vec<_> = s.faults.iter().map(|x| x.kind).collect();
        assert_eq!(
            kinds,
            vec![
                TmpfilesFaultKind::MissingUser,
                TmpfilesFaultKind::MissingGroup
            ]
        );
        assert_eq!(s.faults[0].subject.as_deref(), Some("goneuser"));
        // The specifier user counts as unjudgeable.
        assert_eq!(s.unjudgeable, 1);
    }

    #[test]
    fn sysusers_names_count_as_existing() {
        let f = Fixture::new("sysusers");
        f.write(
            "usr/lib/sysusers.d/app.conf",
            "u appuser - \"App user\" /var/lib/app\nu! otheruser\ng appgroup -\n",
        );
        f.write(
            "etc/tmpfiles.d/app.conf",
            "d /run/a 0755 appuser appgroup -\nd /run/b 0755 otheruser otheruser -\n",
        );
        // Even with no lookup at all, the defined
        // names are quiet.
        let s = evaluate(&f.root, false, &unavailable);
        assert_eq!(s.state, TmpfilesState::Healthy, "{:?}", s.faults);
        assert_eq!(s.unjudgeable, 0);
    }

    #[test]
    fn unavailable_lookup_is_unjudgeable_never_a_fault() {
        let f = Fixture::new("lookup");
        f.write(
            "etc/tmpfiles.d/app.conf",
            "d /run/a 0755 maybeuser maybegroup -\n",
        );
        let s = evaluate(&f.root, false, &unavailable);
        assert_eq!(s.state, TmpfilesState::Healthy, "{:?}", s.faults);
        assert_eq!(s.unjudgeable, 2);
        // A lookup that resolves the names is quiet
        // too, with nothing unjudgeable.
        let s = evaluate(&f.root, false, &|_, _| Some(true));
        assert_eq!(s.state, TmpfilesState::Healthy);
        assert_eq!(s.unjudgeable, 0);
    }

    #[test]
    fn missing_copy_source_scores_and_runtime_is_quiet() {
        let f = Fixture::new("copy");
        f.write("usr/share/app/default.conf", "key=value\n");
        f.write(
            "etc/tmpfiles.d/app.conf",
            "C /etc/app/app.conf 0644 root root - /usr/share/app/gone.conf\nC /etc/app/ok.conf 0644 root root - /usr/share/app/default.conf\nC /run/app/state 0644 root root - /run/app/seed\nC /etc/app/factory.conf 0644 root root -\nC /etc/app/spec.conf 0644 root root - /usr/share/%m.conf\nC /etc/app/extra.conf 0644 root root - /.extra/app.conf\n",
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 1, "{:?}", s.faults);
        assert_eq!(s.faults[0].kind, TmpfilesFaultKind::MissingCopySource);
        assert_eq!(
            s.faults[0].subject.as_deref(),
            Some("/usr/share/app/gone.conf")
        );
        // Runtime, factory-default, specifier, and
        // factory-tree sources count as unjudgeable.
        assert_eq!(s.unjudgeable, 4);
    }

    #[test]
    fn ignored_file_scores_in_admin_folders_only() {
        let f = Fixture::new("ignored");
        f.write("etc/tmpfiles.d/app", "d /run/app 0755 root root -\n");
        f.write("run/tmpfiles.d/notes.txt", "remember to water the plants\n");
        f.write("etc/tmpfiles.d/README", "d /run/readme 0755 root root -\n");
        f.write("etc/tmpfiles.d/old.bak", "d /run/old 0755 root root -\n");
        f.write(
            "etc/tmpfiles.d/pkg.dpkg-old",
            "d /run/pkg 0755 root root -\n",
        );
        // A vendor stray file stays quiet.
        f.write(
            "usr/lib/tmpfiles.d/vendor",
            "d /run/vendor 0755 root root -\n",
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 1, "{:?}", s.faults);
        assert_eq!(s.faults[0].kind, TmpfilesFaultKind::IgnoredFile);
        assert_eq!(s.faults[0].file, "/etc/tmpfiles.d/app");
        assert_eq!(s.faults[0].subject.as_deref(), Some("/run/app"));
    }

    #[test]
    fn adjust_only_lines_naming_missing_paths_are_quiet() {
        let f = Fixture::new("adjust");
        f.write(
            "usr/lib/tmpfiles.d/vendor.conf",
            "z /run/credstore 0700 root root\nZ /run/journal/%m ~2750 root adm -\nw /proc/sys/kernel/hostname - - - - clinic\na+ /run/journal - - - - group:adm:r-x\nh /var/log/journal - - - - +C\nt /run/app - - - - user::rwx\nL /run/link - - - - /gone/target\nr! /forcefsck\nR! /tmp/app-*\nx /tmp/systemd-private-%b-*\n",
        );
        let s = f.evaluate();
        assert_eq!(s.state, TmpfilesState::Healthy, "{:?}", s.faults);
    }

    #[test]
    fn quoted_path_with_spaces_is_one_field() {
        let f = Fixture::new("quoted");
        f.write(
            "etc/tmpfiles.d/app.conf",
            "d \"/run/my app\" 0755 goneuser root -\nf /run/nologin 0644 root root - \"System is booting up.\"\n",
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 1, "{:?}", s.faults);
        assert_eq!(s.faults[0].kind, TmpfilesFaultKind::MissingUser);
        assert!(s.faults[0].detail.contains("/run/my app"));
        // The file-contents argument is never carried.
        assert!(!s.faults[0].detail.contains("booting"));
    }

    #[test]
    fn container_is_unknown() {
        let f = Fixture::new("container");
        f.write(
            "etc/tmpfiles.d/app.conf",
            "d /run/app 0755 goneuser root -\n",
        );
        let s = evaluate(&f.root, true, &missing);
        assert_eq!(s.state, TmpfilesState::Unknown);
        assert!(s.detail.contains("container"));
    }

    #[test]
    fn unreadable_config_is_unknown() {
        let f = Fixture::new("unreadable");
        // A folder wearing a .conf name cannot be
        // read as configuration.
        fs::create_dir_all(f.root.join("etc/tmpfiles.d/broken.conf")).unwrap();
        let s = f.evaluate();
        assert_eq!(s.state, TmpfilesState::Unknown);
        assert!(s.detail.contains("/etc/tmpfiles.d/broken.conf"));
    }

    #[test]
    fn faults_are_capped_with_a_hidden_count() {
        let f = Fixture::new("cap");
        let mut text = String::new();
        for i in 0..14 {
            text.push_str(&format!("d /run/app{} 0755 goneuser{} root -\n", i, i));
        }
        f.write("etc/tmpfiles.d/app.conf", &text);
        let s = f.evaluate();
        assert_eq!(s.state, TmpfilesState::Broken);
        assert_eq!(s.faults.len(), MAX_FAULTS);
        assert_eq!(s.hidden_faults, 4);
        assert_eq!(s.fault_count(), 14);
    }

    #[test]
    fn hostile_names_are_sanitized() {
        let f = Fixture::new("hostile");
        f.write(
            "etc/tmpfiles.d/app.conf",
            "d \"/run/evil\u{1b}[31m\" 0755 goneuser root -\n",
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 1);
        assert!(!s.faults[0].detail.contains('\u{1b}'));
        assert!(!s.faults[0]
            .subject
            .as_deref()
            .unwrap_or("")
            .contains('\u{1b}'));
    }
}
