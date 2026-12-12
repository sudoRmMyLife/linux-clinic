//! System accounts: will the accounts services need
//! actually be created?
//!
//! systemd-sysusers creates the system users and
//! groups a machine needs from the `*.conf` files in
//! the sysusers.d folders, at boot and when packages
//! are installed. Each line creates a user (`u`), a
//! group (`g`), adds a user to a group (`m`), or
//! reserves an id range (`r`). The setup goes stale
//! in silence: a package is removed and its snippet
//! still adds its user to a group that is gone, an id
//! is mistyped in an edit, a shell package is
//! removed. systemd skips the line or fails on it at
//! every boot, logs a complaint nobody reads, and
//! the account a service needs is missing, or carries
//! a different id than the files on disk expect. A
//! file in an admin sysusers.d folder whose name
//! does not end in `.conf` is never read at all, so
//! its lines never even fail.
//!
//! This module reads the configuration the way
//! systemd-sysusers reads it and judges only proven
//! states:
//!
//! - The sysusers.d folders are read in precedence
//!   order; a file with the same name in an earlier
//!   folder masks the later ones, and a link to
//!   /dev/null is a deliberate mask that stays quiet.
//!   Files are deduplicated by their real path, so
//!   the merged /usr/lib and /lib folders do not
//!   double count. Only `*.conf` files are read by
//!   systemd. No configuration files at all is
//!   healthy: no accounts are created this way, so
//!   nothing is broken.
//! - A line is judged on what can be proven from
//!   the line itself and the accounts that exist: a
//!   type systemd does not know, a line missing the
//!   name or range it needs, an account name systemd
//!   rejects, an id that is neither a number, an
//!   id pair, nor a path to copy ids from, a copy
//!   path that does not exist, an id range that is
//!   not a range, a membership line naming a user or
//!   group that provably does not exist, a fixed id
//!   that disagrees with the account already on the
//!   machine, and a login shell that does not exist.
//! - An account exists when the local account files
//!   name it, when a sysusers.d line in the judged
//!   configuration defines it (a `u` line defines
//!   its user and a group of the same name, and the
//!   group in `u name:group` form), or when the
//!   system account lookup (getent) resolves it.
//!   When the lookup cannot answer and the local
//!   files do not name the account, the field counts
//!   as unjudgeable, never as a fault, because a
//!   network account service could be the one that
//!   resolves it.
//! - Deliberate states stay quiet. A dash field
//!   means the default, numeric ids need no account
//!   to exist yet, and an id path that exists copies
//!   its ids as written. The home folder a `u` line
//!   names may not exist, because systemd-sysusers
//!   does not create it, and the description field
//!   is never carried. A `u name:group` line whose
//!   group does not exist yet is fine, because
//!   systemd creates that group with the user; only
//!   membership lines fault on missing accounts.
//! - A non-`.conf` file is a fault only in the
//!   admin folders (/etc and /run), only when its
//!   name is not a README or a backup name, and
//!   only when it holds at least one line shaped
//!   like a sysusers entry, because only then is it
//!   proven that rules were written where systemd
//!   never looks. Vendor folders ship files for
//!   software that may not be installed, so a stray
//!   vendor file stays quiet.
//! - A container and a configuration file that
//!   cannot be read read as unknown with the reason
//!   named. Unknown never claims clean.
//!
//! The sysusers check scores this summary; `clinic
//! users` carries the same summary beside the
//! accounts, because these rules are where the
//! system accounts come from, so the tool and the
//! checkup never disagree.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;
use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The
/// users report treats this exact text as "not
/// collected".
pub const NOT_COLLECTED: &str = "System account rules were not collected for this report.";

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

/// The sysusers.d folders in precedence order,
/// relative to the root: a file in an earlier folder
/// masks a file with the same name in a later one.
/// The first two are the admin folders.
const SYSUSERS_D_DIRS: &[&str] = &[
    "etc/sysusers.d",
    "run/sysusers.d",
    "usr/local/lib/sysusers.d",
    "usr/lib/sysusers.d",
    "lib/sysusers.d",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SysusersState {
    /// Every judged entry is a line systemd can
    /// apply, or no rules are written at all.
    Healthy,
    /// A written line or file never takes effect.
    Broken,
    /// The sysusers configuration could not be
    /// judged.
    #[default]
    Unknown,
}

impl SysusersState {
    pub fn label(&self) -> &'static str {
        match self {
            SysusersState::Healthy => "healthy",
            SysusersState::Broken => "broken",
            SysusersState::Unknown => "could not be verified",
        }
    }
}

/// What kind of fault one entry names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SysusersFaultKind {
    /// The type field names no type systemd knows.
    UnknownType,
    /// The line is missing the name, membership, or
    /// range field it needs.
    MalformedLine,
    /// An account name holds characters systemd
    /// rejects, or is too long.
    InvalidName,
    /// The id field is not a form systemd
    /// understands.
    BadId,
    /// The id field names a path to copy ids from,
    /// and that file does not exist.
    MissingIdFile,
    /// The range field is not an id range.
    BadRange,
    /// A membership line names a user that does not
    /// exist.
    MissingUser,
    /// A membership line names a group that does
    /// not exist.
    MissingGroup,
    /// A fixed id disagrees with the id the account
    /// already has on this machine.
    IdConflict,
    /// The login shell a user line names does not
    /// exist.
    MissingShell,
    /// The file sits in an admin sysusers.d folder
    /// but its name does not end in `.conf`, so
    /// systemd never reads it.
    IgnoredFile,
}

/// One proven fault in the sysusers configuration.
/// The description a user line carries is never
/// carried; the subject is the account, id, range,
/// or shell the fault is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysusersFault {
    pub kind: SysusersFaultKind,
    /// The config file the fault is in.
    pub file: String,
    /// The line the fault is on. For an ignored
    /// file, the first entry-shaped line in it.
    pub line: Option<u64>,
    /// The account name, id, range, or shell the
    /// fault is about.
    pub subject: Option<String>,
    /// The fault in plain words.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SysusersSummary {
    pub state: SysusersState,
    /// Proven faults, in file and line order, at
    /// most 10.
    pub faults: Vec<SysusersFault>,
    /// Faults beyond the cap.
    pub hidden_faults: usize,
    /// Entries judged: lines that name a type, in
    /// files systemd reads.
    pub entries_checked: usize,
    /// Config files read and judged.
    pub files_checked: usize,
    /// Entries and fields that could not be judged
    /// either way (an account the lookup could not
    /// answer for, entries past the scan bound).
    /// Counted, never faulted.
    pub unjudgeable: usize,
    pub detail: String,
}

impl Default for SysusersSummary {
    fn default() -> Self {
        SysusersSummary {
            state: SysusersState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            entries_checked: 0,
            files_checked: 0,
            unjudgeable: 0,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

impl SysusersSummary {
    /// Total proven faults, listed plus hidden.
    pub fn fault_count(&self) -> usize {
        self.faults.len() + self.hidden_faults
    }

    fn unknown(detail: String) -> Self {
        SysusersSummary {
            detail,
            ..SysusersSummary::default()
        }
    }
}

/// An account lookup for names the local account
/// files and the judged configuration do not name:
/// the database ("passwd" or "group") and the name
/// go in, and the answer is `Some(true)` when the
/// account exists, `Some(false)` when it provably
/// does not, and `None` when the lookup cannot
/// answer, which counts as unjudgeable and never as
/// a fault.
pub type AccountLookup<'a> = dyn Fn(&str, &str) -> Option<bool> + 'a;

/// Collect the sysusers summary for the real system.
pub fn collect_sysusers() -> SysusersSummary {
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

/// One parsed entry with where it was written.
struct LocatedEntry {
    file: String,
    line: u64,
    fields: Vec<String>,
}

/// The accounts that provably exist without asking
/// the system lookup: the local account files with
/// their ids, plus the names the judged
/// configuration itself defines.
#[derive(Default)]
struct KnownAccounts {
    /// User name to user id, from etc/passwd.
    users: HashMap<String, u32>,
    /// Group name to group id, from etc/group.
    groups: HashMap<String, u32>,
    /// Users a `u` line defines.
    defined_users: HashSet<String>,
    /// Groups a `u` or `g` line defines.
    defined_groups: HashSet<String>,
}

/// Classify the sysusers configuration under `root`.
/// Pure over the filesystem under that root plus the
/// injected account `lookup`, so tests drive it with
/// fixture folders. `container` says the host owns
/// the system accounts.
pub fn evaluate(root: &Path, container: bool, lookup: &AccountLookup) -> SysusersSummary {
    if container {
        return SysusersSummary::unknown(
            "running in a container; the host owns the system accounts, so the sysusers configuration is not judged."
                .to_string(),
        );
    }

    let mut faults: Vec<SysusersFault> = Vec::new();
    let mut unreadable: Vec<String> = Vec::new();
    let mut unjudgeable = 0usize;
    let mut files_seen = 0usize;
    let mut truncated = false;

    // Discovery: the sysusers.d folders in
    // precedence order. Same-name files in later
    // folders are masked; /dev/null links mask on
    // purpose; the same real file reached twice is
    // judged once.
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut seen_names: HashSet<std::ffi::OsString> = HashSet::new();
    let mut seen_real: HashSet<PathBuf> = HashSet::new();

    for (index, dir_rel) in SYSUSERS_D_DIRS.iter().enumerate() {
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
                    faults.push(SysusersFault {
                        kind: SysusersFaultKind::IgnoredFile,
                        file: display.clone(),
                        line: Some(line),
                        subject: Some(clean(&subject)),
                        detail: format!(
                            "this file sits in /{} but its name does not end in .conf, so systemd never reads it and the account rules it writes, starting with {}, never run at boot or when packages are installed.",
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

    // Read every candidate file first, so a
    // membership line can name an account a later
    // file defines.
    let mut located: Vec<LocatedEntry> = Vec::new();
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
            if located.len() >= MAX_ENTRIES {
                entries_truncated = true;
                break;
            }
            located.push(LocatedEntry {
                file: candidate.display.clone(),
                line: index as u64 + 1,
                fields,
            });
        }
        if entries_truncated {
            unjudgeable += 1;
            break;
        }
    }
    let entries_checked = located.len();

    let accounts = known_accounts(root, &located);
    for entry in &located {
        judge_entry(
            root,
            entry,
            &accounts,
            lookup,
            &mut faults,
            &mut unjudgeable,
        );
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
            "the sysusers configuration has 1 fault, so a system account or group systemd should create at boot is not created as written, or a file is never read."
                .to_string()
        } else {
            format!(
                "the sysusers configuration has {} faults, so system accounts or groups systemd should create at boot are not created as written, or files are never read.",
                count
            )
        };
        if !unreadable.is_empty() {
            detail.push_str(&format!(
                " {} also could not be read, so the list may not be complete.",
                unreadable[0]
            ));
        }
        return SysusersSummary {
            state: SysusersState::Broken,
            faults,
            hidden_faults,
            entries_checked,
            files_checked,
            unjudgeable,
            detail,
        };
    }

    if !unreadable.is_empty() {
        return SysusersSummary {
            state: SysusersState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            entries_checked,
            files_checked,
            unjudgeable,
            detail: format!(
                "{}, so the sysusers configuration is not fully judged.",
                unreadable[0]
            ),
        };
    }

    let detail = if files_checked == 0 && unjudgeable == 0 {
        "no sysusers configuration files were found in the sysusers.d folders; no system accounts are created this way, so nothing is broken."
            .to_string()
    } else if entries_checked == 0 {
        format!(
            "no sysusers entries were found in {} {}; nothing is written, so nothing is broken.",
            files_checked,
            if files_checked == 1 { "file" } else { "files" }
        )
    } else {
        let mut detail = format!(
            "checked {} {} in {} {}: every judged entry names a type systemd knows, valid account names and ids, and accounts and shells that exist.",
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
    SysusersSummary {
        state: SysusersState::Healthy,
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

/// Names in a sysusers.d folder that stay quiet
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

/// Parse one line into its fields. Blank lines and
/// lines starting with `#` return None. The fields
/// are tokenized honoring double quotes and
/// backslash escapes, because a description with
/// spaces is written quoted. A user line carries at
/// most six fields (type, name, id, description,
/// home, shell); anything past the sixth is not
/// read.
fn parse_line(raw: &str) -> Option<Vec<String>> {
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
    Some(fields)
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

/// Whether a type field is one systemd knows: `u`
/// (with an optional trailing `!`, which lets the
/// account stay locked), `g`, `m`, or `r`.
fn known_type(field: &str) -> bool {
    matches!(field, "u" | "u!" | "g" | "m" | "r")
}

/// The first entry-shaped line in a file systemd
/// never reads, when the file provably holds rules:
/// a line whose type systemd knows and which names
/// an account or a range. Returns the line number
/// and the name it writes.
fn first_entry(path: &Path) -> Option<(u64, String)> {
    let text = read_config(path)?;
    for (index, raw) in text.lines().enumerate() {
        let Some(fields) = parse_line(raw) else {
            continue;
        };
        if fields.len() >= 2 && known_type(&fields[0]) {
            return Some((index as u64 + 1, fields[1].clone()));
        }
    }
    None
}

/// Whether an account name is one systemd accepts:
/// at most 32 characters from the plain account
/// name set, and not "." or "..".
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 32
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '@' | '-'))
}

/// A fixed id read from an id field, when the field
/// pins one down.
enum IdField {
    /// No id pinned: the field is absent or a dash.
    Default,
    /// A fixed numeric id. For a user line in
    /// uid:gid or uid:group form, the user id.
    Fixed(u32),
    /// An absolute path to copy ids from, and the
    /// path exists.
    CopyPath,
}

/// Judge one entry, pushing a fault for every
/// proven problem on the line. A line systemd
/// cannot read at all (unknown type, a missing
/// field, an invalid name) earns that fault and no
/// more, because systemd skips the whole line.
fn judge_entry(
    root: &Path,
    entry: &LocatedEntry,
    accounts: &KnownAccounts,
    lookup: &AccountLookup,
    faults: &mut Vec<SysusersFault>,
    unjudgeable: &mut usize,
) {
    let fields = &entry.fields;
    let mut fault = |kind: SysusersFaultKind, subject: Option<String>, detail: String| {
        faults.push(SysusersFault {
            kind,
            file: entry.file.clone(),
            line: Some(entry.line),
            subject: subject.map(|s| clean(&s)),
            detail,
        });
    };

    let type_field = &fields[0];
    if !known_type(type_field) {
        fault(
            SysusersFaultKind::UnknownType,
            Some(type_field.clone()),
            format!(
                "names the type {}, which systemd does not know, so systemd skips the whole line and the account rule it writes never runs.",
                clean(type_field)
            ),
        );
        return;
    }

    match type_field.as_str() {
        "u" | "u!" => judge_user(root, fields, accounts, &mut fault, unjudgeable),
        "g" => judge_group(root, fields, accounts, &mut fault, unjudgeable),
        "m" => judge_member(fields, accounts, lookup, &mut fault, unjudgeable),
        _ => judge_range(fields, &mut fault),
    }
}

type FaultSink<'a> = dyn FnMut(SysusersFaultKind, Option<String>, String) + 'a;

/// Fault every invalid name in `names`, naming what
/// each one was meant to be, and say whether all
/// names were valid.
fn judge_names(names: &[(&str, &str)], fault: &mut FaultSink) -> bool {
    let mut all_valid = true;
    for (name, what) in names {
        if !valid_name(name) {
            all_valid = false;
            fault(
                SysusersFaultKind::InvalidName,
                Some(name.to_string()),
                format!(
                    "names the {} {}, which is not an account name systemd accepts (at most 32 characters of letters, digits, and _ . $ @ -), so systemd skips the line and the account is never created.",
                    what,
                    clean(name)
                ),
            );
        }
    }
    all_valid
}

/// Judge a `u` line: name (with an optional group
/// after a colon), id, description, home, shell.
/// The description is never read and a missing home
/// folder is fine, because systemd-sysusers does
/// not create it.
fn judge_user(
    root: &Path,
    fields: &[String],
    accounts: &KnownAccounts,
    fault: &mut FaultSink,
    unjudgeable: &mut usize,
) {
    let Some(name_field) = fields.get(1).filter(|name| !name.is_empty()) else {
        fault(
            SysusersFaultKind::MalformedLine,
            None,
            "creates a user but names none, so systemd skips the line and no account is created."
                .to_string(),
        );
        return;
    };
    let (name, group) = match name_field.split_once(':') {
        Some((name, group)) => (name, Some(group)),
        None => (name_field.as_str(), None),
    };
    if name.is_empty() {
        fault(
            SysusersFaultKind::MalformedLine,
            Some(name_field.clone()),
            format!(
                "creates a user but names none before the colon in {}, so systemd skips the line and no account is created.",
                clean(name_field)
            ),
        );
        return;
    }
    // A group named here that does not exist yet is
    // fine: systemd creates it with the user. Only
    // its spelling is judged.
    let mut names = vec![(name, "user")];
    if let Some(group) = group {
        names.push((group, "group"));
    }
    if !judge_names(&names, fault) {
        return;
    }

    if let Some(IdField::Fixed(written)) =
        judge_id(root, fields.get(2), name, "user", true, fault, unjudgeable)
    {
        if let Some(existing) = accounts.users.get(name) {
            if *existing != written {
                fault(
                        SysusersFaultKind::IdConflict,
                        Some(name.to_string()),
                        format!(
                            "pins the user {} to user id {}, but {} already exists on this machine with user id {}, so systemd-sysusers fails on this line at every boot and the account keeps the id it has.",
                            clean(name),
                            written,
                            clean(name),
                            existing
                        ),
                    );
            }
        }
    }

    if let Some(shell) = fields.get(5) {
        if shell != "-" && shell.starts_with('/') {
            match std::fs::metadata(root.join(shell.trim_start_matches('/'))) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    fault(
                        SysusersFaultKind::MissingShell,
                        Some(shell.clone()),
                        format!(
                            "gives the user {} the login shell {}, but that program does not exist on this machine, so the account is created with a shell nobody can sign in with.",
                            clean(name),
                            clean(shell)
                        ),
                    );
                }
                Err(_) => *unjudgeable += 1,
            }
        }
    }
}

/// Judge a `g` line: name, id, description. The
/// description is never read.
fn judge_group(
    root: &Path,
    fields: &[String],
    accounts: &KnownAccounts,
    fault: &mut FaultSink,
    unjudgeable: &mut usize,
) {
    let Some(name) = fields.get(1).filter(|name| !name.is_empty()) else {
        fault(
            SysusersFaultKind::MalformedLine,
            None,
            "creates a group but names none, so systemd skips the line and no group is created."
                .to_string(),
        );
        return;
    };
    if !judge_names(&[(name, "group")], fault) {
        return;
    }

    if let Some(IdField::Fixed(written)) = judge_id(
        root,
        fields.get(2),
        name,
        "group",
        false,
        fault,
        unjudgeable,
    ) {
        if let Some(existing) = accounts.groups.get(name) {
            if *existing != written {
                fault(
                        SysusersFaultKind::IdConflict,
                        Some(name.to_string()),
                        format!(
                            "pins the group {} to group id {}, but {} already exists on this machine with group id {}, so systemd-sysusers fails on this line at every boot and the group keeps the id it has.",
                            clean(name),
                            written,
                            clean(name),
                            existing
                        ),
                    );
            }
        }
    }
}

/// Judge an id field. A dash or no field pins
/// nothing. A number pins the id. On a user line,
/// uid:gid and uid:groupname pin the user id and
/// name the group. An absolute path copies the ids
/// of the file it names, which must exist. Anything
/// else, a relative path included, is a fault.
/// Returns None when the field faulted, so no
/// conflict is judged on top of it.
fn judge_id(
    root: &Path,
    field: Option<&String>,
    name: &str,
    what: &str,
    user_line: bool,
    fault: &mut FaultSink,
    unjudgeable: &mut usize,
) -> Option<IdField> {
    let Some(id) = field else {
        return Some(IdField::Default);
    };
    if id == "-" {
        return Some(IdField::Default);
    }
    if let Some(fixed) = parse_id_number(id) {
        return Some(IdField::Fixed(fixed));
    }
    if user_line {
        if let Some((uid, group)) = id.split_once(':') {
            if let Some(uid) = parse_id_number(uid) {
                if parse_id_number(group).is_some() || valid_name(group) {
                    return Some(IdField::Fixed(uid));
                }
            }
        }
    }
    if id.starts_with('/') {
        match std::fs::metadata(root.join(id.trim_start_matches('/'))) {
            Ok(_) => return Some(IdField::CopyPath),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fault(
                    SysusersFaultKind::MissingIdFile,
                    Some(id.clone()),
                    format!(
                        "copies the ids for the {} {} from {}, but that file does not exist, so systemd cannot read the ids and the account is not created as written.",
                        what,
                        clean(name),
                        clean(id)
                    ),
                );
                return None;
            }
            Err(_) => {
                *unjudgeable += 1;
                return Some(IdField::CopyPath);
            }
        }
    }
    fault(
        SysusersFaultKind::BadId,
        Some(name.to_string()),
        format!(
            "gives the {} {} the id {}, which systemd does not understand: an id is a number, a dash for the next free id, or an absolute path to copy ids from{}. systemd skips the line and the account is not created as written.",
            what,
            clean(name),
            clean(id),
            if user_line {
                ", and a user line may also write uid:gid or uid:groupname"
            } else {
                ""
            }
        ),
    );
    None
}

/// A plain numeric id, when the whole field is one.
fn parse_id_number(text: &str) -> Option<u32> {
    if text.is_empty() || !text.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    text.parse::<u32>().ok()
}

/// Judge an `m` line: the user and the group must
/// both exist, in the local account files, in the
/// judged configuration, or through the system
/// account lookup.
fn judge_member(
    fields: &[String],
    accounts: &KnownAccounts,
    lookup: &AccountLookup,
    fault: &mut FaultSink,
    unjudgeable: &mut usize,
) {
    let user = fields.get(1).filter(|name| !name.is_empty());
    let group = fields.get(2).filter(|name| !name.is_empty());
    let (Some(user), Some(group)) = (user, group) else {
        fault(
            SysusersFaultKind::MalformedLine,
            user.cloned(),
            "adds a user to a group but does not name both, so systemd skips the line and the membership never happens."
                .to_string(),
        );
        return;
    };
    if !judge_names(&[(user, "user"), (group, "group")], fault) {
        return;
    }
    judge_member_account(user, true, group, accounts, lookup, fault, unjudgeable);
    judge_member_account(group, false, user, accounts, lookup, fault, unjudgeable);
}

/// Judge one side of a membership line. A name the
/// local files or the judged configuration define
/// is quiet. Only a name the lookup proves missing
/// is a fault; a lookup that cannot answer counts
/// as unjudgeable.
#[allow(clippy::too_many_arguments)]
fn judge_member_account(
    name: &str,
    user: bool,
    other: &str,
    accounts: &KnownAccounts,
    lookup: &AccountLookup,
    fault: &mut FaultSink,
    unjudgeable: &mut usize,
) {
    let known = if user {
        accounts.users.contains_key(name) || accounts.defined_users.contains(name)
    } else {
        accounts.groups.contains_key(name) || accounts.defined_groups.contains(name)
    };
    if known {
        return;
    }
    match lookup(if user { "passwd" } else { "group" }, name) {
        Some(true) => {}
        Some(false) => {
            let (kind, what) = if user {
                (SysusersFaultKind::MissingUser, "user")
            } else {
                (SysusersFaultKind::MissingGroup, "group")
            };
            let (member, group) = if user { (name, other) } else { (other, name) };
            fault(
                kind,
                Some(name.to_string()),
                format!(
                    "adds the user {} to the group {}, but no such {} exists on this machine and no sysusers line creates it, so systemd skips the line and the membership never happens.",
                    clean(member),
                    clean(group),
                    what
                ),
            );
        }
        None => *unjudgeable += 1,
    }
}

/// Judge an `r` line: the range is one id or an id
/// range with the low end first.
fn judge_range(fields: &[String], fault: &mut FaultSink) {
    let Some(range) = fields.get(1).filter(|range| !range.is_empty()) else {
        fault(
            SysusersFaultKind::MalformedLine,
            None,
            "reserves an id range but names none, so systemd skips the line and no range is reserved."
                .to_string(),
        );
        return;
    };
    if !valid_range(range) {
        fault(
            SysusersFaultKind::BadRange,
            Some(range.clone()),
            format!(
                "reserves the id range {}, which is not a range systemd understands: a range is one id such as 500, or a low and high id such as 400-499. systemd skips the line and no range is reserved.",
                clean(range)
            ),
        );
    }
}

/// Whether a range field is `N` or `N-M` with
/// numeric ends and the low end first.
fn valid_range(range: &str) -> bool {
    match range.split_once('-') {
        None => parse_id_number(range).is_some(),
        Some((low, high)) => match (parse_id_number(low), parse_id_number(high)) {
            (Some(low), Some(high)) => low <= high,
            _ => false,
        },
    }
}

/// The accounts that provably exist under `root`
/// without asking the system lookup: the local
/// account files with their ids, and the names the
/// judged configuration defines. Only names systemd
/// would accept define an account, because a line
/// systemd skips creates nothing.
fn known_accounts(root: &Path, entries: &[LocatedEntry]) -> KnownAccounts {
    let mut accounts = KnownAccounts::default();
    for (rel, set) in [
        ("etc/passwd", &mut accounts.users),
        ("etc/group", &mut accounts.groups),
    ] {
        if let Some(text) = read_config(&root.join(rel)) {
            for line in text.lines() {
                let mut parts = line.split(':');
                let (Some(name), Some(_), Some(id)) = (parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                if let Ok(id) = id.parse::<u32>() {
                    set.entry(name.to_string()).or_insert(id);
                }
            }
        }
    }

    for entry in entries {
        let fields = &entry.fields;
        match fields[0].as_str() {
            "u" | "u!" => {
                let Some(name_field) = fields.get(1) else {
                    continue;
                };
                let (name, group) = match name_field.split_once(':') {
                    Some((name, group)) => (name, Some(group)),
                    None => (name_field.as_str(), None),
                };
                if valid_name(name) {
                    accounts.defined_users.insert(name.to_string());
                    // The group of the same name is
                    // created with the user, and so is
                    // a group named after the colon.
                    accounts.defined_groups.insert(name.to_string());
                }
                if let Some(group) = group {
                    if valid_name(group) {
                        accounts.defined_groups.insert(group.to_string());
                    }
                }
            }
            "g" => {
                if let Some(name) = fields.get(1) {
                    if valid_name(name) {
                        accounts.defined_groups.insert(name.to_string());
                    }
                }
            }
            _ => {}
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
                "clinic-sysusers-{}-{}",
                std::process::id(),
                name
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("etc/sysusers.d")).unwrap();
            fs::create_dir_all(root.join("usr/sbin")).unwrap();
            fs::write(root.join("usr/sbin/nologin"), "").unwrap();
            fs::write(
                root.join("etc/passwd"),
                "root:x:0:0:root:/root:/bin/sh\nsyslog:x:101:102::/home/syslog:/usr/sbin/nologin\n",
            )
            .unwrap();
            fs::write(
                root.join("etc/group"),
                "root:x:0:\nadm:x:4:\nsyslog:x:102:\n",
            )
            .unwrap();
            Fixture { root }
        }

        fn write(&self, rel: &str, text: &str) {
            let path = self.root.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        fn evaluate(&self) -> SysusersSummary {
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
        f.write("usr/lib/app/ids", "");
        f.write(
            "etc/sysusers.d/app.conf",
            "# a comment\n\nu appuser 501 \"App user\" /var/lib/app /usr/sbin/nologin\nu! lockeduser - - /nonexistent/home -\nu paired:pairedgroup 502:503\ng appgroup 504\nm appuser appgroup\nm syslog adm\nr 400-499\nr 500\n",
        );
        f.write(
            "usr/lib/sysusers.d/vendor.conf",
            "u vendoruser /usr/lib/app/ids \"Vendor user\" /var/lib/vendor /usr/sbin/nologin\ng vendorgroup -\nm vendoruser vendorgroup\n",
        );
        let s = f.evaluate();
        assert_eq!(s.state, SysusersState::Healthy, "{:?}", s.faults);
        assert_eq!(s.entries_checked, 11);
        assert_eq!(s.files_checked, 2);
    }

    #[test]
    fn no_configuration_is_healthy_and_empty() {
        let f = Fixture::new("none");
        let s = f.evaluate();
        assert_eq!(s.state, SysusersState::Healthy);
        assert_eq!(s.files_checked, 0);
        assert!(s.detail.contains("no sysusers configuration files"));
    }

    #[test]
    fn masking_and_dev_null_mask_are_quiet() {
        let f = Fixture::new("masking");
        // The admin file masks the vendor file of
        // the same name, whose line would fault.
        f.write("etc/sysusers.d/app.conf", "u appuser -\n");
        f.write("usr/lib/sysusers.d/app.conf", "x appuser -\n");
        // A /dev/null link masks the vendor file on
        // purpose.
        #[cfg(unix)]
        {
            fs::create_dir_all(f.root.join("usr/lib/sysusers.d")).unwrap();
            f.write("usr/lib/sysusers.d/off.conf", "x offuser -\n");
            std::os::unix::fs::symlink("/dev/null", f.root.join("etc/sysusers.d/off.conf"))
                .unwrap();
        }
        let s = f.evaluate();
        assert_eq!(s.state, SysusersState::Healthy, "{:?}", s.faults);
        assert_eq!(s.files_checked, 1);
    }

    #[test]
    fn unknown_type_and_malformed_lines_score() {
        let f = Fixture::new("type");
        f.write(
            "etc/sysusers.d/app.conf",
            "x appuser -\ng! appgroup -\nm! appuser appgroup\nr! 400-499\nu\ng\nm appuser\nr\n",
        );
        let s = f.evaluate();
        let kinds: Vec<_> = s.faults.iter().map(|x| x.kind).collect();
        assert_eq!(
            kinds,
            vec![
                SysusersFaultKind::UnknownType,
                SysusersFaultKind::UnknownType,
                SysusersFaultKind::UnknownType,
                SysusersFaultKind::UnknownType,
                SysusersFaultKind::MalformedLine,
                SysusersFaultKind::MalformedLine,
                SysusersFaultKind::MalformedLine,
                SysusersFaultKind::MalformedLine,
            ]
        );
    }

    #[test]
    fn invalid_names_score() {
        let f = Fixture::new("names");
        let long = "a".repeat(33);
        f.write(
            "etc/sysusers.d/app.conf",
            &format!(
                "u bad/name -\ng ..\nm okuser bad#group\nu {} -\nu good.name-1$@x -\n",
                long
            ),
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 4, "{:?}", s.faults);
        assert!(s
            .faults
            .iter()
            .all(|x| x.kind == SysusersFaultKind::InvalidName));
        assert_eq!(s.faults[0].subject.as_deref(), Some("bad/name"));
    }

    #[test]
    fn bad_id_forms_and_missing_id_file_score() {
        let f = Fixture::new("ids");
        f.write("usr/lib/app/ids", "");
        f.write(
            "etc/sysusers.d/app.conf",
            "u auser abc\nu buser relative/path\nu cuser /usr/lib/app/gone\ng dgroup 12:34\nu euser 501:bad#group\nu fuser 501:appgroup\nu guser 502:503\nu huser /usr/lib/app/ids\ng igroup /usr/lib/app/ids\nu juser -\n",
        );
        let s = f.evaluate();
        let kinds: Vec<_> = s.faults.iter().map(|x| x.kind).collect();
        assert_eq!(
            kinds,
            vec![
                SysusersFaultKind::BadId,
                SysusersFaultKind::BadId,
                SysusersFaultKind::MissingIdFile,
                SysusersFaultKind::BadId,
                SysusersFaultKind::BadId,
            ]
        );
        assert_eq!(s.faults[2].subject.as_deref(), Some("/usr/lib/app/gone"));
    }

    #[test]
    fn bad_ranges_score() {
        let f = Fixture::new("ranges");
        f.write(
            "etc/sysusers.d/app.conf",
            "r abc\nr 499-400\nr 400-\nr -499\nr 400-499-600\nr 400-499\nr 500\n",
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 5, "{:?}", s.faults);
        assert!(s
            .faults
            .iter()
            .all(|x| x.kind == SysusersFaultKind::BadRange));
    }

    #[test]
    fn member_missing_user_and_group_score() {
        let f = Fixture::new("member");
        // The membership names accounts defined
        // later in the same file, which is quiet;
        // the other two exist nowhere.
        f.write(
            "etc/sysusers.d/app.conf",
            "m lateruser latergroup\nm goneuser adm\nm syslog gonegroup\nu lateruser -\ng latergroup -\n",
        );
        let s = f.evaluate();
        let kinds: Vec<_> = s.faults.iter().map(|x| x.kind).collect();
        assert_eq!(
            kinds,
            vec![
                SysusersFaultKind::MissingUser,
                SysusersFaultKind::MissingGroup
            ]
        );
        assert_eq!(s.faults[0].subject.as_deref(), Some("goneuser"));
        assert_eq!(s.faults[1].subject.as_deref(), Some("gonegroup"));
    }

    #[test]
    fn member_lookup_none_is_unjudgeable_never_a_fault() {
        let f = Fixture::new("lookup");
        f.write(
            "etc/sysusers.d/app.conf",
            "m maybeuser maybegroup\nu newuser:newgroup -\n",
        );
        let s = evaluate(&f.root, false, &unavailable);
        assert_eq!(s.state, SysusersState::Healthy, "{:?}", s.faults);
        assert_eq!(s.unjudgeable, 2);
        // A lookup that resolves the names is quiet
        // too, with nothing unjudgeable. The group a
        // user line names after the colon is created
        // with the user, so it is never faulted even
        // when the lookup proves it missing today.
        let s = evaluate(&f.root, false, &|_, _| Some(true));
        assert_eq!(s.state, SysusersState::Healthy);
        assert_eq!(s.unjudgeable, 0);
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 2, "{:?}", s.faults);
    }

    #[test]
    fn id_conflicts_score_for_user_and_group() {
        let f = Fixture::new("conflict");
        f.write(
            "etc/sysusers.d/app.conf",
            "u syslog 999\ng adm 999\nu root 0\ng root 0\nu newuser 501\n",
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 2, "{:?}", s.faults);
        assert!(s
            .faults
            .iter()
            .all(|x| x.kind == SysusersFaultKind::IdConflict));
        assert!(s.faults[0].detail.contains("999"));
        assert!(s.faults[0].detail.contains("101"));
        assert!(s.faults[1].detail.contains("group id 4"));
    }

    #[test]
    fn missing_shell_scores_and_dash_is_quiet() {
        let f = Fixture::new("shell");
        f.write(
            "etc/sysusers.d/app.conf",
            "u appuser - - /var/lib/app /usr/bin/gone-shell\nu buser - - /var/lib/b -\nu cuser - - /var/lib/c /usr/sbin/nologin\nu duser - - /missing/home /usr/sbin/nologin\n",
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 1, "{:?}", s.faults);
        assert_eq!(s.faults[0].kind, SysusersFaultKind::MissingShell);
        assert_eq!(s.faults[0].subject.as_deref(), Some("/usr/bin/gone-shell"));
    }

    #[test]
    fn ignored_file_scores_in_admin_folders_only() {
        let f = Fixture::new("ignored");
        f.write("etc/sysusers.d/app", "u appuser -\n");
        f.write("run/sysusers.d/notes.txt", "remember to water the plants\n");
        f.write("etc/sysusers.d/README", "u readmeuser -\n");
        f.write("etc/sysusers.d/old.bak", "u olduser -\n");
        f.write("etc/sysusers.d/pkg.dpkg-old", "u pkguser -\n");
        // A vendor stray file stays quiet.
        f.write("usr/lib/sysusers.d/vendor", "u vendoruser -\n");
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 1, "{:?}", s.faults);
        assert_eq!(s.faults[0].kind, SysusersFaultKind::IgnoredFile);
        assert_eq!(s.faults[0].file, "/etc/sysusers.d/app");
        assert_eq!(s.faults[0].subject.as_deref(), Some("appuser"));
    }

    #[test]
    fn quoted_description_is_one_field_and_never_carried() {
        let f = Fixture::new("quoted");
        f.write(
            "etc/sysusers.d/app.conf",
            "u appuser - \"App user with a secret description\" /var/lib/app /usr/bin/gone-shell\n",
        );
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 1, "{:?}", s.faults);
        assert_eq!(s.faults[0].kind, SysusersFaultKind::MissingShell);
        assert!(!s.faults[0].detail.contains("secret"));
    }

    #[test]
    fn container_is_unknown() {
        let f = Fixture::new("container");
        f.write("etc/sysusers.d/app.conf", "x appuser -\n");
        let s = evaluate(&f.root, true, &missing);
        assert_eq!(s.state, SysusersState::Unknown);
        assert!(s.detail.contains("container"));
    }

    #[test]
    fn unreadable_config_is_unknown() {
        let f = Fixture::new("unreadable");
        // A folder wearing a .conf name cannot be
        // read as configuration.
        fs::create_dir_all(f.root.join("etc/sysusers.d/broken.conf")).unwrap();
        let s = f.evaluate();
        assert_eq!(s.state, SysusersState::Unknown);
        assert!(s.detail.contains("/etc/sysusers.d/broken.conf"));
    }

    #[test]
    fn faults_are_capped_with_a_hidden_count() {
        let f = Fixture::new("cap");
        let mut text = String::new();
        for i in 0..14 {
            text.push_str(&format!("m goneuser{} adm\n", i));
        }
        f.write("etc/sysusers.d/app.conf", &text);
        let s = f.evaluate();
        assert_eq!(s.state, SysusersState::Broken);
        assert_eq!(s.faults.len(), MAX_FAULTS);
        assert_eq!(s.hidden_faults, 4);
        assert_eq!(s.fault_count(), 14);
    }

    #[test]
    fn hostile_names_are_sanitized() {
        let f = Fixture::new("hostile");
        f.write("etc/sysusers.d/app.conf", "u \"evil\u{1b}[31m\" -\n");
        let s = f.evaluate();
        assert_eq!(s.faults.len(), 1, "{:?}", s.faults);
        assert_eq!(s.faults[0].kind, SysusersFaultKind::InvalidName);
        assert!(!s.faults[0].detail.contains('\u{1b}'));
        assert!(!s.faults[0]
            .subject
            .as_deref()
            .unwrap_or("")
            .contains('\u{1b}'));
    }
}
