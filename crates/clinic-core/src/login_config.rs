//! Account lookup and new-account settings: do the
//! settings still match this machine?
//!
//! Two files decide how accounts are found and how new
//! ones are made. `/etc/nsswitch.conf` names the
//! sources every program consults for the account
//! databases (passwd, group, shadow, gshadow): the
//! local files, a directory service, systemd's dynamic
//! users. `/etc/login.defs` carries the defaults the
//! account tools apply: the id ranges new users and
//! groups are drawn from, password aging, the umask
//! and home mode, the password encryption method.
//!
//! Both go stale in silence. A directory client is
//! removed and its source stays on the passwd line, so
//! every account lookup tries a module that is gone.
//! An admin appends a second passwd line expecting the
//! sources to merge, and the earlier line is silently
//! replaced, because the last line for a database
//! wins. An id range is edited so its low end sits
//! above its high end, and creating a user fails with
//! no free id. A value is mistyped and the tool that
//! reads it falls back to a default nobody chose.
//! Nothing on the machine says any of this happened;
//! sign-in and account creation just behave as if the
//! settings were other than written.
//!
//! This module reads both files and judges only proven
//! states:
//!
//! - Account database lines in nsswitch.conf: a line
//!   naming an account database with no colon, a line
//!   with no sources at all, a database written twice
//!   (the earlier line never takes effect), an action
//!   clause the C library cannot read (which breaks
//!   the whole line, sources before it included), and
//!   a source whose module file (`libnss_<source>.so.2`)
//!   is not in any library folder, so that source can
//!   never answer. Other databases (hosts, services,
//!   netgroup, and the custom ones other tools define)
//!   are not judged: stock files name sources for them
//!   whose modules are often absent by design, and the
//!   hosts line belongs to the name-lookups check.
//! - login.defs values for the keys whose type is
//!   documented: a number key whose value is not a
//!   number, a yes/no key whose value is neither, a
//!   mode key (UMASK, HOME_MODE, TTYPERM) that is not
//!   octal permissions, an ENCRYPT_METHOD naming no
//!   method the account tools know, an id or password
//!   range whose low end is above its high end, and a
//!   sub-id count larger than the range it must fit
//!   in. Unknown keys are not judged, because distros
//!   and tools add their own, and policy values (how
//!   wide a range is, which method is chosen) are the
//!   owner's call.
//! - A missing file is healthy: both readers fall back
//!   to defaults that work (local files for accounts,
//!   built-in ranges for new accounts). A file that
//!   exists but cannot be read, and a container (the
//!   host owns the accounts), read as unknown with the
//!   reason named. When no NSS module file can be
//!   found anywhere in the library folders, the module
//!   layout is one this judge cannot see (a NixOS-style
//!   store, a non-glibc system), so missing-module
//!   fields count as unjudgeable, never as faults.
//!
//! The login-config check scores this summary;
//! `clinic users` carries the same summary beside the
//! accounts, because these settings decide whether
//! the accounts below can be found at all, so the tool
//! and the checkup never disagree.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;
use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The
/// users report treats this exact text as "not
/// collected".
pub const NOT_COLLECTED: &str =
    "Account lookup and new-account settings were not collected for this report.";

/// Most faults listed in the summary; the rest are
/// counted in `hidden_faults`.
const MAX_FAULTS: usize = 10;

/// Lines examined at most across both files. A real
/// pair of files has a few hundred lines; a longer
/// list counts the rest as unjudgeable rather than
/// scanning without bound.
const MAX_ENTRIES: usize = 2048;

/// Config files read at most this far. A longer file
/// counts as unreadable instead of being judged on a
/// truncated read, because a fault could sit past
/// the cut.
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// Library folders examined at most while looking
/// for NSS modules, subfolders counted.
const MAX_LIB_DIRS: usize = 64;

/// Directory entries examined at most per library
/// folder.
const MAX_LIB_ENTRIES: usize = 8192;

/// The account databases this judge reads. Other
/// databases stay quiet on purpose (see the module
/// note).
const ACCOUNT_DATABASES: [&str; 4] = ["passwd", "group", "shadow", "gshadow"];

/// Library folders NSS modules live in, relative to
/// the root. Each is also searched one level down,
/// which is where the multiarch triplet folders sit
/// (usr/lib/x86_64-linux-gnu and friends).
const LIB_DIRS: [&str; 5] = ["usr/lib", "lib", "usr/lib64", "lib64", "usr/local/lib"];

/// login.defs keys documented as numbers. A value
/// that is not a plain number is not honored as
/// written. Mode keys and password-aging keys are
/// judged separately below.
const NUMBER_KEYS: [&str; 24] = [
    "ERASECHAR",
    "FAIL_DELAY",
    "GID_MAX",
    "GID_MIN",
    "KILLCHAR",
    "LASTLOG_UID_MAX",
    "LOGIN_RETRIES",
    "LOGIN_TIMEOUT",
    "MAX_MEMBERS_PER_GROUP",
    "SHA_CRYPT_MAX_ROUNDS",
    "SHA_CRYPT_MIN_ROUNDS",
    "SUB_GID_COUNT",
    "SUB_GID_MAX",
    "SUB_GID_MIN",
    "SUB_UID_COUNT",
    "SUB_UID_MAX",
    "SUB_UID_MIN",
    "SYS_GID_MAX",
    "SYS_GID_MIN",
    "SYS_UID_MAX",
    "SYS_UID_MIN",
    "UID_MAX",
    "UID_MIN",
    "YESCRYPT_COST_FACTOR",
];

/// login.defs keys documented as yes/no. Anything
/// else reads as no, whatever was meant.
const BOOLEAN_KEYS: [&str; 16] = [
    "CREATE_HOME",
    "DEFAULT_HOME",
    "FAILLOG_ENAB",
    "LASTLOG_ENAB",
    "LOG_OK_LOGINS",
    "LOG_UNKFAIL_ENAB",
    "MAIL_CHECK_ENAB",
    "MD5_CRYPT_ENAB",
    "OBSCURE_CHECKS_ENAB",
    "PORTTIME_CHECKS_ENAB",
    "QUOTAS_ENAB",
    "SHA_CRYPT_ENAB",
    "SYSLOG_SG_ENAB",
    "SYSLOG_SU_ENAB",
    "USERDEL_ENAB",
    "USERGROUPS_ENAB",
];

/// login.defs keys whose value is octal permissions.
const MODE_KEYS: [&str; 3] = ["UMASK", "HOME_MODE", "TTYPERM"];

/// Password aging keys. A negative value is a
/// documented way to switch aging off, so these are
/// judged as signed numbers and only compared when
/// both ends are set to real day counts.
const AGING_KEYS: [&str; 3] = ["PASS_MAX_DAYS", "PASS_MIN_DAYS", "PASS_WARN_AGE"];

/// ENCRYPT_METHOD values the account tools know.
/// Newer shadow-utils also knows YESCRYPT and
/// BCRYPT; naming one on older tools is a version
/// question this judge does not score, so both count
/// as known spellings.
const ENCRYPT_METHODS: [&str; 6] = ["DES", "MD5", "SHA256", "SHA512", "YESCRYPT", "BCRYPT"];

/// Low/high key pairs that must not be inverted,
/// with the plain words for what the range is.
const RANGE_PAIRS: [(&str, &str, &str); 7] = [
    ("UID_MIN", "UID_MAX", "the user id range for new accounts"),
    ("GID_MIN", "GID_MAX", "the group id range for new groups"),
    ("SYS_UID_MIN", "SYS_UID_MAX", "the system user id range"),
    ("SYS_GID_MIN", "SYS_GID_MAX", "the system group id range"),
    (
        "SUB_UID_MIN",
        "SUB_UID_MAX",
        "the subordinate user id range",
    ),
    (
        "SUB_GID_MIN",
        "SUB_GID_MAX",
        "the subordinate group id range",
    ),
    (
        "SHA_CRYPT_MIN_ROUNDS",
        "SHA_CRYPT_MAX_ROUNDS",
        "the password hashing rounds range",
    ),
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LoginConfigState {
    /// Every judged setting is one the readers can
    /// apply, or neither file is written at all.
    Healthy,
    /// A written setting never takes effect.
    Broken,
    /// The settings could not be judged.
    #[default]
    Unknown,
}

impl LoginConfigState {
    pub fn label(&self) -> &'static str {
        match self {
            LoginConfigState::Healthy => "healthy",
            LoginConfigState::Broken => "broken",
            LoginConfigState::Unknown => "could not be verified",
        }
    }
}

/// What kind of fault one setting names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LoginConfigFaultKind {
    /// An account database line has no colon, so the
    /// line is ignored and the default sources apply.
    MalformedLine,
    /// The same account database is written twice;
    /// only the last line takes effect.
    DuplicateDatabase,
    /// An account database line names no sources, so
    /// nothing can answer for that database.
    EmptySources,
    /// A source's module file is not on this machine,
    /// so that source can never answer.
    MissingModule,
    /// An action clause the C library cannot read,
    /// which breaks the whole database line.
    BadAction,
    /// A login.defs value its reader cannot honor as
    /// written (not a number, not yes or no, not
    /// octal permissions, an unknown encryption
    /// method).
    BadValue,
    /// A range whose low end is above its high end,
    /// or a count that cannot fit in its range.
    InvertedRange,
}

/// One proven fault in the account settings. The
/// subject is the database, source, or key the fault
/// is about; no other file content is carried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginConfigFault {
    pub kind: LoginConfigFaultKind,
    /// The config file the fault is in.
    pub file: String,
    /// The line the fault is on.
    pub line: Option<u64>,
    /// The database, source, or key the fault is
    /// about.
    pub subject: Option<String>,
    /// The fault in plain words.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginConfigSummary {
    pub state: LoginConfigState,
    /// Proven faults, in file and line order, at
    /// most 10.
    pub faults: Vec<LoginConfigFault>,
    /// Faults beyond the cap.
    pub hidden_faults: usize,
    /// Settings judged: account database lines plus
    /// login.defs assignments.
    pub entries_checked: usize,
    /// Config files read and judged (0, 1, or 2).
    pub files_checked: usize,
    /// Fields that could not be judged either way
    /// (a source whose module layout cannot be seen,
    /// lines past the scan bound). Counted, never
    /// faulted.
    pub unjudgeable: usize,
    pub detail: String,
}

impl Default for LoginConfigSummary {
    fn default() -> Self {
        LoginConfigSummary {
            state: LoginConfigState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            entries_checked: 0,
            files_checked: 0,
            unjudgeable: 0,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

impl LoginConfigSummary {
    /// Total proven faults, listed plus hidden.
    pub fn fault_count(&self) -> usize {
        self.faults.len() + self.hidden_faults
    }

    fn unknown(detail: String) -> Self {
        LoginConfigSummary {
            detail,
            ..LoginConfigSummary::default()
        }
    }
}

/// Collect the login-config summary for the real
/// system.
pub fn collect_login_config() -> LoginConfigSummary {
    evaluate(Path::new("/"), in_container())
}

/// Classify the account settings under `root`. Pure
/// over the filesystem under that root, so tests
/// drive it with fixture folders. `container` says
/// the host owns the accounts.
pub fn evaluate(root: &Path, container: bool) -> LoginConfigSummary {
    if container {
        return LoginConfigSummary::unknown(
            "running in a container; the host owns the accounts, so the account lookup and new-account settings are not judged."
                .to_string(),
        );
    }

    let mut faults: Vec<LoginConfigFault> = Vec::new();
    let mut unreadable: Vec<String> = Vec::new();
    let mut unjudgeable = 0usize;
    let mut entries_checked = 0usize;
    let mut files_checked = 0usize;

    // nsswitch.conf: the account database lines.
    match read_config(root, "etc/nsswitch.conf") {
        ConfigRead::Absent => {}
        ConfigRead::Unreadable => {
            unreadable.push("/etc/nsswitch.conf could not be read".to_string());
        }
        ConfigRead::Text(text) => {
            files_checked += 1;
            let modules = nss_modules(root);
            judge_nsswitch(
                &text,
                modules.as_ref(),
                &mut faults,
                &mut entries_checked,
                &mut unjudgeable,
            );
        }
    }

    // login.defs: the new-account defaults.
    match read_config(root, "etc/login.defs") {
        ConfigRead::Absent => {}
        ConfigRead::Unreadable => {
            unreadable.push("/etc/login.defs could not be read".to_string());
        }
        ConfigRead::Text(text) => {
            files_checked += 1;
            judge_login_defs(&text, &mut faults, &mut entries_checked);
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
            "the account settings have 1 fault, so an account lookup source or a new-account default does not work as written."
                .to_string()
        } else {
            format!(
                "the account settings have {} faults, so account lookup sources or new-account defaults do not work as written.",
                count
            )
        };
        if !unreadable.is_empty() {
            detail.push_str(&format!(
                " {} also could not be read, so the list may not be complete.",
                unreadable[0]
            ));
        }
        return LoginConfigSummary {
            state: LoginConfigState::Broken,
            faults,
            hidden_faults,
            entries_checked,
            files_checked,
            unjudgeable,
            detail,
        };
    }

    if !unreadable.is_empty() {
        return LoginConfigSummary {
            state: LoginConfigState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            entries_checked,
            files_checked,
            unjudgeable,
            detail: format!(
                "{}, so the account settings are not fully judged.",
                unreadable[0]
            ),
        };
    }

    let detail = if files_checked == 0 {
        "neither /etc/nsswitch.conf nor /etc/login.defs was found; the built-in defaults apply, so nothing is broken."
            .to_string()
    } else if entries_checked == 0 {
        format!(
            "no account settings were found in {} {}; nothing is written, so nothing is broken.",
            files_checked,
            if files_checked == 1 { "file" } else { "files" }
        )
    } else {
        let mut detail = format!(
            "checked {} {} in {} {}: every account database line names sources whose modules exist, and every judged new-account default is a value its reader can apply.",
            entries_checked,
            if entries_checked == 1 {
                "setting"
            } else {
                "settings"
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
    LoginConfigSummary {
        state: LoginConfigState::Healthy,
        faults: Vec::new(),
        hidden_faults: 0,
        entries_checked,
        files_checked,
        unjudgeable,
        detail,
    }
}

enum ConfigRead {
    Absent,
    Unreadable,
    Text(String),
}

/// Read one config file under `root`. A missing file
/// is absent (the defaults apply); a file that
/// exists but cannot be read whole is unreadable,
/// because a fault could sit past the cut.
fn read_config(root: &Path, rel: &str) -> ConfigRead {
    let path = root.join(rel);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ConfigRead::Absent,
        Err(_) => return ConfigRead::Unreadable,
        Ok(_) => {}
    }
    // A dangling link reads as absent to the C
    // library too: it cannot open the file and the
    // defaults apply.
    match std::fs::metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ConfigRead::Absent,
        Err(_) => return ConfigRead::Unreadable,
        Ok(meta) if !meta.is_file() => return ConfigRead::Unreadable,
        Ok(meta) if meta.len() > MAX_FILE_BYTES => return ConfigRead::Unreadable,
        Ok(_) => {}
    }
    match sys::read_capped(&path, MAX_FILE_BYTES) {
        Some(text) => ConfigRead::Text(text),
        None => ConfigRead::Unreadable,
    }
}

/// The NSS source names whose module file exists in
/// the library folders, or None when no module file
/// can be found anywhere, which means the layout is
/// one this judge cannot see and missing-module
/// fields are unjudgeable rather than faults.
fn nss_modules(root: &Path) -> Option<HashSet<String>> {
    let mut found: HashSet<String> = HashSet::new();
    let mut dirs_seen = 0usize;
    let mut queue: Vec<(std::path::PathBuf, bool)> =
        LIB_DIRS.iter().map(|dir| (root.join(dir), true)).collect();
    while let Some((dir, descend)) = queue.pop() {
        if dirs_seen >= MAX_LIB_DIRS {
            break;
        }
        dirs_seen += 1;
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten().take(MAX_LIB_ENTRIES) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(source) = name
                .strip_prefix("libnss_")
                .and_then(|rest| rest.strip_suffix(".so.2"))
            {
                if !source.is_empty() {
                    found.insert(source.to_string());
                }
            } else if descend && entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                queue.push((entry.path(), false));
            }
        }
    }
    if found.is_empty() {
        None
    } else {
        Some(found)
    }
}

/// Judge the account database lines of
/// nsswitch.conf. `modules` is None when the module
/// layout cannot be seen.
fn judge_nsswitch(
    text: &str,
    modules: Option<&HashSet<String>>,
    faults: &mut Vec<LoginConfigFault>,
    entries_checked: &mut usize,
    unjudgeable: &mut usize,
) {
    // Database to the line that currently wins, so a
    // later line can name the earlier one it
    // replaces.
    let mut winning: HashMap<&str, u64> = HashMap::new();

    for (index, raw) in text.lines().enumerate() {
        let line_no = index as u64 + 1;
        // Comments run to the end of the line.
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((database, rest)) = line.split_once(':') else {
            // No colon: only a fault when the line
            // plainly meant an account database.
            let first = line.split_whitespace().next().unwrap_or("");
            if ACCOUNT_DATABASES.contains(&first) {
                *entries_checked += 1;
                faults.push(LoginConfigFault {
                    kind: LoginConfigFaultKind::MalformedLine,
                    file: "/etc/nsswitch.conf".to_string(),
                    line: Some(line_no),
                    subject: Some(first.to_string()),
                    detail: format!(
                        "names the {} database with no colon after it, so the line is ignored and the default sources apply instead of the ones written here.",
                        first
                    ),
                });
            }
            continue;
        };
        let database = database.trim();
        if !ACCOUNT_DATABASES.contains(&database) {
            continue;
        }
        if *entries_checked >= MAX_ENTRIES {
            *unjudgeable += 1;
            continue;
        }
        *entries_checked += 1;

        if let Some(earlier) = winning.insert(database, line_no) {
            faults.push(LoginConfigFault {
                kind: LoginConfigFaultKind::DuplicateDatabase,
                file: "/etc/nsswitch.conf".to_string(),
                line: Some(earlier),
                subject: Some(database.to_string()),
                detail: format!(
                    "the {} database is written again on line {}, and only the last line takes effect, so the sources on this line are never consulted.",
                    database, line_no
                ),
            });
        }

        let mut sources: Vec<&str> = Vec::new();
        for token in rest.split_whitespace() {
            if token.starts_with('[') {
                if !valid_action(token) {
                    faults.push(LoginConfigFault {
                        kind: LoginConfigFaultKind::BadAction,
                        file: "/etc/nsswitch.conf".to_string(),
                        line: Some(line_no),
                        subject: Some(clean(token)),
                        detail: format!(
                            "the action {} on the {} line is not one the C library can read (the statuses are SUCCESS, NOTFOUND, UNAVAIL, and TRYAGAIN, and the actions are return, continue, and merge), so the whole line fails and no source on it answers.",
                            clean(token),
                            database
                        ),
                    });
                }
            } else {
                sources.push(token);
            }
        }

        if sources.is_empty() {
            faults.push(LoginConfigFault {
                kind: LoginConfigFaultKind::EmptySources,
                file: "/etc/nsswitch.conf".to_string(),
                line: Some(line_no),
                subject: Some(database.to_string()),
                detail: format!(
                    "the {} line names no sources, so nothing can answer for that database and every {} lookup comes back empty.",
                    database, database
                ),
            });
            continue;
        }

        for source in sources {
            match modules {
                None => *unjudgeable += 1,
                Some(modules) if modules.contains(source) => {}
                Some(_) => faults.push(LoginConfigFault {
                    kind: LoginConfigFaultKind::MissingModule,
                    file: "/etc/nsswitch.conf".to_string(),
                    line: Some(line_no),
                    subject: Some(clean(source)),
                    detail: format!(
                        "the {} line names the {} source, but its module file libnss_{}.so.2 is not in any library folder on this machine, so that source can never answer and accounts only it knows are invisible.",
                        database,
                        clean(source),
                        clean(source)
                    ),
                }),
            }
        }
    }
}

/// Whether an action clause is one the C library
/// reads: `[STATUS=action]` or `[!STATUS=action]`,
/// several clauses may share one bracket pair.
fn valid_action(token: &str) -> bool {
    let Some(inner) = token.strip_prefix('[').and_then(|t| t.strip_suffix(']')) else {
        return false;
    };
    if inner.is_empty() {
        return false;
    }
    inner.split_whitespace().all(|clause| {
        let clause = clause.strip_prefix('!').unwrap_or(clause);
        let Some((status, action)) = clause.split_once('=') else {
            return false;
        };
        matches!(status, "SUCCESS" | "NOTFOUND" | "UNAVAIL" | "TRYAGAIN")
            && matches!(action, "return" | "continue" | "merge")
    })
}

/// Judge the documented keys of login.defs. The
/// last assignment of a key wins, as the account
/// tools read it, so range pairs compare the
/// winning values.
fn judge_login_defs(text: &str, faults: &mut Vec<LoginConfigFault>, entries_checked: &mut usize) {
    // Winning numeric values by key, with the line
    // that set them, for the range comparisons.
    let mut numbers: HashMap<&str, (i64, u64)> = HashMap::new();

    for (index, raw) in text.lines().enumerate() {
        let line_no = index as u64 + 1;
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(key) = fields.next() else {
            continue;
        };
        let value = fields.next().unwrap_or("");
        let known = NUMBER_KEYS.contains(&key)
            || BOOLEAN_KEYS.contains(&key)
            || MODE_KEYS.contains(&key)
            || AGING_KEYS.contains(&key)
            || key == "ENCRYPT_METHOD";
        if !known {
            continue;
        }
        if *entries_checked >= MAX_ENTRIES {
            continue;
        }
        *entries_checked += 1;

        if NUMBER_KEYS.contains(&key) || AGING_KEYS.contains(&key) {
            match parse_number(value) {
                Some(number) if number >= 0 || AGING_KEYS.contains(&key) => {
                    numbers.insert(key, (number, line_no));
                }
                _ => faults.push(bad_value(
                    line_no,
                    key,
                    format!(
                        "{} is set to {}, which is not a number the account tools can use, so the built-in default applies instead of the value written here.",
                        key,
                        clean(value)
                    ),
                )),
            }
        } else if BOOLEAN_KEYS.contains(&key) {
            if !value.eq_ignore_ascii_case("yes") && !value.eq_ignore_ascii_case("no") {
                faults.push(bad_value(
                    line_no,
                    key,
                    format!(
                        "{} is set to {}, which is neither yes nor no, so it reads as no whatever was meant.",
                        key,
                        clean(value)
                    ),
                ));
            }
        } else if MODE_KEYS.contains(&key) {
            if !valid_mode(value) {
                faults.push(bad_value(
                    line_no,
                    key,
                    format!(
                        "{} is set to {}, which is not octal permissions (three digits from 0 to 7, such as 022 or 750), so the built-in default applies instead of the value written here.",
                        key,
                        clean(value)
                    ),
                ));
            }
        } else if key == "ENCRYPT_METHOD"
            && !ENCRYPT_METHODS
                .iter()
                .any(|method| value.eq_ignore_ascii_case(method))
        {
            faults.push(bad_value(
                line_no,
                key,
                format!(
                    "ENCRYPT_METHOD is set to {}, which names no method the account tools know (DES, MD5, SHA256, SHA512, YESCRYPT, and BCRYPT are the known spellings), so new group passwords are not hashed the way this line asks.",
                    clean(value)
                ),
            ));
        }
    }

    for (low_key, high_key, what) in RANGE_PAIRS {
        if let (Some(&(low, low_line)), Some(&(high, _))) =
            (numbers.get(low_key), numbers.get(high_key))
        {
            if low > high {
                faults.push(LoginConfigFault {
                    kind: LoginConfigFaultKind::InvertedRange,
                    file: "/etc/login.defs".to_string(),
                    line: Some(low_line),
                    subject: Some(low_key.to_string()),
                    detail: format!(
                        "{} is {} and {} is {}, so {} is empty and the account tools have no id to hand out from it.",
                        low_key, low, high_key, high, what
                    ),
                });
            }
        }
    }

    // Password aging: a minimum above the maximum
    // means a password must be kept longer than it
    // may be kept.
    if let (Some(&(min, min_line)), Some(&(max, _))) =
        (numbers.get("PASS_MIN_DAYS"), numbers.get("PASS_MAX_DAYS"))
    {
        if min >= 0 && max >= 0 && min > max {
            faults.push(LoginConfigFault {
                kind: LoginConfigFaultKind::InvertedRange,
                file: "/etc/login.defs".to_string(),
                line: Some(min_line),
                subject: Some("PASS_MIN_DAYS".to_string()),
                detail: format!(
                    "PASS_MIN_DAYS is {} and PASS_MAX_DAYS is {}, so a new password must be kept longer than it may be kept and password changes fight the aging rules.",
                    min, max
                ),
            });
        }
    }

    // A sub-id count that cannot fit in its range:
    // the first account that asks for subordinate
    // ids cannot be given a full block.
    for (count_key, min_key, max_key, what) in [
        (
            "SUB_UID_COUNT",
            "SUB_UID_MIN",
            "SUB_UID_MAX",
            "subordinate user ids",
        ),
        (
            "SUB_GID_COUNT",
            "SUB_GID_MIN",
            "SUB_GID_MAX",
            "subordinate group ids",
        ),
    ] {
        if let (Some(&(count, count_line)), Some(&(low, _)), Some(&(high, _))) = (
            numbers.get(count_key),
            numbers.get(min_key),
            numbers.get(max_key),
        ) {
            if low <= high && count > high - low + 1 {
                faults.push(LoginConfigFault {
                    kind: LoginConfigFaultKind::InvertedRange,
                    file: "/etc/login.defs".to_string(),
                    line: Some(count_line),
                    subject: Some(count_key.to_string()),
                    detail: format!(
                        "{} is {}, but the range {} to {} holds only {} {}, so no account can be given a full block of them.",
                        count_key,
                        count,
                        low,
                        high,
                        high - low + 1,
                        what
                    ),
                });
            }
        }
    }
}

fn bad_value(line: u64, key: &str, detail: String) -> LoginConfigFault {
    LoginConfigFault {
        kind: LoginConfigFaultKind::BadValue,
        file: "/etc/login.defs".to_string(),
        line: Some(line),
        subject: Some(key.to_string()),
        detail,
    }
}

/// A plain integer as the account tools read it:
/// optional sign, digits only, nothing trailing.
fn parse_number(value: &str) -> Option<i64> {
    if value.is_empty() {
        return None;
    }
    let digits = value.strip_prefix(['-', '+']).unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<i64>().ok()
}

/// Octal permissions: three or four digits from 0
/// to 7, the value no wider than 0777 once a
/// leading zero is dropped. UMASK 022 and HOME_MODE
/// 0750 are the stock shapes.
fn valid_mode(value: &str) -> bool {
    let digits = value.strip_prefix('0').unwrap_or(value);
    !digits.is_empty() && digits.len() <= 3 && digits.bytes().all(|b| (b'0'..=b'7').contains(&b))
}

/// Keep a written token safe to print: printable
/// characters only, bounded length.
fn clean(text: &str) -> String {
    let cleaned: String = text.chars().filter(|c| !c.is_control()).take(64).collect();
    if cleaned.is_empty() {
        "(empty)".to_string()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "clinic-login-config-{}-{}",
                name,
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("etc")).unwrap();
            // A stock module layout: files and dns in
            // the multiarch folder.
            fs::create_dir_all(root.join("usr/lib/x86_64-linux-gnu")).unwrap();
            for module in ["libnss_files.so.2", "libnss_dns.so.2"] {
                fs::write(root.join("usr/lib/x86_64-linux-gnu").join(module), "").unwrap();
            }
            Fixture { root }
        }

        fn write(&self, rel: &str, text: &str) {
            let path = self.root.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        fn judge(&self) -> LoginConfigSummary {
            evaluate(&self.root, false)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    const STOCK_NSS: &str = "passwd: files\ngroup: files\nshadow: files\ngshadow: files\nhosts: files dns\nprotocols: db files\nnetgroup: nis\n";
    const STOCK_DEFS: &str = "UMASK 022\nHOME_MODE 0750\nPASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\nPASS_WARN_AGE 7\nUID_MIN 1000\nUID_MAX 60000\nGID_MIN 1000\nGID_MAX 60000\nSUB_UID_MIN 100000\nSUB_UID_MAX 600100000\nSUB_UID_COUNT 65536\nLOGIN_RETRIES 5\nCREATE_HOME yes\nENCRYPT_METHOD SHA512\n";

    #[test]
    fn stock_files_are_healthy() {
        let f = Fixture::new("stock");
        f.write("etc/nsswitch.conf", STOCK_NSS);
        f.write("etc/login.defs", STOCK_DEFS);
        let s = f.judge();
        assert_eq!(s.state, LoginConfigState::Healthy, "{}", s.detail);
        assert_eq!(s.files_checked, 2);
        assert!(s.faults.is_empty());
    }

    #[test]
    fn no_files_is_healthy_and_container_unknown() {
        let f = Fixture::new("none");
        let s = f.judge();
        assert_eq!(s.state, LoginConfigState::Healthy);
        assert_eq!(s.files_checked, 0);
        let s = evaluate(&f.root, true);
        assert_eq!(s.state, LoginConfigState::Unknown);
        assert!(s.detail.contains("container"));
    }

    #[test]
    fn missing_module_and_empty_and_duplicate() {
        let f = Fixture::new("nss-faults");
        f.write(
            "etc/nsswitch.conf",
            "passwd: files sss\ngroup:\npasswd: files\nshadow files\n",
        );
        let s = f.judge();
        assert_eq!(s.state, LoginConfigState::Broken);
        let kinds: Vec<_> = s.faults.iter().map(|x| x.kind).collect();
        assert!(
            kinds.contains(&LoginConfigFaultKind::MissingModule),
            "{kinds:?}"
        );
        assert!(
            kinds.contains(&LoginConfigFaultKind::EmptySources),
            "{kinds:?}"
        );
        assert!(
            kinds.contains(&LoginConfigFaultKind::DuplicateDatabase),
            "{kinds:?}"
        );
        assert!(
            kinds.contains(&LoginConfigFaultKind::MalformedLine),
            "{kinds:?}"
        );
        let missing = s
            .faults
            .iter()
            .find(|x| x.kind == LoginConfigFaultKind::MissingModule)
            .unwrap();
        assert_eq!(missing.subject.as_deref(), Some("sss"));
        assert!(missing.detail.contains("libnss_sss.so.2"));
    }

    #[test]
    fn bad_action_breaks_the_line() {
        let f = Fixture::new("action");
        f.write(
            "etc/nsswitch.conf",
            "passwd: files [BOGUS=return]\ngroup: files [SUCCESS=merge]\nshadow: files [!UNAVAIL=return]\n",
        );
        let s = f.judge();
        assert_eq!(s.fault_count(), 1, "{:?}", s.faults);
        assert_eq!(s.faults[0].kind, LoginConfigFaultKind::BadAction);
    }

    #[test]
    fn unseen_module_layout_is_unjudgeable() {
        let f = Fixture::new("no-modules");
        // Remove the stock modules: no libnss file
        // anywhere means the layout cannot be seen.
        fs::remove_dir_all(f.root.join("usr/lib")).unwrap();
        f.write("etc/nsswitch.conf", "passwd: files systemd\n");
        let s = f.judge();
        assert_eq!(s.state, LoginConfigState::Healthy, "{}", s.detail);
        assert_eq!(s.unjudgeable, 2);
    }

    #[test]
    fn login_defs_bad_values() {
        let f = Fixture::new("defs-values");
        f.write(
            "etc/login.defs",
            "UID_MIN one-thousand\nCREATE_HOME true\nUMASK 888\nENCRYPT_METHOD SHA-512\nHOME_MODE 750\nENCRYPT_METHOD YESCRYPT\n",
        );
        let s = f.judge();
        assert_eq!(s.fault_count(), 4, "{:?}", s.faults);
        assert!(s
            .faults
            .iter()
            .all(|x| x.kind == LoginConfigFaultKind::BadValue));
    }

    #[test]
    fn login_defs_inverted_ranges() {
        let f = Fixture::new("defs-ranges");
        f.write(
            "etc/login.defs",
            "UID_MIN 70000\nUID_MAX 60000\nPASS_MIN_DAYS 90\nPASS_MAX_DAYS 30\nSUB_UID_MIN 100000\nSUB_UID_MAX 100999\nSUB_UID_COUNT 65536\nGID_MIN 1000\nGID_MAX 60000\n",
        );
        let s = f.judge();
        assert_eq!(s.fault_count(), 3, "{:?}", s.faults);
        assert!(s
            .faults
            .iter()
            .all(|x| x.kind == LoginConfigFaultKind::InvertedRange));
    }

    #[test]
    fn last_assignment_wins_and_unknown_keys_quiet() {
        let f = Fixture::new("defs-last");
        f.write(
            "etc/login.defs",
            "UID_MIN 70000\nUID_MIN 1000\nUID_MAX 60000\nSOME_DISTRO_KEY whatever\nPASS_MAX_DAYS -1\nPASS_MIN_DAYS 0\n",
        );
        let s = f.judge();
        assert_eq!(s.state, LoginConfigState::Healthy, "{:?}", s.faults);
    }

    #[test]
    fn unreadable_file_is_unknown() {
        let f = Fixture::new("unreadable");
        fs::create_dir_all(f.root.join("etc/nsswitch.conf")).unwrap();
        let s = f.judge();
        assert_eq!(s.state, LoginConfigState::Unknown);
        assert!(s.detail.contains("could not be read"));
    }

    #[test]
    fn hostile_tokens_are_sanitized() {
        let f = Fixture::new("hostile");
        f.write("etc/nsswitch.conf", "passwd: files evil\u{1b}[31m\n");
        let s = f.judge();
        assert_eq!(s.fault_count(), 1);
        assert!(!s.faults[0].detail.contains('\u{1b}'));
    }
}
