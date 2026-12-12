//! Kernel settings: do the settings written at boot
//! name settings this kernel has?
//!
//! Kernel settings are applied at boot from the sysctl
//! configuration: the `*.conf` files in the sysctl.d
//! folders (/etc, /run, /usr/local/lib, /usr/lib, and
//! /lib) plus /etc/sysctl.conf. Each line names a
//! kernel setting and the value to write into
//! /proc/sys. When a line names a setting this kernel
//! does not have (a typo, a guide written for another
//! distro, a module or network interface that is not
//! present), the loader skips the line and the value
//! never takes effect. A line without an `=` is skipped
//! as invalid syntax, and a file in a sysctl.d folder
//! whose name does not end in `.conf` is never read at
//! all. Nothing complains where the owner would see
//! it: the machine boots, the file looks right, and
//! the tuning or hardening the file promises is simply
//! not in force.
//!
//! The judge here is the filesystem, read the way the
//! loader reads it, and only proven states score:
//!
//! - The sysctl.d folders are read in precedence
//!   order; a file with the same name in an earlier
//!   folder masks the later ones, and a link to
//!   /dev/null is a deliberate mask that stays quiet.
//!   Files are deduplicated by their real path, so
//!   /etc/sysctl.d/99-sysctl.conf linking to
//!   /etc/sysctl.conf is judged once, and the merged
//!   /usr/lib and /lib folders do not double count.
//! - A non-`.conf` file in a sysctl.d folder is a
//!   fault only when it holds at least one
//!   sysctl-looking assignment and its name is not a
//!   README or a backup name, because only then is it
//!   proven that settings were written where the
//!   loader never looks.
//! - A leading `-` marks a setting optional: the
//!   loader ignores its failure, so a missing key on
//!   such a line stays quiet. Blank lines and comment
//!   lines (starting with `#` or `;`) are skipped, an
//!   empty value is not judged, and a non-comment
//!   line without `=` is a fault, because the loader
//!   reports invalid syntax and skips it.
//! - A key exists when its file exists under
//!   /proc/sys, with dots read as folder separators;
//!   the literal slash form is tried as written too,
//!   so a key naming an interface with a dot in its
//!   name (net/ipv4/conf/eth0.100/rp_filter) resolves.
//!   A key whose path is a folder is not a setting.
//!   Keys with glob characters or characters outside
//!   the plain key set cannot be proven either way
//!   and count as unjudgeable, never as faults.
//!   Duplicate keys, later overrides, and a current
//!   value that differs from the file are not judged:
//!   runtime tuning is deliberate.
//! - States the evidence cannot prove read as unknown
//!   with the reason named: a container (the host owns
//!   the kernel settings), no /proc/sys folder to
//!   judge keys against, or a config file that could
//!   not be read. No settings written at all is
//!   healthy: nothing written, nothing broken.
//!   Unknown never claims clean.
//!
//! The sysctl-config check scores this summary;
//! `clinic boot` carries the same summary beside the
//! boot timing, because boot is when these settings
//! are applied, so the tool and the checkup never
//! disagree.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;
use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The boot
/// report treats this exact text as "not collected".
pub const NOT_COLLECTED: &str = "Kernel settings were not collected for this report.";

/// Most faults listed in the summary; the rest are
/// counted in `hidden_faults`.
const MAX_FAULTS: usize = 10;

/// Config entries examined at most across every
/// folder. A real machine has a few dozen; a longer
/// list counts the rest as unjudgeable rather than
/// scanning without bound.
const MAX_ENTRIES: usize = 512;

/// Config files read at most this far. A longer file
/// counts as unreadable instead of being judged on a
/// truncated read, because a fault could sit past
/// the cut.
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// The sysctl.d folders in precedence order, relative
/// to the root: a file in an earlier folder masks a
/// file with the same name in a later one.
const SYSCTL_D_DIRS: &[&str] = &[
    "etc/sysctl.d",
    "run/sysctl.d",
    "usr/local/lib/sysctl.d",
    "usr/lib/sysctl.d",
    "lib/sysctl.d",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SysctlConfigState {
    /// Every judged setting names a key this kernel
    /// has, or no settings are written at all.
    Healthy,
    /// A written setting, line, or file never takes
    /// effect.
    Broken,
    /// The kernel settings could not be judged.
    #[default]
    Unknown,
}

impl SysctlConfigState {
    pub fn label(&self) -> &'static str {
        match self {
            SysctlConfigState::Healthy => "healthy",
            SysctlConfigState::Broken => "broken",
            SysctlConfigState::Unknown => "could not be verified",
        }
    }
}

/// What kind of fault one entry names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SysctlFaultKind {
    /// The line names a kernel setting this kernel
    /// does not have.
    UnknownKey,
    /// The line has no `=`, so the loader skips it as
    /// invalid syntax.
    MalformedLine,
    /// The file sits in a sysctl.d folder but its
    /// name does not end in `.conf`, so the loader
    /// never reads it.
    IgnoredFile,
}

/// One proven fault in the sysctl configuration. The
/// written value is never carried: the file, line,
/// and key are enough to find it, and a value could
/// be sensitive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysctlFault {
    pub kind: SysctlFaultKind,
    /// The config file the fault is in.
    pub file: String,
    /// The line the fault is on. For an ignored file,
    /// the first assignment line in it.
    pub line: Option<u64>,
    /// The kernel setting the fault is about. Null
    /// for a malformed line, which names no setting
    /// the clinic can read.
    pub subject: Option<String>,
    /// The fault in plain words.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SysctlConfigSummary {
    pub state: SysctlConfigState,
    /// Proven faults, in file and line order, at most
    /// 10.
    pub faults: Vec<SysctlFault>,
    /// Faults beyond the cap.
    pub hidden_faults: usize,
    /// Assignment lines judged against /proc/sys:
    /// the key exists, is missing, or is a folder.
    pub settings_checked: usize,
    /// Config files read and judged.
    pub files_checked: usize,
    /// Settings and entries that could not be judged
    /// either way (glob keys, keys outside the plain
    /// key set, entries past the scan bound). Counted,
    /// never faulted.
    pub unjudgeable: usize,
    pub detail: String,
}

impl Default for SysctlConfigSummary {
    fn default() -> Self {
        SysctlConfigSummary {
            state: SysctlConfigState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            settings_checked: 0,
            files_checked: 0,
            unjudgeable: 0,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

impl SysctlConfigSummary {
    /// Total proven faults, listed plus hidden.
    pub fn fault_count(&self) -> usize {
        self.faults.len() + self.hidden_faults
    }

    fn unknown(detail: String) -> Self {
        SysctlConfigSummary {
            detail,
            ..SysctlConfigSummary::default()
        }
    }
}

/// Collect the sysctl configuration summary for the
/// real system.
pub fn collect_sysctl_config() -> SysctlConfigSummary {
    evaluate(Path::new("/"), in_container())
}

/// One config file the loader would read, as
/// discovery found it.
struct Candidate {
    /// Path under the root, for reading.
    path: PathBuf,
    /// Display path, root-relative with a leading
    /// slash, sanitized.
    display: String,
}

/// Classify the sysctl configuration under `root`.
/// Pure over the filesystem under that root, so tests
/// drive it with fixture folders. `container` says
/// the host owns the kernel settings.
pub fn evaluate(root: &Path, container: bool) -> SysctlConfigSummary {
    if container {
        return SysctlConfigSummary::unknown(
            "running in a container; the host owns the kernel settings, so the sysctl configuration is not judged.".to_string(),
        );
    }

    let proc_sys = root.join("proc/sys");
    if !proc_sys.is_dir() {
        return SysctlConfigSummary::unknown(
            "there is no /proc/sys folder on this machine, so the kernel settings are not judged."
                .to_string(),
        );
    }

    let mut faults: Vec<SysctlFault> = Vec::new();
    let mut unreadable: Vec<String> = Vec::new();
    let mut unjudgeable = 0usize;
    let mut entries_seen = 0usize;
    let mut truncated = false;

    // Discovery: the sysctl.d folders in precedence
    // order, then /etc/sysctl.conf. Same-name files in
    // later folders are masked; /dev/null links mask
    // on purpose; the same real file reached twice is
    // judged once.
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut seen_names: HashSet<std::ffi::OsString> = HashSet::new();
    let mut seen_real: HashSet<PathBuf> = HashSet::new();

    for dir_rel in SYSCTL_D_DIRS {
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
            if entries_seen >= MAX_ENTRIES {
                truncated = true;
                break;
            }
            entries_seen += 1;
            let Some(name) = path.file_name().map(|n| n.to_os_string()) else {
                continue;
            };
            if !seen_names.insert(name.clone()) {
                // Masked by the same name in an earlier
                // folder; the loader never reads it.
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
                        // A folder where the loader
                        // expects a file: it cannot be
                        // read as configuration.
                        unreadable.push(format!("{} could not be read", display));
                    }
                    continue;
                }
                Ok(_) => continue,
                Err(_) => {
                    // A dangling link or an entry that
                    // cannot be examined. Only a .conf
                    // name proves the loader would try
                    // to read it.
                    if is_conf {
                        unjudgeable += 1;
                    }
                    continue;
                }
            }
            if is_conf {
                push_candidate(&mut candidates, &mut seen_real, path, display);
            } else if !is_quiet_name(&name_text) {
                // Not read by the loader. It is a fault
                // only when it provably holds settings.
                if let Some((line, key)) = first_assignment(&path) {
                    faults.push(SysctlFault {
                        kind: SysctlFaultKind::IgnoredFile,
                        file: display.clone(),
                        line: Some(line),
                        subject: Some(clean(&key)),
                        detail: format!(
                            "this file sits in /{} but its name does not end in .conf, so the loader never reads it and the settings in it, starting with {}, never take effect.",
                            dir_rel,
                            clean(&key)
                        ),
                    });
                }
            }
        }
        if truncated {
            break;
        }
    }

    // /etc/sysctl.conf, judged once even when a
    // sysctl.d link already reached the same file.
    let sysctl_conf = root.join("etc/sysctl.conf");
    if std::fs::symlink_metadata(&sysctl_conf).is_ok() && !is_dev_null_mask(root, &sysctl_conf) {
        match std::fs::metadata(&sysctl_conf) {
            Ok(meta) if meta.is_file() => {
                push_candidate(
                    &mut candidates,
                    &mut seen_real,
                    sysctl_conf,
                    "/etc/sysctl.conf".to_string(),
                );
            }
            Ok(meta) if meta.is_dir() => {
                unreadable.push("/etc/sysctl.conf could not be read".to_string());
            }
            Ok(_) => {}
            Err(_) => {
                unjudgeable += 1;
            }
        }
    }

    if truncated {
        unjudgeable += 1;
    }

    // Judge every candidate file line by line.
    let mut settings_checked = 0usize;
    let mut files_checked = 0usize;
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
            let line_no = index as u64 + 1;
            let Some(parsed) = parse_line(raw) else {
                continue;
            };
            match parsed {
                ParsedLine::Malformed => {
                    faults.push(SysctlFault {
                        kind: SysctlFaultKind::MalformedLine,
                        file: candidate.display.clone(),
                        line: Some(line_no),
                        subject: None,
                        detail: "this line has no '=', so the loader reports invalid syntax and skips it; whatever setting it meant to write never takes effect.".to_string(),
                    });
                }
                ParsedLine::Assignment {
                    optional,
                    key,
                    value_present,
                } => {
                    if !value_present {
                        // An empty value writes nothing
                        // the clinic can judge.
                        continue;
                    }
                    if !key_judgeable(&key) {
                        unjudgeable += 1;
                        continue;
                    }
                    match judge_key(&proc_sys, &key) {
                        KeyVerdict::Exists => settings_checked += 1,
                        KeyVerdict::Missing => {
                            settings_checked += 1;
                            if !optional {
                                faults.push(SysctlFault {
                                    kind: SysctlFaultKind::UnknownKey,
                                    file: candidate.display.clone(),
                                    line: Some(line_no),
                                    subject: Some(clean(&key)),
                                    detail: format!(
                                        "names the kernel setting {}, but this kernel has no such setting, so the loader skips the line at boot and the value never takes effect.",
                                        clean(&key)
                                    ),
                                });
                            }
                        }
                        KeyVerdict::IsFolder => {
                            settings_checked += 1;
                            if !optional {
                                faults.push(SysctlFault {
                                    kind: SysctlFaultKind::UnknownKey,
                                    file: candidate.display.clone(),
                                    line: Some(line_no),
                                    subject: Some(clean(&key)),
                                    detail: format!(
                                        "names {}, which is a folder under /proc/sys, not a setting, so the loader cannot write a value there and the line never takes effect.",
                                        clean(&key)
                                    ),
                                });
                            }
                        }
                        KeyVerdict::Unjudgeable => unjudgeable += 1,
                    }
                }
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
            "the sysctl configuration has 1 fault, so a kernel setting written for boot never takes effect.".to_string()
        } else {
            format!(
                "the sysctl configuration has {} faults, so kernel settings written for boot never take effect.",
                count
            )
        };
        if !unreadable.is_empty() {
            detail.push_str(&format!(
                " {} also could not be read, so the list may not be complete.",
                unreadable[0]
            ));
        }
        return SysctlConfigSummary {
            state: SysctlConfigState::Broken,
            faults,
            hidden_faults,
            settings_checked,
            files_checked,
            unjudgeable,
            detail,
        };
    }

    if !unreadable.is_empty() {
        return SysctlConfigSummary {
            state: SysctlConfigState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            settings_checked,
            files_checked,
            unjudgeable,
            detail: format!(
                "{}, so the kernel settings are not fully judged.",
                unreadable[0]
            ),
        };
    }

    let detail = if settings_checked == 0 && unjudgeable == 0 {
        "no sysctl settings were found in the sysctl.d folders or /etc/sysctl.conf; nothing is written, so nothing is broken.".to_string()
    } else if settings_checked == 0 {
        format!(
            "no judgeable sysctl settings were found; {} {} could not be judged either way, and nothing provably broken was written.",
            unjudgeable,
            if unjudgeable == 1 { "setting" } else { "settings" }
        )
    } else {
        let mut detail = format!(
            "checked {} kernel {} in {} sysctl {}: every setting names a key this kernel has, and every line is one the loader reads.",
            settings_checked,
            if settings_checked == 1 {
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
                if unjudgeable == 1 {
                    "setting"
                } else {
                    "settings"
                },
                if unjudgeable == 1 { "is" } else { "are" }
            ));
        }
        detail
    };
    SysctlConfigSummary {
        state: SysctlConfigState::Healthy,
        faults: Vec::new(),
        hidden_faults: 0,
        settings_checked,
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

/// Names in a sysctl.d folder that stay quiet even
/// when the file holds assignments: READMEs and the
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

/// Read a config file whole, or None when it cannot
/// be read or is longer than the cap.
fn read_config(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > MAX_FILE_BYTES {
        return None;
    }
    sys::read_capped(path, MAX_FILE_BYTES)
}

/// The first sysctl-looking assignment in a file the
/// loader never reads: a dotted key, an `=`, and a
/// value. Returns its line number and key.
fn first_assignment(path: &Path) -> Option<(u64, String)> {
    let text = read_config(path)?;
    for (index, raw) in text.lines().enumerate() {
        if let Some(ParsedLine::Assignment {
            key,
            value_present: true,
            ..
        }) = parse_line(raw)
        {
            if key.contains('.') && key_judgeable(&key) {
                return Some((index as u64 + 1, key));
            }
        }
    }
    None
}

/// One config line as the parser reads it.
enum ParsedLine {
    /// A non-comment line the loader skips.
    Malformed,
    Assignment {
        /// A leading `-`: the writer marked the
        /// setting optional, so the loader ignores
        /// its failure.
        optional: bool,
        key: String,
        value_present: bool,
    },
}

/// Parse one line. Blank lines and lines starting
/// with `#` or `;` return None. A non-comment line
/// without `=` (or with an empty key) is malformed:
/// the loader reports invalid syntax and skips it.
fn parse_line(raw: &str) -> Option<ParsedLine> {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
        return None;
    }
    let (optional, rest) = match line.strip_prefix('-') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, line),
    };
    let Some((key, value)) = rest.split_once('=') else {
        return Some(ParsedLine::Malformed);
    };
    let key = key.trim();
    if key.is_empty() {
        return Some(ParsedLine::Malformed);
    }
    Some(ParsedLine::Assignment {
        optional,
        key: key.to_string(),
        value_present: !value.trim().is_empty(),
    })
}

/// Whether a key can be judged against /proc/sys:
/// only the plain key characters, no glob patterns,
/// and no empty or parent segments that would walk
/// out of /proc/sys.
fn key_judgeable(key: &str) -> bool {
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-'))
    {
        return false;
    }
    key.split(['.', '/'])
        .all(|segment| !segment.is_empty() && segment != "..")
}

/// What /proc/sys says about one key.
enum KeyVerdict {
    Exists,
    Missing,
    IsFolder,
    Unjudgeable,
}

/// Judge a key against /proc/sys. Dots become folder
/// separators; the literal slash form is tried as
/// written too, so interface names carrying a dot
/// resolve. Only a proven absence is missing: any
/// other examination error is unjudgeable.
fn judge_key(proc_sys: &Path, key: &str) -> KeyVerdict {
    let dotted = key.replace('.', "/");
    let mut forms = vec![dotted.as_str()];
    if key != dotted {
        forms.push(key);
    }
    let mut saw_folder = false;
    let mut saw_error = false;
    for form in forms {
        match std::fs::metadata(proc_sys.join(form)) {
            Ok(meta) if meta.is_dir() => saw_folder = true,
            Ok(_) => return KeyVerdict::Exists,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => saw_error = true,
        }
    }
    if saw_folder {
        KeyVerdict::IsFolder
    } else if saw_error {
        KeyVerdict::Unjudgeable
    } else {
        KeyVerdict::Missing
    }
}

/// Display-safe text from a config file: control
/// characters stripped by the shared sanitizer, length
/// capped so a hostile name cannot flood the report.
fn clean(text: &str) -> String {
    let cleaned = sys::sanitize_display(text);
    cleaned.chars().take(200).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixture root with /proc/sys present and the
    /// given kernel keys created as files. A key
    /// ending in `/` is created as a folder.
    fn fixture(keys: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let proc_sys = dir.path().join("proc/sys");
        std::fs::create_dir_all(&proc_sys).unwrap();
        for key in keys {
            let path = proc_sys.join(key.trim_end_matches('/'));
            if key.ends_with('/') {
                std::fs::create_dir_all(&path).unwrap();
            } else {
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, "0\n").unwrap();
            }
        }
        dir
    }

    fn write(root: &Path, rel: &str, body: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
    }

    fn run(dir: &tempfile::TempDir) -> SysctlConfigSummary {
        evaluate(dir.path(), false)
    }

    #[test]
    fn healthy_existing_key_passes() {
        let dir = fixture(&["kernel/hostname", "net/ipv4/ip_forward"]);
        write(
            dir.path(),
            "etc/sysctl.d/10-tuning.conf",
            "kernel.hostname = clinic\nnet.ipv4.ip_forward = 1\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Healthy);
        assert_eq!(s.settings_checked, 2);
        assert_eq!(s.files_checked, 1);
        assert!(
            s.detail.contains("checked 2 kernel settings"),
            "{}",
            s.detail
        );
    }

    #[test]
    fn unknown_key_is_a_fault_with_file_line_and_key() {
        let dir = fixture(&["kernel/hostname"]);
        write(
            dir.path(),
            "etc/sysctl.d/10-tuning.conf",
            "# tuning\nkernel.hostnme = clinic\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Broken);
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.faults[0].kind, SysctlFaultKind::UnknownKey);
        assert_eq!(s.faults[0].file, "/etc/sysctl.d/10-tuning.conf");
        assert_eq!(s.faults[0].line, Some(2));
        assert_eq!(s.faults[0].subject.as_deref(), Some("kernel.hostnme"));
        assert!(
            !s.faults[0].detail.contains("= clinic"),
            "no values carried"
        );
    }

    #[test]
    fn optional_missing_key_stays_quiet() {
        let dir = fixture(&["kernel/hostname"]);
        write(
            dir.path(),
            "etc/sysctl.d/10-tuning.conf",
            "-net.core.default_qdisc = fq_codel\n-kernel.hostnme = clinic\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Healthy);
        assert_eq!(s.settings_checked, 2);
    }

    #[test]
    fn slash_form_key_with_a_dotted_interface_resolves() {
        let dir = fixture(&["net/ipv4/conf/eth0.100/rp_filter"]);
        write(
            dir.path(),
            "etc/sysctl.conf",
            "net/ipv4/conf/eth0.100/rp_filter = 1\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Healthy);
        assert_eq!(s.settings_checked, 1);
    }

    #[test]
    fn a_key_naming_a_folder_is_a_fault_that_says_so() {
        let dir = fixture(&["net/ipv4/"]);
        write(dir.path(), "etc/sysctl.conf", "net.ipv4 = 1\n");
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Broken);
        assert_eq!(s.faults[0].kind, SysctlFaultKind::UnknownKey);
        assert!(
            s.faults[0].detail.contains("folder"),
            "{}",
            s.faults[0].detail
        );
    }

    #[test]
    fn malformed_line_is_a_fault_and_comments_stay_quiet() {
        let dir = fixture(&["kernel/hostname"]);
        write(
            dir.path(),
            "etc/sysctl.d/10-tuning.conf",
            "# a comment\n; another comment\n\nkernel.hostname = clinic\nnet.ipv4.ip_forward 1\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Broken);
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.faults[0].kind, SysctlFaultKind::MalformedLine);
        assert_eq!(s.faults[0].line, Some(5));
        assert_eq!(s.faults[0].subject, None);
    }

    #[test]
    fn empty_value_is_not_judged() {
        let dir = fixture(&[]);
        write(dir.path(), "etc/sysctl.conf", "kernel.hostnme =\n");
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Healthy);
        assert_eq!(s.settings_checked, 0);
    }

    #[test]
    fn ignored_non_conf_file_with_assignments_is_a_fault() {
        let dir = fixture(&["kernel/hostname"]);
        write(
            dir.path(),
            "etc/sysctl.d/10-tuning",
            "kernel.hostname = clinic\n",
        );
        write(dir.path(), "etc/sysctl.d/notes.txt", "remember to tune\n");
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Broken);
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.faults[0].kind, SysctlFaultKind::IgnoredFile);
        assert_eq!(s.faults[0].file, "/etc/sysctl.d/10-tuning");
        assert_eq!(s.faults[0].line, Some(1));
        assert_eq!(s.faults[0].subject.as_deref(), Some("kernel.hostname"));
    }

    #[test]
    fn readme_and_backup_names_stay_quiet() {
        let dir = fixture(&["kernel/hostname"]);
        for name in [
            "README.sysctl",
            "10-tuning.conf.bak",
            "10-tuning.conf.orig",
            "10-tuning.conf.dpkg-old",
            "10-tuning.conf.rpmnew",
            "10-tuning.conf.rpmsave",
            "10-tuning.conf~",
        ] {
            write(
                dir.path(),
                &format!("etc/sysctl.d/{}", name),
                "kernel.hostnme = clinic\n",
            );
        }
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Healthy);
        assert_eq!(s.files_checked, 0);
    }

    #[test]
    fn earlier_folder_masks_the_same_name_later() {
        let dir = fixture(&["kernel/hostname"]);
        write(
            dir.path(),
            "etc/sysctl.d/10-tuning.conf",
            "kernel.hostname = clinic\n",
        );
        write(
            dir.path(),
            "usr/lib/sysctl.d/10-tuning.conf",
            "kernel.hostnme = clinic\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Healthy);
        assert_eq!(s.files_checked, 1);
    }

    #[test]
    fn dev_null_mask_is_quiet_and_masks_later_folders() {
        let dir = fixture(&["kernel/hostname"]);
        std::fs::create_dir_all(dir.path().join("etc/sysctl.d")).unwrap();
        std::os::unix::fs::symlink("/dev/null", dir.path().join("etc/sysctl.d/10-tuning.conf"))
            .unwrap();
        write(
            dir.path(),
            "usr/lib/sysctl.d/10-tuning.conf",
            "kernel.hostnme = clinic\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Healthy);
        assert_eq!(s.files_checked, 0);
        assert_eq!(s.settings_checked, 0);
    }

    #[test]
    fn sysctl_conf_reached_twice_is_judged_once() {
        let dir = fixture(&["kernel/hostname"]);
        write(dir.path(), "etc/sysctl.conf", "kernel.hostnme = clinic\n");
        std::fs::create_dir_all(dir.path().join("etc/sysctl.d")).unwrap();
        std::os::unix::fs::symlink(
            "../sysctl.conf",
            dir.path().join("etc/sysctl.d/99-sysctl.conf"),
        )
        .unwrap();
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Broken);
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.files_checked, 1);
    }

    #[test]
    fn glob_and_odd_keys_are_unjudgeable_never_faults() {
        let dir = fixture(&["kernel/hostname"]);
        write(
            dir.path(),
            "etc/sysctl.d/10-tuning.conf",
            "net.ipv4.conf.*.rp_filter = 1\nkernel.host name = clinic\n../etc/passwd = 1\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Healthy);
        assert_eq!(s.unjudgeable, 3);
        assert_eq!(s.settings_checked, 0);
    }

    #[test]
    fn unreadable_config_file_is_unknown_not_clean() {
        let dir = fixture(&["kernel/hostname"]);
        // A folder with a .conf name cannot be read as
        // configuration, on any account.
        std::fs::create_dir_all(dir.path().join("etc/sysctl.d/10-tuning.conf")).unwrap();
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Unknown);
        assert!(s.detail.contains("could not be read"), "{}", s.detail);
    }

    #[test]
    fn faults_elsewhere_still_score_beside_an_unreadable_file() {
        let dir = fixture(&["kernel/hostname"]);
        std::fs::create_dir_all(dir.path().join("etc/sysctl.d/10-tuning.conf")).unwrap();
        write(dir.path(), "etc/sysctl.conf", "kernel.hostnme = clinic\n");
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Broken);
        assert_eq!(s.fault_count(), 1);
        assert!(s.detail.contains("could not be read"), "{}", s.detail);
    }

    #[test]
    fn container_is_unknown_with_the_host_named() {
        let dir = fixture(&["kernel/hostname"]);
        write(dir.path(), "etc/sysctl.conf", "kernel.hostnme = clinic\n");
        let s = evaluate(dir.path(), true);
        assert_eq!(s.state, SysctlConfigState::Unknown);
        assert!(s.detail.contains("host owns"), "{}", s.detail);
    }

    #[test]
    fn no_proc_sys_is_unknown() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "etc/sysctl.conf", "kernel.hostname = clinic\n");
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Unknown);
        assert!(s.detail.contains("/proc/sys"), "{}", s.detail);
    }

    #[test]
    fn no_settings_at_all_is_healthy() {
        let dir = fixture(&["kernel/hostname"]);
        write(dir.path(), "etc/sysctl.conf", "# nothing written\n");
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Healthy);
        assert_eq!(s.settings_checked, 0);
        assert!(
            s.detail.contains("no sysctl settings were found"),
            "{}",
            s.detail
        );

        let dir = fixture(&["kernel/hostname"]);
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Healthy);
        assert_eq!(s.files_checked, 0);
    }

    #[test]
    fn faults_cap_with_a_hidden_count() {
        let dir = fixture(&["kernel/hostname"]);
        let mut body = String::new();
        for n in 1..=13 {
            body.push_str(&format!("kernel.missing_{} = 1\n", n));
        }
        write(dir.path(), "etc/sysctl.conf", &body);
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Broken);
        assert_eq!(s.faults.len(), MAX_FAULTS);
        assert_eq!(s.hidden_faults, 3);
        assert_eq!(s.fault_count(), 13);
    }

    #[test]
    fn hostile_names_are_sanitized_and_capped() {
        let dir = fixture(&["kernel/hostname"]);
        let long_name = format!("10-{}.conf", "a".repeat(240));
        write(
            dir.path(),
            &format!("etc/sysctl.d/{}", long_name),
            "kernel.hostnme = clinic\n",
        );
        write(
            dir.path(),
            "etc/sysctl.d/20-bell\u{7}.conf",
            "kernel.hostnme = clinic\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, SysctlConfigState::Broken);
        assert_eq!(s.faults.len(), 2);
        for fault in &s.faults {
            assert!(fault.file.chars().count() <= 220, "{}", fault.file);
            assert!(!fault.file.contains('\u{7}'));
        }
    }
}
