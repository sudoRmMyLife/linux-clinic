//! Package trust: do package sources still verify signatures?
//!
//! Every mainstream package manager checks a cryptographic
//! signature on each package against keys the distribution
//! ships, so a package that was swapped on a mirror or in
//! transit fails the check and never installs. That guard
//! has an off switch in every family: apt's `trusted=yes`,
//! dnf's and zypper's `gpgcheck=0`, pacman's
//! `SigLevel = Never`. The switch is sometimes flipped to
//! make a third-party repository work quickly, and then it
//! stays flipped: updates and orphans still report as
//! usual, but nothing weighed whether the updates
//! themselves are still verified, so a machine could score
//! clean while accepting unsigned code that installs as
//! root.
//!
//! This module reads only the package source configuration
//! files of the detected family and classifies the settings
//! that provably accept unsigned packages:
//!
//! - Debian family: `trusted=yes` in a one-line source or
//!   `Trusted: yes` in a deb822 stanza, and the global
//!   `Acquire::AllowInsecureRepositories` and
//!   `APT::Get::AllowUnauthenticated` switches.
//! - Fedora and SUSE families: `gpgcheck=0` on an enabled
//!   repository, and a global `gpgcheck=0` in dnf's main
//!   configuration.
//! - Arch family: a `SigLevel` (or its local/remote file
//!   variants) carrying `Never` or `TrustAll`, globally or
//!   per repository.
//!
//! Deliberate and safe states stay quiet: commented lines,
//! disabled repositories, `repo_gpgcheck=0` (metadata
//! signing is optional; the package signature is the
//! guard), pacman's `Optional` database level (the Arch
//! default), and plain HTTP mirrors, which signatures
//! protect end to end. Alpine reads as verified because
//! apk always verifies signatures and has no trust switch.
//! A machine whose package configuration cannot be read
//! reads as unknown instead of claiming a clean bill it
//! did not earn.
//!
//! The package-trust check scores this summary; `clinic
//! packages` carries the same summary next to the installed
//! packages, so the tool and the checkup never disagree.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::distro::DistroFamily;
use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The packages
/// report treats this exact text as "not collected".
pub const NOT_COLLECTED: &str = "Package trust settings were not collected for this report.";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustState {
    /// Every package source read still verifies package
    /// signatures (or the manager always verifies, as apk
    /// does).
    Verified,
    /// At least one package source accepts unsigned
    /// packages.
    UnsignedAccepted,
    /// The trust settings could not be read, or the family
    /// is not one whose settings are known.
    #[default]
    Unknown,
}

impl TrustState {
    pub fn label(&self) -> &'static str {
        match self {
            TrustState::Verified => "verified",
            TrustState::UnsignedAccepted => "unsigned packages accepted",
            TrustState::Unknown => "could not be verified",
        }
    }
}

/// One package source that accepts unsigned packages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustOffense {
    /// Human label, e.g. "the `foo` repository".
    pub source: String,
    /// File the setting lives in.
    pub file: String,
    /// The setting as written, e.g. "gpgcheck=0".
    pub setting: String,
    /// The exact repair, in plain words with the command
    /// or replacement line.
    pub repair: String,
    /// A global switch that covers every source, rather
    /// than one repository.
    pub global: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageTrustSummary {
    pub state: TrustState,
    /// Sources that accept unsigned packages, in file
    /// order, at most 10.
    pub offenses: Vec<TrustOffense>,
    /// Offending sources beyond the cap.
    pub hidden_offenses: usize,
    /// A global switch covers every source.
    pub global_offense: bool,
    pub detail: String,
}

impl Default for PackageTrustSummary {
    fn default() -> Self {
        PackageTrustSummary {
            state: TrustState::Unknown,
            offenses: Vec::new(),
            hidden_offenses: 0,
            global_offense: false,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

impl PackageTrustSummary {
    /// Total offending sources, listed and hidden.
    pub fn offense_count(&self) -> usize {
        self.offenses.len() + self.hidden_offenses
    }
}

/// Collect the package trust summary from the real system.
pub fn collect_package_trust(family: DistroFamily) -> PackageTrustSummary {
    let collected = match family {
        DistroFamily::Debian => collect_debian(),
        DistroFamily::Fedora => collect_rpm_family(false),
        DistroFamily::Suse => collect_rpm_family(true),
        DistroFamily::Arch => collect_arch(),
        DistroFamily::Alpine | DistroFamily::Unknown => {
            return summarize(family, Collected::default());
        }
    };
    summarize(family, collected)
}

/// Classify what a family collector found. Pure, so tests
/// can drive it with fixtures.
fn summarize(family: DistroFamily, collected: Collected) -> PackageTrustSummary {
    match family {
        DistroFamily::Alpine => PackageTrustSummary {
            state: TrustState::Verified,
            offenses: Vec::new(),
            hidden_offenses: 0,
            global_offense: false,
            detail: "apk always verifies package signatures, so there is no trust setting to switch off".to_string(),
        },
        DistroFamily::Unknown => PackageTrustSummary {
            state: TrustState::Unknown,
            offenses: Vec::new(),
            hidden_offenses: 0,
            global_offense: false,
            detail: "package trust settings are only known for the Debian, Fedora, SUSE, and Arch families".to_string(),
        },
        _ => {
            if !collected.read_any {
                return PackageTrustSummary {
                    state: TrustState::Unknown,
                    offenses: Vec::new(),
                    hidden_offenses: 0,
                    global_offense: false,
                    detail: "no package source configuration could be read".to_string(),
                };
            }
            if collected.offenses.is_empty() {
                return PackageTrustSummary {
                    state: TrustState::Verified,
                    offenses: Vec::new(),
                    hidden_offenses: 0,
                    global_offense: false,
                    detail: "every package source read still verifies package signatures".to_string(),
                };
            }
            let global_offense = collected.offenses.iter().any(|o| o.global);
            let total = collected.offenses.len();
            let detail = if global_offense {
                "package signature checks are switched off for every source".to_string()
            } else if total == 1 {
                format!("{} accepts unsigned packages", collected.offenses[0].source)
            } else {
                format!("{total} package sources accept unsigned packages")
            };
            let hidden_offenses = total.saturating_sub(MAX_LISTED);
            let offenses = collected
                .offenses
                .into_iter()
                .take(MAX_LISTED)
                .map(|o| TrustOffense {
                    source: o.source,
                    file: o.file.display().to_string(),
                    setting: o.setting,
                    repair: o.repair,
                    global: o.global,
                })
                .collect();
            PackageTrustSummary {
                state: TrustState::UnsignedAccepted,
                offenses,
                hidden_offenses,
                global_offense,
                detail,
            }
        }
    }
}

/// One package source that accepts unsigned packages, as
/// the collectors record it before classification.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Offense {
    source: String,
    file: PathBuf,
    setting: String,
    repair: String,
    global: bool,
}

const MAX_FILES: usize = 64;
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_LISTED: usize = 10;

/// What a family collector found: the offenses, plus
/// whether any configuration could be read at all, so a
/// machine with no readable package configuration skips
/// instead of claiming a clean bill it did not earn.
#[derive(Default)]
struct Collected {
    offenses: Vec<Offense>,
    read_any: bool,
}

/// Read one config file, capped; None when unreadable.
fn read(path: &Path) -> Option<String> {
    sys::read_capped(path, MAX_FILE_BYTES)
}

/// List files in a directory with one of the given
/// extensions (or any file when `exts` is empty), sorted
/// by name and capped, so the evidence order is stable.
fn list_files(dir: &Path, exts: &[&str]) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if !exts.is_empty() {
                let ok = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| exts.contains(&e));
                if !ok {
                    continue;
                }
            }
            files.push(path);
        }
    }
    files.sort();
    files.truncate(MAX_FILES);
    files
}

fn truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "yes" | "true" | "on" | "1"
    )
}

fn falsy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "no" | "false" | "off" | "0"
    )
}

// ---- Debian family (apt) ----

fn collect_debian() -> Collected {
    let mut offenses = Vec::new();
    let mut read_any = false;

    let mut list_files_all = vec![PathBuf::from("/etc/apt/sources.list")];
    list_files_all.extend(list_files(Path::new("/etc/apt/sources.list.d"), &["list"]));
    for path in &list_files_all {
        if let Some(text) = read(path) {
            read_any = true;
            offenses.extend(parse_apt_list(path, &text));
        }
    }
    for path in list_files(Path::new("/etc/apt/sources.list.d"), &["sources"]) {
        if let Some(text) = read(&path) {
            read_any = true;
            offenses.extend(parse_apt_sources(&path, &text));
        }
    }

    // Global switches: apt reads apt.conf first, then
    // apt.conf.d fragments in name order, later values
    // winning. Only the final state counts.
    let mut conf_files = vec![PathBuf::from("/etc/apt/apt.conf")];
    conf_files.extend(list_files(Path::new("/etc/apt/apt.conf.d"), &[]));
    let mut conf_texts: Vec<(PathBuf, String)> = Vec::new();
    for path in conf_files {
        if let Some(text) = read(&path) {
            read_any = true;
            conf_texts.push((path, text));
        }
    }
    offenses.extend(parse_apt_conf(&conf_texts));

    Collected { offenses, read_any }
}

/// One-line sources: `deb [arch=amd64 trusted=yes] URI ...`.
fn parse_apt_list(path: &Path, text: &str) -> Vec<Offense> {
    let mut offenses = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let kind = tokens.next().unwrap_or("");
        if kind != "deb" && kind != "deb-src" {
            continue;
        }
        let rest = line[kind.len()..].trim_start();
        if !rest.starts_with('[') {
            continue;
        }
        let Some(end) = rest.find(']') else { continue };
        let options = &rest[1..end];
        let trusted = options.split_whitespace().any(|token| {
            token
                .split_once('=')
                .is_some_and(|(k, v)| k.eq_ignore_ascii_case("trusted") && truthy(v))
        });
        if !trusted {
            continue;
        }
        let uri = rest[end + 1..]
            .split_whitespace()
            .next()
            .unwrap_or("the repository");
        offenses.push(Offense {
            source: format!("the apt source for {uri}"),
            file: path.to_path_buf(),
            setting: "trusted=yes".to_string(),
            repair: format!(
                "remove `trusted=yes` from that line in {} and give the repository its signing key instead: install the key file the repository publishes and reference it on the line with `signed-by=/path/to/key.gpg`, then run `sudo apt update` and confirm the source loads without a signature error",
                path.display()
            ),
            global: false,
        });
    }
    offenses
}

/// deb822 sources: stanzas of `Key: value` lines.
fn parse_apt_sources(path: &Path, text: &str) -> Vec<Offense> {
    let mut offenses = Vec::new();
    let mut stanza: Vec<(String, String)> = Vec::new();
    let flush = |stanza: &Vec<(String, String)>, offenses: &mut Vec<Offense>| {
        let get = |key: &str| {
            stanza
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v.clone())
        };
        let enabled = get("Enabled").is_none_or(|v| !falsy(&v));
        if !enabled {
            return;
        }
        if let Some(trusted) = get("Trusted") {
            if truthy(&trusted) {
                let uri = get("URIs")
                    .and_then(|u| u.split_whitespace().next().map(str::to_string))
                    .unwrap_or_else(|| "the repository".to_string());
                offenses.push(Offense {
                    source: format!("the apt source for {uri}"),
                    file: path.to_path_buf(),
                    setting: "Trusted: yes".to_string(),
                    repair: format!(
                        "remove the `Trusted: yes` line from that stanza in {} and point its `Signed-By:` field at the key file the repository publishes, then run `sudo apt update` and confirm the source loads without a signature error",
                        path.display()
                    ),
                    global: false,
                });
            }
        }
    };
    for line in text.lines() {
        let trimmed = line.trim_end();
        if trimmed.trim().is_empty() {
            flush(&stanza, &mut offenses);
            stanza.clear();
            continue;
        }
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = trimmed.split_once(':') {
            stanza.push((key.trim().to_string(), value.trim().to_string()));
        }
    }
    flush(&stanza, &mut offenses);
    offenses
}

/// Global apt switches across apt.conf and apt.conf.d,
/// last value winning in read order.
fn parse_apt_conf(files: &[(PathBuf, String)]) -> Vec<Offense> {
    const KEYS: [(&str, &str); 2] = [
        (
            "acquire::allowinsecurerepositories",
            "Acquire::AllowInsecureRepositories",
        ),
        (
            "apt::get::allowunauthenticated",
            "APT::Get::AllowUnauthenticated",
        ),
    ];
    let mut final_state: Vec<Option<(PathBuf, bool)>> = vec![None, None];
    for (path, text) in files {
        let cleaned = strip_apt_comments(text);
        let lower = cleaned.to_ascii_lowercase();
        for (idx, (needle, _)) in KEYS.iter().enumerate() {
            let mut search_from = 0;
            while let Some(pos) = lower[search_from..].find(needle) {
                let after = search_from + pos + needle.len();
                let value = lower[after..]
                    .trim_start()
                    .trim_start_matches('"')
                    .split(|c: char| c == '"' || c == ';' || c.is_whitespace())
                    .next()
                    .unwrap_or("");
                if truthy(value) || falsy(value) {
                    final_state[idx] = Some((path.clone(), truthy(value)));
                }
                search_from = after;
            }
        }
    }
    let mut offenses = Vec::new();
    for (idx, (_, display)) in KEYS.iter().enumerate() {
        if let Some((path, true)) = &final_state[idx] {
            offenses.push(Offense {
                source: "every apt source".to_string(),
                file: path.clone(),
                setting: format!("{display} \"true\""),
                repair: format!(
                    "set `{display} \"false\";` in {} (or remove the line, which restores the safe default), then run `sudo apt update`; a source that then fails with a signature error needs its signing key installed rather than this switch",
                    path.display()
                ),
                global: true,
            });
        }
    }
    offenses
}

/// Remove apt.conf comments: `//` and `#` to end of line,
/// plus `/* ... */` blocks.
fn strip_apt_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '/' && chars.peek() == Some(&'*') {
            chars.next();
            let mut prev = '\0';
            for c in chars.by_ref() {
                if prev == '*' && c == '/' {
                    break;
                }
                prev = c;
            }
            out.push(' ');
        } else if c == '#' || (c == '/' && chars.peek() == Some(&'/')) {
            if c == '/' {
                chars.next();
            }
            for c in chars.by_ref() {
                if c == '\n' {
                    out.push('\n');
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

// ---- Fedora and SUSE families (dnf / zypper .repo files) ----

fn collect_rpm_family(suse: bool) -> Collected {
    let mut offenses = Vec::new();
    let mut read_any = false;
    let (dir, manager) = if suse {
        ("/etc/zypp/repos.d", "zypper")
    } else {
        ("/etc/yum.repos.d", "dnf")
    };
    for path in list_files(Path::new(dir), &["repo"]) {
        if let Some(text) = read(&path) {
            read_any = true;
            offenses.extend(parse_repo_file(&path, &text, manager));
        }
    }
    if !suse {
        let conf = PathBuf::from("/etc/dnf/dnf.conf");
        if let Some(text) = read(&conf) {
            read_any = true;
            offenses.extend(parse_dnf_conf(&conf, &text));
        }
    }
    Collected { offenses, read_any }
}

/// INI sections of a .repo file. A section scores when it
/// is enabled (the default) and sets gpgcheck off.
fn parse_repo_file(path: &Path, text: &str, manager: &str) -> Vec<Offense> {
    let mut offenses = Vec::new();
    let mut section: Option<String> = None;
    let mut enabled = true;
    let mut gpgcheck: Option<String> = None;

    let flush = |section: &Option<String>,
                 enabled: bool,
                 gpgcheck: &Option<String>,
                 offenses: &mut Vec<Offense>| {
        if let (Some(id), true, Some(value)) = (section, enabled, gpgcheck) {
            if falsy(value) {
                offenses.push(Offense {
                    source: format!("the `{id}` repository"),
                    file: path.to_path_buf(),
                    setting: "gpgcheck=0".to_string(),
                    repair: format!(
                        "set `gpgcheck=1` in the [{id}] section of {} and run `sudo {manager} makecache`; if the repository then complains about a missing key, import the key it publishes (its `gpgkey=` line names it) instead of switching the check off",
                        path.display()
                    ),
                    global: false,
                });
            }
        }
    };

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            flush(&section, enabled, &gpgcheck, &mut offenses);
            section = Some(line[1..line.len() - 1].trim().to_string());
            enabled = true;
            gpgcheck = None;
            continue;
        }
        if section.is_none() {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim().to_ascii_lowercase();
            let value = value
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            match key.as_str() {
                "enabled" => enabled = !falsy(&value),
                "gpgcheck" => gpgcheck = Some(value),
                _ => {}
            }
        }
    }
    flush(&section, enabled, &gpgcheck, &mut offenses);
    offenses
}

/// dnf.conf [main] gpgcheck=0 covers every repository
/// without its own setting.
fn parse_dnf_conf(path: &Path, text: &str) -> Vec<Offense> {
    let mut in_main = false;
    let mut offenses = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_main = line[1..line.len() - 1].trim().eq_ignore_ascii_case("main");
            continue;
        }
        if !in_main {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if key.trim().eq_ignore_ascii_case("gpgcheck") {
                let value = value.split_whitespace().next().unwrap_or("");
                if falsy(value) {
                    offenses.push(Offense {
                        source: "every dnf repository".to_string(),
                        file: path.to_path_buf(),
                        setting: "gpgcheck=0 in [main]".to_string(),
                        repair: format!(
                            "set `gpgcheck=1` in the [main] section of {} (or remove the line, which restores the safe default), then run `sudo dnf makecache`",
                            path.display()
                        ),
                        global: true,
                    });
                }
            }
        }
    }
    offenses
}

// ---- Arch family (pacman) ----

fn collect_arch() -> Collected {
    let path = PathBuf::from("/etc/pacman.conf");
    match read(&path) {
        Some(text) => Collected {
            offenses: parse_pacman_conf(&path, &text),
            read_any: true,
        },
        None => Collected {
            offenses: Vec::new(),
            read_any: false,
        },
    }
}

/// SigLevel lines carrying Never or TrustAll. The safe
/// levels (Required, TrustedOnly, and the Optional
/// database level Arch ships by default) stay quiet.
fn parse_pacman_conf(path: &Path, text: &str) -> Vec<Offense> {
    const DANGEROUS: [&str; 6] = [
        "never",
        "trustall",
        "packagenever",
        "databasenever",
        "packagetrustall",
        "databasetrustall",
    ];
    let mut offenses = Vec::new();
    let mut section = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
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
        if !matches!(
            key.to_ascii_lowercase().as_str(),
            "siglevel" | "localfilesiglevel" | "remotefilesiglevel"
        ) {
            continue;
        }
        let value = value.split('#').next().unwrap_or("").trim();
        let dangerous = value
            .split_whitespace()
            .any(|token| DANGEROUS.contains(&token.to_ascii_lowercase().as_str()));
        if !dangerous {
            continue;
        }
        let global =
            section.eq_ignore_ascii_case("options") && key.eq_ignore_ascii_case("siglevel");
        let source = if global {
            "every pacman repository without its own SigLevel".to_string()
        } else if section.eq_ignore_ascii_case("options") {
            format!("pacman installs governed by {key}")
        } else {
            format!("the `{section}` repository")
        };
        offenses.push(Offense {
            source,
            file: path.to_path_buf(),
            setting: format!("{key} = {value}"),
            repair: format!(
                "set `{key} = Required DatabaseOptional` in the [{section}] section of {} (the level Arch ships by default), then run `sudo pacman -Syu`; a repository that then fails signature checks needs its key added with `pacman-key` rather than this setting",
                path.display()
            ),
            global,
        });
    }
    offenses
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn apt_list_flags_trusted_yes_only() {
        let text = "\
deb http://deb.debian.org/debian bookworm main
deb [arch=amd64 trusted=yes] https://example.com/repo stable main
# deb [trusted=yes] https://commented.example.com/repo stable main
deb [signed-by=/usr/share/keyrings/x.gpg] https://ok.example.com/repo stable main
deb-src [trusted=no] https://example.com/src stable main
";
        let offenses = parse_apt_list(&p("/etc/apt/sources.list"), text);
        assert_eq!(offenses.len(), 1);
        assert_eq!(offenses[0].setting, "trusted=yes");
        assert!(offenses[0].source.contains("example.com"));
        assert!(!offenses[0].global);
    }

    #[test]
    fn apt_sources_flags_trusted_stanza_and_skips_disabled() {
        let text = "\
Types: deb
URIs: https://example.com/repo
Suites: stable
Trusted: yes

Types: deb
URIs: https://off.example.com/repo
Suites: stable
Enabled: no
Trusted: yes

Types: deb
URIs: https://ok.example.com/repo
Suites: stable
Signed-By: /usr/share/keyrings/ok.gpg
";
        let offenses = parse_apt_sources(&p("/etc/apt/sources.list.d/x.sources"), text);
        assert_eq!(offenses.len(), 1);
        assert!(offenses[0].source.contains("example.com/repo"));
    }

    #[test]
    fn apt_conf_last_value_wins_and_comments_are_ignored() {
        let files = vec![
            (
                p("/etc/apt/apt.conf.d/10a"),
                "APT::Get::AllowUnauthenticated \"true\";\n".to_string(),
            ),
            (
                p("/etc/apt/apt.conf.d/20b"),
                "// APT::Get::AllowUnauthenticated \"true\";\nAPT::Get::AllowUnauthenticated \"false\";\nAcquire::AllowInsecureRepositories \"true\";\n"
                    .to_string(),
            ),
        ];
        let offenses = parse_apt_conf(&files);
        assert_eq!(offenses.len(), 1);
        assert!(offenses[0].global);
        assert!(offenses[0].setting.contains("AllowInsecureRepositories"));
    }

    #[test]
    fn repo_file_flags_enabled_gpgcheck_off_only() {
        let text = "\
[good]
name=Good
baseurl=https://example.com/good
gpgcheck=1
repo_gpgcheck=0

[bad]
name=Bad
baseurl=https://example.com/bad
gpgcheck=0

[disabled]
name=Off
baseurl=https://example.com/off
enabled=0
gpgcheck=0

[defaulted]
name=Default
baseurl=https://example.com/default
";
        let offenses = parse_repo_file(&p("/etc/yum.repos.d/x.repo"), text, "dnf");
        assert_eq!(offenses.len(), 1);
        assert!(offenses[0].source.contains("bad"));
    }

    #[test]
    fn dnf_conf_main_gpgcheck_off_is_global() {
        let text = "\
[main]
gpgcheck=0
installonly_limit=3

[other]
gpgcheck=0
";
        let offenses = parse_dnf_conf(&p("/etc/dnf/dnf.conf"), text);
        assert_eq!(offenses.len(), 1);
        assert!(offenses[0].global);
    }

    #[test]
    fn pacman_flags_never_and_trustall_but_not_arch_defaults() {
        let text = "\
[options]
SigLevel = Required DatabaseOptional
LocalFileSigLevel = Optional

[core]
SigLevel = Never

[extra]
Include = /etc/pacman.d/mirrorlist

[custom]
SigLevel = PackageTrustAll DatabaseRequired
";
        let offenses = parse_pacman_conf(&p("/etc/pacman.conf"), text);
        assert_eq!(offenses.len(), 2);
        assert!(offenses[0].source.contains("core"));
        assert!(!offenses[0].global);
        assert!(offenses[1].source.contains("custom"));
    }

    #[test]
    fn pacman_global_never_is_global() {
        let text = "[options]\nSigLevel = Never\n";
        let offenses = parse_pacman_conf(&p("/etc/pacman.conf"), text);
        assert_eq!(offenses.len(), 1);
        assert!(offenses[0].global);
    }

    fn offense(source: &str, global: bool) -> Offense {
        Offense {
            source: source.to_string(),
            file: p("/etc/yum.repos.d/x.repo"),
            setting: "gpgcheck=0".to_string(),
            repair: "set `gpgcheck=1`".to_string(),
            global,
        }
    }

    #[test]
    fn summarize_reads_verified_when_sources_are_quiet() {
        let summary = summarize(
            DistroFamily::Fedora,
            Collected {
                offenses: Vec::new(),
                read_any: true,
            },
        );
        assert_eq!(summary.state, TrustState::Verified);
        assert_eq!(summary.offense_count(), 0);
        assert!(!summary.global_offense);
    }

    #[test]
    fn summarize_reads_unknown_when_nothing_was_read() {
        let summary = summarize(
            DistroFamily::Debian,
            Collected {
                offenses: Vec::new(),
                read_any: false,
            },
        );
        assert_eq!(summary.state, TrustState::Unknown);
        assert!(summary.detail.contains("could be read"));
    }

    #[test]
    fn summarize_alpine_reads_verified_and_unknown_family_reads_unknown() {
        let alpine = summarize(DistroFamily::Alpine, Collected::default());
        assert_eq!(alpine.state, TrustState::Verified);
        assert!(alpine.detail.contains("apk always verifies"));
        let unknown = summarize(DistroFamily::Unknown, Collected::default());
        assert_eq!(unknown.state, TrustState::Unknown);
    }

    #[test]
    fn summarize_caps_the_list_and_counts_the_rest() {
        let offenses: Vec<Offense> = (0..13)
            .map(|i| offense(&format!("the `r{i}` repository"), i == 0))
            .collect();
        let summary = summarize(
            DistroFamily::Fedora,
            Collected {
                offenses,
                read_any: true,
            },
        );
        assert_eq!(summary.state, TrustState::UnsignedAccepted);
        assert_eq!(summary.offenses.len(), MAX_LISTED);
        assert_eq!(summary.hidden_offenses, 3);
        assert_eq!(summary.offense_count(), 13);
        assert!(summary.global_offense);
        assert_eq!(summary.offenses[0].file, "/etc/yum.repos.d/x.repo");
        assert!(summary.detail.contains("every source"));
    }

    #[test]
    fn summarize_single_offense_names_the_source() {
        let summary = summarize(
            DistroFamily::Arch,
            Collected {
                offenses: vec![offense("the `core` repository", false)],
                read_any: true,
            },
        );
        assert_eq!(summary.state, TrustState::UnsignedAccepted);
        assert!(summary.detail.contains("core"));
        assert!(!summary.global_offense);
    }
}
