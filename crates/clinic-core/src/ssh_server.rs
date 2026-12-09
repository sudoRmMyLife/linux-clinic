//! SSH server configuration: is the remote-login door guarded?
//!
//! SSH is the door most servers expose to the network, and its
//! guard settings live in `/etc/ssh/sshd_config` plus any files
//! the `Include` directive pulls in. Nothing announces when
//! those settings drift into danger: root password login stays
//! on from install day, empty passwords get permitted during a
//! debugging session and never turned back off, or a host key
//! file ends up readable by every local account, which sshd
//! itself refuses to load.
//!
//! This module reads the configuration the way sshd does:
//! included files at the point of the `Include` line, the first
//! value obtained for each keyword wins, and everything after
//! a `Match` line is conditional rather than global. It reads
//! the kernel socket tables to learn whether anything listens
//! on the configured SSH ports, and it stats the host key
//! files without ever reading their contents. The ssh-server
//! check scores the provable faults; `clinic net` carries the
//! same summary next to the listening ports.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;
use crate::sys;

const FILE_CAP: u64 = 256 * 1024;
const MAX_CONFIG_FILES: usize = 32;
const MAX_INCLUDE_DEPTH: usize = 4;
const MAX_LISTED_KEYS: usize = 10;
/// The sshd default when no `Port` line is set.
const DEFAULT_PORT: u16 = 22;
/// The sshd default for `MaxAuthTries`.
const DEFAULT_MAX_AUTH_TRIES: u32 = 6;

/// Detail text of the default summary, used when no collection
/// ran (fixture reports in tests). The net report treats this
/// exact text as "not collected".
pub const NOT_COLLECTED: &str = "SSH server settings were not collected for this report.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SshServerState {
    /// No sshd configuration exists on this machine.
    NotInstalled,
    /// A configuration exists, but nothing listens on the
    /// configured SSH ports, so the settings guard nothing
    /// right now.
    Dormant,
    /// The server listens and no provable fault was found in
    /// its settings or host key permissions.
    Guarded,
    /// The server listens with a setting that invites attack,
    /// or a host key file is readable by other local accounts.
    Risky,
    /// The configuration could not be read, or a container
    /// runtime owns it.
    Unknown,
}

impl SshServerState {
    pub fn label(&self) -> &'static str {
        match self {
            SshServerState::NotInstalled => "not installed",
            SshServerState::Dormant => "installed but not listening",
            SshServerState::Guarded => "listening, settings guarded",
            SshServerState::Risky => "listening with risky settings",
            SshServerState::Unknown => "could not be verified",
        }
    }
}

/// The effective `PermitRootLogin` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RootLogin {
    /// Root may sign in by any method the server accepts.
    Yes,
    /// Root may sign in with a key, never with a password.
    /// This is the OpenSSH default.
    ProhibitPassword,
    /// Root may sign in with a key only when the key carries
    /// a forced command.
    ForcedCommandsOnly,
    /// Root may not sign in over SSH at all.
    No,
}

impl RootLogin {
    pub fn label(&self) -> &'static str {
        match self {
            RootLogin::Yes => "yes",
            RootLogin::ProhibitPassword => "prohibit-password",
            RootLogin::ForcedCommandsOnly => "forced-commands-only",
            RootLogin::No => "no",
        }
    }
}

/// A host key file other local accounts can read.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LooseHostKey {
    pub path: String,
    /// Permission bits as an octal number (for example 420
    /// for mode 644).
    pub mode: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshServerSummary {
    pub state: SshServerState,
    /// An sshd configuration file exists.
    pub config_present: bool,
    /// Something listens on one of the configured SSH ports.
    pub listening: bool,
    /// Configured SSH ports, in configuration order.
    pub ports: Vec<u16>,
    pub permit_root_login: RootLogin,
    pub password_authentication: bool,
    pub kbd_interactive_authentication: bool,
    pub pubkey_authentication: bool,
    pub permit_empty_passwords: bool,
    /// A password alone can complete a login: a password
    /// method is on and `AuthenticationMethods` does not
    /// force a key as well.
    pub password_path_sufficient: bool,
    /// `AuthenticationMethods` requires a public key in every
    /// alternative it allows.
    pub auth_methods_require_pubkey: bool,
    pub max_auth_tries: u32,
    /// An `AllowUsers`, `AllowGroups`, `DenyUsers`, or
    /// `DenyGroups` line narrows who may sign in.
    pub restrictions_present: bool,
    /// The configuration carries conditional `Match`
    /// sections. The settings above are the global ones;
    /// a `Match` section can tighten them per user or
    /// address.
    pub match_blocks_present: bool,
    /// Host key files readable by group or others, at most
    /// 10 listed. sshd refuses to load such keys, and any
    /// local account can read the server's private identity.
    pub loose_host_keys: Vec<LooseHostKey>,
    /// Host key files examined.
    pub host_keys_checked: usize,
    pub container: bool,
    pub detail: String,
}

impl Default for SshServerSummary {
    fn default() -> Self {
        SshServerSummary {
            state: SshServerState::Unknown,
            config_present: false,
            listening: false,
            ports: Vec::new(),
            permit_root_login: RootLogin::ProhibitPassword,
            password_authentication: true,
            kbd_interactive_authentication: true,
            pubkey_authentication: true,
            permit_empty_passwords: false,
            password_path_sufficient: true,
            auth_methods_require_pubkey: false,
            max_auth_tries: DEFAULT_MAX_AUTH_TRIES,
            restrictions_present: false,
            match_blocks_present: false,
            loose_host_keys: Vec::new(),
            host_keys_checked: 0,
            container: false,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

/// The global settings sshd would apply, after includes and
/// first-value-wins resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSettings {
    pub ports: Vec<u16>,
    pub permit_root_login: RootLogin,
    pub password_authentication: bool,
    pub kbd_interactive_authentication: bool,
    pub pubkey_authentication: bool,
    pub permit_empty_passwords: bool,
    pub auth_methods_require_pubkey: bool,
    pub max_auth_tries: u32,
    pub restrictions_present: bool,
    pub match_blocks_present: bool,
}

impl Default for SshSettings {
    fn default() -> Self {
        // The OpenSSH defaults for a configuration that sets
        // nothing.
        SshSettings {
            ports: vec![DEFAULT_PORT],
            permit_root_login: RootLogin::ProhibitPassword,
            password_authentication: true,
            kbd_interactive_authentication: true,
            pubkey_authentication: true,
            permit_empty_passwords: false,
            auth_methods_require_pubkey: false,
            max_auth_tries: DEFAULT_MAX_AUTH_TRIES,
            restrictions_present: false,
            match_blocks_present: false,
        }
    }
}

impl SshSettings {
    /// A password alone can complete a login.
    pub fn password_path_sufficient(&self) -> bool {
        (self.password_authentication || self.kbd_interactive_authentication)
            && !self.auth_methods_require_pubkey
    }
}

#[derive(Debug, Default)]
pub enum ConfigEvidence {
    #[default]
    Missing,
    Unreadable,
    Present(SshSettings),
}

/// Evidence gathered from the system, before classification.
/// Kept separate so the classification is a pure function
/// tests can drive with fixtures.
#[derive(Debug, Default)]
pub struct SshServerEvidence {
    pub container: bool,
    pub config: ConfigEvidence,
    /// Ports with a listening socket, from the kernel socket
    /// tables.
    pub listening_ports: Vec<u16>,
    pub loose_host_keys: Vec<LooseHostKey>,
    pub host_keys_checked: usize,
}

/// Collect the SSH server summary from the real system.
pub fn collect_ssh_server() -> SshServerSummary {
    classify(&collect_evidence())
}

pub fn collect_evidence() -> SshServerEvidence {
    let config = read_config(Path::new("/etc/ssh/sshd_config"));
    let ports = match &config {
        ConfigEvidence::Present(settings) => settings.ports.clone(),
        _ => vec![DEFAULT_PORT],
    };
    let (loose_host_keys, host_keys_checked) = scan_host_keys(Path::new("/etc/ssh"));
    SshServerEvidence {
        container: in_container(),
        config,
        listening_ports: listening_on(Path::new("/proc"), &ports),
        loose_host_keys,
        host_keys_checked,
    }
}

/// Read the configuration with includes expanded the way sshd
/// expands them, then resolve the global settings.
fn read_config(main: &Path) -> ConfigEvidence {
    match std::fs::symlink_metadata(main) {
        Err(_) => return ConfigEvidence::Missing,
        Ok(meta) if !meta.file_type().is_file() && !meta.file_type().is_symlink() => {
            return ConfigEvidence::Unreadable;
        }
        Ok(_) => {}
    }
    let mut lines: Vec<String> = Vec::new();
    let mut files_read = 0usize;
    if !expand_file(main, 0, &mut lines, &mut files_read) {
        return ConfigEvidence::Unreadable;
    }
    ConfigEvidence::Present(parse_settings(&lines))
}

/// Append one file's lines to `out`, expanding `Include`
/// lines in place. Returns false when the file itself cannot
/// be read; an included file that cannot be read is skipped,
/// the way sshd skips an include pattern with no matches.
fn expand_file(path: &Path, depth: usize, out: &mut Vec<String>, files_read: &mut usize) -> bool {
    if *files_read >= MAX_CONFIG_FILES {
        return true;
    }
    let Some(text) = sys::read_capped(path, FILE_CAP) else {
        return false;
    };
    *files_read += 1;
    for line in text.lines() {
        let trimmed = line.trim();
        if depth < MAX_INCLUDE_DEPTH && is_include_line(trimmed) {
            for included in include_matches(trimmed) {
                expand_file(&included, depth + 1, out, files_read);
            }
        } else {
            out.push(line.to_string());
        }
    }
    true
}

fn is_include_line(line: &str) -> bool {
    split_keyword(line)
        .map(|(keyword, _)| keyword.eq_ignore_ascii_case("include"))
        .unwrap_or(false)
}

/// Resolve an `Include` line to the files it names, in
/// lexical order. Relative patterns resolve under /etc/ssh,
/// the way sshd resolves them.
fn include_matches(line: &str) -> Vec<PathBuf> {
    let Some((_, rest)) = split_keyword(line) else {
        return Vec::new();
    };
    let mut matches: Vec<PathBuf> = Vec::new();
    for pattern in rest.split_whitespace() {
        let pattern_path = if Path::new(pattern).is_absolute() {
            PathBuf::from(pattern)
        } else {
            Path::new("/etc/ssh").join(pattern)
        };
        let Some(dir) = pattern_path.parent() else {
            continue;
        };
        let Some(name_pattern) = pattern_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name_pattern.contains('*') && !name_pattern.contains('?') {
            if pattern_path.is_file() {
                matches.push(pattern_path);
            }
            continue;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut names: Vec<PathBuf> = entries
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .map(|name| glob_match(name_pattern, name))
                    .unwrap_or(false)
            })
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        names.sort();
        matches.extend(names);
    }
    matches
}

/// Match `*` and `?` globs, the subset sshd include patterns
/// use in practice.
fn glob_match(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    glob_match_at(&pattern, 0, &name, 0)
}

fn glob_match_at(pattern: &[char], mut pi: usize, name: &[char], mut ni: usize) -> bool {
    while pi < pattern.len() {
        match pattern[pi] {
            '*' => {
                // Collapse runs of stars, then try every
                // split point.
                while pi < pattern.len() && pattern[pi] == '*' {
                    pi += 1;
                }
                if pi == pattern.len() {
                    return true;
                }
                for split in ni..=name.len() {
                    if glob_match_at(pattern, pi, name, split) {
                        return true;
                    }
                }
                return false;
            }
            '?' => {
                if ni >= name.len() {
                    return false;
                }
                pi += 1;
                ni += 1;
            }
            c => {
                if ni >= name.len() || name[ni] != c {
                    return false;
                }
                pi += 1;
                ni += 1;
            }
        }
    }
    ni == name.len()
}

/// Split a configuration line into its keyword and the rest.
/// sshd accepts whitespace or `=` between them, and `#`
/// starts a comment only at the start of a line.
fn split_keyword(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let (keyword, rest) = line.split_at(end);
    let rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
    Some((keyword, rest))
}

fn parse_yes_no(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

/// Resolve the global settings from expanded configuration
/// lines: the first value obtained for each keyword wins,
/// and a `Match` line ends the global section.
pub fn parse_settings(lines: &[String]) -> SshSettings {
    let mut settings = SshSettings::default();
    let mut ports: Vec<u16> = Vec::new();
    let mut seen: Vec<&'static str> = Vec::new();
    let first = |seen: &mut Vec<&'static str>, key: &'static str| -> bool {
        if seen.contains(&key) {
            false
        } else {
            seen.push(key);
            true
        }
    };
    for line in lines {
        let Some((keyword, rest)) = split_keyword(line) else {
            continue;
        };
        let value = rest.split_whitespace().next().unwrap_or("");
        match keyword.to_ascii_lowercase().as_str() {
            "match" => {
                settings.match_blocks_present = true;
                break;
            }
            "port" => {
                if let Ok(port) = value.parse::<u16>() {
                    if port > 0 && !ports.contains(&port) {
                        ports.push(port);
                    }
                }
            }
            "permitrootlogin" => {
                if first(&mut seen, "permitrootlogin") {
                    settings.permit_root_login = match value.to_ascii_lowercase().as_str() {
                        "yes" => RootLogin::Yes,
                        "no" => RootLogin::No,
                        "forced-commands-only" => RootLogin::ForcedCommandsOnly,
                        _ => RootLogin::ProhibitPassword,
                    };
                }
            }
            "passwordauthentication" => {
                if first(&mut seen, "passwordauthentication") {
                    if let Some(v) = parse_yes_no(value) {
                        settings.password_authentication = v;
                    }
                }
            }
            "kbdinteractiveauthentication" | "challengeresponseauthentication" => {
                if first(&mut seen, "kbdinteractiveauthentication") {
                    if let Some(v) = parse_yes_no(value) {
                        settings.kbd_interactive_authentication = v;
                    }
                }
            }
            "pubkeyauthentication" => {
                if first(&mut seen, "pubkeyauthentication") {
                    if let Some(v) = parse_yes_no(value) {
                        settings.pubkey_authentication = v;
                    }
                }
            }
            "permitemptypasswords" => {
                if first(&mut seen, "permitemptypasswords") {
                    if let Some(v) = parse_yes_no(value) {
                        settings.permit_empty_passwords = v;
                    }
                }
            }
            "authenticationmethods" => {
                if first(&mut seen, "authenticationmethods") {
                    settings.auth_methods_require_pubkey = auth_methods_require_pubkey(rest);
                }
            }
            "maxauthtries" => {
                if first(&mut seen, "maxauthtries") {
                    if let Ok(n) = value.parse::<u32>() {
                        if n > 0 {
                            settings.max_auth_tries = n;
                        }
                    }
                }
            }
            "allowusers" | "allowgroups" | "denyusers" | "denygroups" => {
                settings.restrictions_present = true;
            }
            _ => {}
        }
    }
    if !ports.is_empty() {
        settings.ports = ports;
    }
    settings
}

/// True when every alternative in an `AuthenticationMethods`
/// value requires a public key. Alternatives are separated
/// by spaces; the methods inside one alternative, separated
/// by commas, must all succeed.
fn auth_methods_require_pubkey(value: &str) -> bool {
    let alternatives: Vec<&str> = value.split_whitespace().collect();
    !alternatives.is_empty()
        && alternatives.iter().all(|alt| {
            alt.split(',')
                .any(|method| method.eq_ignore_ascii_case("publickey"))
        })
}

/// Listening TCP ports among `ports`, from the kernel socket
/// tables under `proc_root`.
fn listening_on(proc_root: &Path, ports: &[u16]) -> Vec<u16> {
    let mut found: Vec<u16> = Vec::new();
    for file in ["tcp", "tcp6"] {
        let Some(text) = sys::read_capped(&proc_root.join("net").join(file), 8 * 1024 * 1024)
        else {
            continue;
        };
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 4 || fields[3] != "0A" {
                continue;
            }
            let Some((_, port_hex)) = fields[1].rsplit_once(':') else {
                continue;
            };
            if let Ok(port) = u16::from_str_radix(port_hex, 16) {
                if ports.contains(&port) && !found.contains(&port) {
                    found.push(port);
                }
            }
        }
    }
    found.sort_unstable();
    found
}

/// Stat the host key files in `dir` without reading them.
/// Returns the loose ones (readable by group or others) and
/// how many host keys were examined.
fn scan_host_keys(dir: &Path) -> (Vec<LooseHostKey>, usize) {
    use std::os::unix::fs::PermissionsExt;

    let mut loose: Vec<LooseHostKey> = Vec::new();
    let mut checked = 0usize;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (loose, checked);
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("ssh_host_") || !name.ends_with("_key") {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        checked += 1;
        let mode = meta.permissions().mode() & 0o7777;
        if mode & 0o077 != 0 && loose.len() < MAX_LISTED_KEYS {
            loose.push(LooseHostKey {
                path: sys::sanitize_display(&path.display().to_string()),
                mode,
            });
        }
    }
    (loose, checked)
}

/// The provable faults in a settings set, shared by the
/// classification here and the check's scoring so the tool
/// and the check never disagree.
pub fn settings_faults(settings: &SshSettings) -> Vec<&'static str> {
    let mut faults: Vec<&'static str> = Vec::new();
    if settings.permit_empty_passwords {
        faults.push("empty-passwords");
    }
    if settings.permit_root_login == RootLogin::Yes && settings.password_path_sufficient() {
        faults.push("root-password");
    }
    if !settings.pubkey_authentication && settings.password_path_sufficient() {
        faults.push("password-only");
    }
    faults
}

pub fn classify(ev: &SshServerEvidence) -> SshServerSummary {
    let mut summary = SshServerSummary {
        container: ev.container,
        loose_host_keys: ev.loose_host_keys.clone(),
        host_keys_checked: ev.host_keys_checked,
        ..SshServerSummary::default()
    };
    if ev.container {
        summary.detail =
            "Running in a container; the container image owns the SSH server configuration."
                .to_string();
        return summary;
    }
    let settings = match &ev.config {
        ConfigEvidence::Missing => {
            summary.state = SshServerState::NotInstalled;
            summary.detail =
                "No SSH server configuration was found, so this machine does not accept SSH logins."
                    .to_string();
            return summary;
        }
        ConfigEvidence::Unreadable => {
            summary.config_present = true;
            summary.detail =
                "The SSH server configuration exists but could not be read, so its settings cannot be verified."
                    .to_string();
            return summary;
        }
        ConfigEvidence::Present(settings) => settings,
    };
    summary.config_present = true;
    summary.ports = settings.ports.clone();
    summary.permit_root_login = settings.permit_root_login;
    summary.password_authentication = settings.password_authentication;
    summary.kbd_interactive_authentication = settings.kbd_interactive_authentication;
    summary.pubkey_authentication = settings.pubkey_authentication;
    summary.permit_empty_passwords = settings.permit_empty_passwords;
    summary.password_path_sufficient = settings.password_path_sufficient();
    summary.auth_methods_require_pubkey = settings.auth_methods_require_pubkey;
    summary.max_auth_tries = settings.max_auth_tries;
    summary.restrictions_present = settings.restrictions_present;
    summary.match_blocks_present = settings.match_blocks_present;
    summary.listening = !ev.listening_ports.is_empty();

    let faults = settings_faults(settings);
    let host_key_fault = !summary.loose_host_keys.is_empty();
    summary.state = if !summary.listening && !host_key_fault {
        SshServerState::Dormant
    } else if (summary.listening && !faults.is_empty()) || host_key_fault {
        SshServerState::Risky
    } else {
        SshServerState::Guarded
    };
    summary.detail = match summary.state {
        SshServerState::Dormant => format!(
            "An SSH server is configured for port {} but nothing listens there, so these settings guard nothing right now.",
            settings.ports[0]
        ),
        SshServerState::Guarded => {
            "The SSH server is listening and its settings refuse the risky paths: root cannot sign in with a password alone, empty passwords are refused, and the host keys are private.".to_string()
        }
        SshServerState::Risky => {
            let mut parts: Vec<&str> = Vec::new();
            if faults.contains(&"empty-passwords") {
                parts.push("empty passwords are permitted");
            }
            if faults.contains(&"root-password") {
                parts.push("root can sign in with a password");
            }
            if faults.contains(&"password-only") {
                parts.push("key sign-in is switched off, so passwords are the only door");
            }
            if host_key_fault {
                parts.push("a host key file is readable by other local accounts");
            }
            format!(
                "The SSH server {}: {}. The ssh-server check in `clinic check` scores this.",
                if summary.listening {
                    "is listening with risky settings"
                } else {
                    "is not listening, but its host keys are exposed"
                },
                parts.join("; ")
            )
        }
        _ => summary.detail.clone(),
    };
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str) -> Vec<String> {
        text.lines().map(|l| l.to_string()).collect()
    }

    #[test]
    fn defaults_match_openssh() {
        let s = parse_settings(&lines("# nothing set\n"));
        assert_eq!(s, SshSettings::default());
        assert!(s.password_path_sufficient());
    }

    #[test]
    fn first_value_wins_and_equals_separator_works() {
        let s = parse_settings(&lines(
            "PermitRootLogin yes\nPermitRootLogin no\nPasswordAuthentication=no\nPort 2222\nPort 22\n",
        ));
        assert_eq!(s.permit_root_login, RootLogin::Yes);
        assert!(!s.password_authentication);
        assert_eq!(s.ports, vec![2222, 22]);
    }

    #[test]
    fn match_section_ends_the_global_settings() {
        let s = parse_settings(&lines(
            "PermitRootLogin prohibit-password\nMatch User backup\n    PermitRootLogin yes\n",
        ));
        assert_eq!(s.permit_root_login, RootLogin::ProhibitPassword);
        assert!(s.match_blocks_present);
    }

    #[test]
    fn kbd_interactive_alias_counts_as_a_password_path() {
        let s = parse_settings(&lines(
            "PasswordAuthentication no\nChallengeResponseAuthentication yes\n",
        ));
        assert!(s.kbd_interactive_authentication);
        assert!(s.password_path_sufficient());
    }

    #[test]
    fn auth_methods_can_force_a_key() {
        let forced = parse_settings(&lines("AuthenticationMethods publickey,password\n"));
        assert!(forced.auth_methods_require_pubkey);
        assert!(!forced.password_path_sufficient());
        let either = parse_settings(&lines("AuthenticationMethods publickey password\n"));
        assert!(!either.auth_methods_require_pubkey);
        assert!(either.password_path_sufficient());
    }

    #[test]
    fn faults_need_a_password_path() {
        let root_key_only = parse_settings(&lines(
            "PermitRootLogin yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
        ));
        assert!(settings_faults(&root_key_only).is_empty());
        let root_password = parse_settings(&lines("PermitRootLogin yes\n"));
        assert_eq!(settings_faults(&root_password), vec!["root-password"]);
        let empty = parse_settings(&lines(
            "PermitEmptyPasswords yes\nPubkeyAuthentication no\n",
        ));
        assert_eq!(
            settings_faults(&empty),
            vec!["empty-passwords", "password-only"]
        );
    }

    #[test]
    fn glob_matching_covers_include_patterns() {
        assert!(glob_match("*.conf", "50-cloud.conf"));
        assert!(!glob_match("*.conf", "x.conf.bak"));
        assert!(glob_match("?0-*.conf", "50-a.conf"));
        assert!(!glob_match("*.conf", "notes.txt"));
    }

    #[test]
    fn listening_ports_come_from_the_socket_tables() {
        let dir = std::env::temp_dir().join(format!("clinic-ssh-test-{}", std::process::id()));
        let net = dir.join("net");
        std::fs::create_dir_all(&net).unwrap();
        std::fs::write(
            net.join("tcp"),
            "  sl  local_address rem_address   st\n   0: 00000000:0016 00000000:0000 0A\n   1: 0100007F:08AE 00000000:0000 0A\n",
        )
        .unwrap();
        let found = listening_on(&dir, &[22, 2222]);
        assert_eq!(found, vec![22, 2222]);
        std::fs::remove_dir_all(&dir).ok();
    }

    fn evidence(text: &str, listening: Vec<u16>) -> SshServerEvidence {
        SshServerEvidence {
            container: false,
            config: ConfigEvidence::Present(parse_settings(&lines(text))),
            listening_ports: listening,
            loose_host_keys: Vec::new(),
            host_keys_checked: 2,
        }
    }

    #[test]
    fn classify_states() {
        let guarded = classify(&evidence("PermitRootLogin prohibit-password\n", vec![22]));
        assert_eq!(guarded.state, SshServerState::Guarded);
        let risky = classify(&evidence("PermitRootLogin yes\n", vec![22]));
        assert_eq!(risky.state, SshServerState::Risky);
        assert!(risky.detail.contains("root can sign in with a password"));
        let dormant = classify(&evidence("PermitRootLogin yes\n", Vec::new()));
        assert_eq!(dormant.state, SshServerState::Dormant);
        let missing = classify(&SshServerEvidence::default());
        assert_eq!(missing.state, SshServerState::NotInstalled);
    }

    #[test]
    fn loose_host_keys_are_risky_even_when_dormant() {
        let mut ev = evidence("PermitRootLogin prohibit-password\n", Vec::new());
        ev.loose_host_keys = vec![LooseHostKey {
            path: "/etc/ssh/ssh_host_rsa_key".to_string(),
            mode: 0o644,
        }];
        let summary = classify(&ev);
        assert_eq!(summary.state, SshServerState::Risky);
        assert!(summary.detail.contains("host keys are exposed"));
    }
}
