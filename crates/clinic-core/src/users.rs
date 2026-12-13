//! `clinic users`: who can log in, explained in plain language.
//!
//! The checkup already judges the edges of account security: the
//! ssh-perms check grades SSH key permissions, and the ports
//! check names what is listening. This tool answers the wider
//! question that comes first: which accounts exist on this
//! machine, which of them can log in, who holds administrator
//! rights, and when each person last logged in. It reads the
//! local account files (/etc/passwd, /etc/group, /etc/shadow,
//! /etc/login.defs, the sudo rules) plus the login records
//! (`lastlog`, `who`, `lastb`), changes nothing, and makes no
//! network calls.
//!
//! Password hashes never enter the report. Each account carries
//! only a status (set, locked, empty, or unknown), read from the
//! shadow file when it is readable and from the passwd field
//! otherwise. An empty password is the one status that needs no
//! hash to judge: it means the login prompt asks for nothing.
//!
//! Administrator rights are read from the sudo rules when they
//! are readable, so a group only counts when a rule grants it.
//! When the rules cannot be read (they need administrator
//! access), rights fall back to the standard administrator
//! groups (sudo, wheel, admin) and the report says so.
//!
//! The report also groups the provable faults in the
//! account files (empty passwords on accounts that can
//! log in, extra root-power accounts, shared user ids,
//! missing login shells and home folders, a machine no
//! account can administer). The accounts check scores
//! those faults, so a machine with a passwordless account
//! no longer scores clean while this tool explains why.
//! Deliberate states (passwordless sudo on a cloud image,
//! container-runtime group membership, a root password
//! login) are explained here and stay unscored.
//!
//! The report also carries visudo's verdict on the sudo
//! rules themselves (the sudo_config summary), whether
//! the PAM sign-in stacks name pieces that exist (the
//! pam_config summary), and whether the system account
//! rules create the accounts they promise (the sysusers
//! summary), and whether the account lookup sources and
//! new-account defaults still match this machine (the
//! login_config summary): rights read
//! from rules sudo refuses to parse are rights nobody can
//! use, so a broken configuration is named here and scored
//! by the matching check.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::login_config::{LoginConfigState, LoginConfigSummary};
use crate::pam_config::{PamConfigState, PamConfigSummary};
use crate::sudo_config::{SudoConfigState, SudoConfigSummary};
use crate::sys;
use crate::sysusers::{SysusersState, SysusersSummary};
use crate::vitals::{Note, NoteLevel};

/// Personal accounts kept in the report at most. A shared
/// server can carry more; the rest are counted as hidden.
const MAX_USERS: usize = 500;
/// System accounts with login shells named in the report.
const MAX_SYSTEM_SHELLS: usize = 100;
/// Failed login records read from `lastb`.
const FAILED_SAMPLE_LIMIT: usize = 200;
/// Failed logins at or above this count are worth a look.
const FAILED_LOOK_COUNT: usize = 50;
/// Groups distros use for administrator rights.
const ADMIN_GROUPS: [&str; 3] = ["sudo", "wheel", "admin"];
/// Groups whose members can take over the machine through a
/// container runtime, without sudo.
const ROOT_EQUIVALENT_GROUPS: [&str; 3] = ["docker", "lxd", "incus-admin"];
/// Shells that refuse an interactive login by design.
const BLOCKED_SHELLS: [&str; 6] = ["nologin", "false", "true", "sync", "halt", "shutdown"];
/// Account file read caps, so a crafted file cannot make the
/// report allocate without bound.
const ACCOUNT_FILE_CAP: u64 = 8 * 1024 * 1024;
const SMALL_FILE_CAP: u64 = 1024 * 1024;

/// Whether an account has a password, in the only terms the
/// report ever uses. Hashes are never read into the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PasswordStatus {
    /// A password is set.
    Set,
    /// Password login is locked off (keys may still work).
    Locked,
    /// No password at all: the login prompt asks for nothing.
    Empty,
    /// The status could not be read (the shadow file needs
    /// administrator access).
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserEntry {
    pub name: String,
    pub uid: u32,
    /// Name of the account's primary group. Null when the
    /// group list could not be read or names no such group.
    pub primary_group: Option<String>,
    /// Full name from the account record, when one is set.
    pub full_name: Option<String>,
    /// Login shell from the account record. An empty field
    /// means /bin/sh, and is reported that way.
    pub shell: String,
    /// True when the shell exists and allows an interactive
    /// login (not nologin, false, and friends).
    pub can_log_in: bool,
    pub password_status: PasswordStatus,
    /// When the password was last changed. Null when the
    /// shadow file could not be read, carries no date, or
    /// forces a change at the next login.
    pub password_last_change_unix: Option<u64>,
    /// True when the password has expired (or must be changed
    /// at the next login) per the shadow aging fields.
    pub password_expired: bool,
    /// When the account itself expires. Null when it never
    /// expires or the shadow file could not be read.
    pub account_expires_unix: Option<u64>,
    /// True when the account can run any command as root:
    /// root itself, a sudo rule granting everything, or (when
    /// the sudo rules cannot be read) membership in an
    /// administrator group.
    pub is_administrator: bool,
    /// How administrator rights arrive: "root account",
    /// "sudoers", "sudoers group rule", or an administrator
    /// group name such as "sudo group". Empty when the
    /// account is not an administrator.
    pub admin_via: Vec<String>,
    /// True when sudo lets this account run at least one
    /// command without a password (a NOPASSWD rule). Null
    /// when the sudo rules could not be read, and for root,
    /// where a sudo password does not apply.
    pub passwordless_sudo: Option<bool>,
    /// True when sudo lets this account run any command as
    /// root without a password. Null like
    /// `passwordless_sudo`.
    pub passwordless_root: Option<bool>,
    /// True when sudo grants this account specific commands
    /// only, without full administrator rights.
    pub limited_sudo: bool,
    /// Most recent recorded login. Null when the account has
    /// never logged in or the record could not be read.
    pub last_login_unix: Option<u64>,
    /// Host or terminal the last login came from, when the
    /// record carries one.
    pub last_login_from: Option<String>,
    pub logged_in_now: bool,
    /// Login sessions open right now.
    pub sessions_now: usize,
    pub home: String,
    pub home_exists: bool,
    /// True when the home folder belongs to this account.
    /// Null when the folder does not exist.
    pub home_owned_by_user: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemShellEntry {
    pub name: String,
    pub uid: u32,
    pub shell: String,
    pub password_status: PasswordStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootEquivalentMember {
    pub user: String,
    pub group: String,
}

/// A provable fault in the local account files. Faults are
/// the states the evidence proves wrong (an empty password
/// on an account that can log in, a second root-power
/// account, a login shell that does not exist), as opposed
/// to deliberate states the report only explains, such as
/// passwordless sudo on a cloud image or membership in a
/// container-runtime group. The accounts check scores
/// faults; deliberate states stay unscored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccountFaultKind {
    /// An account that can log in has an empty password.
    EmptyPasswordLogin,
    /// An account has an empty password, but its shell
    /// refuses login or the account has expired.
    EmptyPasswordNoLogin,
    /// An account other than root holds user id 0.
    ExtraRoot,
    /// Two account names share one user id.
    DuplicateUid,
    /// One account name appears more than once.
    DuplicateName,
    /// The recorded login shell does not exist or is not
    /// executable, so no login session can start.
    MissingShell,
    /// A system account has a login shell and a password
    /// set, so it can log in like a person.
    SystemLoginPassword,
    /// An account with a login shell has no home folder
    /// at the recorded path.
    MissingHome,
    /// The home folder of an account with a login shell
    /// belongs to a different user.
    HomeWrongOwner,
    /// No account can administer the machine: the root
    /// account is missing, or its password is locked and
    /// no personal account holds administrator rights.
    NoAdministrator,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountFault {
    pub kind: AccountFaultKind,
    /// Accounts involved, by name, at most 10. Empty for
    /// the no-administrator fault, which is about the
    /// machine as a whole.
    pub accounts: Vec<String>,
    /// Plain-language statement of what is wrong.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailedLogins {
    /// Failed attempts in the records read.
    pub sampled: usize,
    /// How many recent records the report reads at most.
    pub sample_limit: usize,
    /// Account the most failures aimed at. Null when no
    /// failures are recorded.
    pub top_user: Option<String>,
    pub top_user_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsersReport {
    /// JSON schema version for scripts and CI. Bumped only when a
    /// change breaks existing consumers; see docs/JSON.md.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub generated_at: String,
    /// One-line summary: "All quiet", "Worth a look", or
    /// "No account data".
    pub verdict: String,
    pub notes: Vec<Note>,
    /// First user id counted as a personal account, from
    /// /etc/login.defs (1000 when unreadable).
    pub uid_min: u32,
    /// Last user id counted as a personal account, from
    /// /etc/login.defs (60000 when unreadable).
    pub uid_max: u32,
    pub accounts_total: usize,
    /// Accounts in the personal id range.
    pub human_accounts: usize,
    /// Service accounts outside the personal range, root
    /// aside (including nobody).
    pub system_accounts: usize,
    /// Accounts with user id 0. Normally 1; more means
    /// another name holds full root power.
    pub root_accounts: usize,
    /// Root and personal accounts, by user id then name.
    pub users: Vec<UserEntry>,
    /// Personal accounts beyond the cap.
    pub hidden_users: usize,
    /// System accounts whose shell allows a login, by name.
    pub system_login_shells: Vec<SystemShellEntry>,
    pub hidden_system_login_shells: usize,
    /// User id 0 accounts not named root, by name.
    pub extra_root_accounts: Vec<String>,
    /// Accounts with an empty password, by name.
    pub empty_password_accounts: Vec<String>,
    /// Provable faults in the local account files, in a
    /// fixed kind order. The accounts check scores these;
    /// empty when the account files hold no fault the
    /// evidence can prove. Older reports without the
    /// field load with an empty list.
    #[serde(default)]
    pub faults: Vec<AccountFault>,
    /// Members of groups that can take over the machine
    /// through a container runtime (docker, lxd,
    /// incus-admin), by group then user.
    pub root_equivalent_group_members: Vec<RootEquivalentMember>,
    /// Failed login pressure from the recent records. Null
    /// when the records could not be read.
    pub failed_logins: Option<FailedLogins>,
    pub shadow_readable: bool,
    pub sudoers_readable: bool,
    /// visudo's verdict on the sudo rules: whether sudo
    /// accepts its own configuration. The sudo-config
    /// check scores it. Older reports without the field
    /// load with the unknown default.
    #[serde(default)]
    pub sudo_config: SudoConfigSummary,
    /// Whether the PAM sign-in stacks name modules and
    /// included files that exist. The pam-config check
    /// scores it. Older reports without the field load
    /// with the unknown default.
    #[serde(default)]
    pub pam_config: PamConfigSummary,
    /// Whether the system account rules name types,
    /// accounts, ids, and shells systemd can apply.
    /// The sysusers check scores it. Older reports
    /// without the field load with the unknown
    /// default.
    #[serde(default)]
    pub sysusers: SysusersSummary,
    /// Whether the account lookup sources name modules
    /// that exist and the new-account defaults are
    /// values their readers can apply. The login-config
    /// check scores it. Older reports without the field
    /// load with the unknown default.
    #[serde(default)]
    pub login_config: LoginConfigSummary,
    /// Parts that could not be read on this system, with the
    /// reason.
    pub unavailable: Vec<String>,
}

fn default_schema_version() -> u32 {
    1
}

/// Raw account-file and command output. Tests pass fixture
/// text so the report is deterministic on any machine.
#[derive(Default)]
pub struct UsersInput<'a> {
    pub passwd: Option<&'a str>,
    pub group: Option<&'a str>,
    pub shadow: Option<&'a str>,
    pub login_defs: Option<&'a str>,
    pub sudoers: Option<&'a str>,
    /// True when /etc/sudoers exists, readable or not.
    pub sudoers_present: bool,
    /// Readable /etc/sudoers.d files: name and text.
    pub sudoers_d: &'a [(&'a str, &'a str)],
    /// sudoers.d files that exist but could not be read.
    pub sudoers_d_unreadable: usize,
    pub lastlog: Option<&'a str>,
    pub who: Option<&'a str>,
    pub lastb: Option<&'a str>,
    /// True when lastb failed on file permissions.
    pub lastb_permission_denied: bool,
    pub nsswitch: Option<&'a str>,
    pub now_unix: u64,
}

/// A home folder probe: (exists, owned by the account).
/// Ownership is None when the folder does not exist.
pub type HomeProbe<'a> = &'a dyn Fn(&str, u32) -> (bool, Option<bool>);

/// Filesystem probes the report needs, injected so tests can
/// fixture them: whether a shell program exists and runs,
/// and a home folder's existence and ownership.
pub struct UserProbes<'a> {
    pub shell_exists: &'a dyn Fn(&str) -> bool,
    pub home_state: HomeProbe<'a>,
}

/// Collect a users report for the real system.
pub fn collect_users() -> UsersReport {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let passwd = sys::read_capped(std::path::Path::new("/etc/passwd"), ACCOUNT_FILE_CAP);
    let group = sys::read_capped(std::path::Path::new("/etc/group"), ACCOUNT_FILE_CAP);
    let shadow = sys::read_capped(std::path::Path::new("/etc/shadow"), ACCOUNT_FILE_CAP);
    let login_defs = sys::read_capped(std::path::Path::new("/etc/login.defs"), SMALL_FILE_CAP);
    let sudoers_path = std::path::Path::new("/etc/sudoers");
    let sudoers_present = sudoers_path.exists();
    let sudoers = sys::read_capped(sudoers_path, ACCOUNT_FILE_CAP);

    // sudo itself ignores files with a dot in the name or a
    // trailing tilde; the report reads the same set.
    let mut sudoers_d: Vec<(String, String)> = Vec::new();
    let mut sudoers_d_unreadable = 0usize;
    if let Ok(entries) = std::fs::read_dir("/etc/sudoers.d") {
        let mut paths: Vec<std::path::PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| !n.contains('.') && !n.ends_with('~'))
                    .unwrap_or(false)
            })
            .collect();
        paths.sort();
        for path in paths {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            match sys::read_capped(&path, SMALL_FILE_CAP) {
                Some(text) => sudoers_d.push((name, text)),
                None => sudoers_d_unreadable += 1,
            }
        }
    }
    let sudoers_d_refs: Vec<(&str, &str)> = sudoers_d
        .iter()
        .map(|(n, t)| (n.as_str(), t.as_str()))
        .collect();

    let lastlog = run_ok("lastlog", &[]);
    let who = run_ok("who", &[]);
    let (lastb, lastb_permission_denied) =
        match sys::run_capture("lastb", &["-n", &FAILED_SAMPLE_LIMIT.to_string()]) {
            Some(out) if out.success => (Some(out.stdout), false),
            Some(out) => (None, out.stderr.contains("Permission denied")),
            None => (None, false),
        };
    let nsswitch = sys::read_capped(std::path::Path::new("/etc/nsswitch.conf"), SMALL_FILE_CAP);

    let shell_exists = |shell: &str| -> bool {
        std::fs::metadata(shell)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    };
    let home_state = |home: &str, uid: u32| -> (bool, Option<bool>) {
        match std::fs::metadata(home) {
            Ok(m) => (true, Some(m.uid() == uid)),
            Err(_) => (false, None),
        }
    };
    let probes = UserProbes {
        shell_exists: &shell_exists,
        home_state: &home_state,
    };

    let mut report = collect_from(
        UsersInput {
            passwd: passwd.as_deref(),
            group: group.as_deref(),
            shadow: shadow.as_deref(),
            login_defs: login_defs.as_deref(),
            sudoers: sudoers.as_deref(),
            sudoers_present,
            sudoers_d: &sudoers_d_refs,
            sudoers_d_unreadable,
            lastlog: lastlog.as_deref(),
            who: who.as_deref(),
            lastb: lastb.as_deref(),
            lastb_permission_denied,
            nsswitch: nsswitch.as_deref(),
            now_unix: sys::now_unix(),
        },
        &probes,
    );

    // visudo's verdict rides along: administrator rights
    // read from rules sudo refuses to parse cannot be used,
    // so a broken configuration leads the read.
    report.sudo_config = crate::sudo_config::collect_sudo_config();
    if report.sudo_config.state == SudoConfigState::Broken {
        report.notes.insert(
            0,
            Note {
                level: NoteLevel::Look,
                text: format!(
                    "sudo refuses its own rules: {} The administrator rights below are what the rules mean to grant, but nobody can use them until the rules are repaired.",
                    report.sudo_config.detail
                ),
            },
        );
        if report.verdict != "No account data" {
            report.verdict = "Worth a look".to_string();
        }
    }

    // The PAM verdict rides along the same way: a
    // sign-in stack naming a missing module fails
    // sign-in even for accounts in perfect order, so a
    // broken configuration leads the read.
    report.pam_config = crate::pam_config::collect_pam_config();
    if report.pam_config.state == PamConfigState::Broken {
        report.notes.insert(
            0,
            Note {
                level: NoteLevel::Look,
                text: format!(
                    "Sign-in rules (PAM) name pieces that do not exist: {} The accounts below may be in perfect order, but sign-in steps that hit the missing pieces fail until the rules are repaired.",
                    report.pam_config.detail
                ),
            },
        );
        if report.verdict != "No account data" {
            report.verdict = "Worth a look".to_string();
        }
    }

    // The sysusers verdict rides along the same way:
    // the system accounts below come from these
    // rules, so a rule systemd skips means an
    // account a service needs is never created.
    report.sysusers = crate::sysusers::collect_sysusers();
    if report.sysusers.state == SysusersState::Broken {
        report.notes.insert(
            0,
            Note {
                level: NoteLevel::Look,
                text: format!(
                    "System account rules (sysusers) do not create what they promise: {} The accounts below may look complete, but accounts these rules should create at boot are not created as written until the rules are repaired.",
                    report.sysusers.detail
                ),
            },
        );
        if report.verdict != "No account data" {
            report.verdict = "Worth a look".to_string();
        }
    }

    // The login-config verdict rides along the same
    // way: these settings decide whether the accounts
    // below can be found at all, and what defaults a
    // new account would get.
    report.login_config = crate::login_config::collect_login_config();
    if report.login_config.state == LoginConfigState::Broken {
        report.notes.insert(
            0,
            Note {
                level: NoteLevel::Look,
                text: format!(
                    "Account settings do not work as written: {} The accounts below are what the local files say, but lookups and new accounts follow the sources and defaults above until they are repaired.",
                    report.login_config.detail
                ),
            },
        );
        if report.verdict != "No account data" {
            report.verdict = "Worth a look".to_string();
        }
    }
    report
}

fn run_ok(program: &str, args: &[&str]) -> Option<String> {
    match sys::run_capture(program, args) {
        Some(out) if out.success => Some(out.stdout),
        _ => None,
    }
}

/// One account record from /etc/passwd.
#[derive(Debug, Clone)]
struct RawAccount {
    name: String,
    password_field: String,
    uid: u32,
    gid: u32,
    gecos: String,
    home: String,
    shell: String,
}

fn parse_passwd(text: &str) -> Vec<RawAccount> {
    let mut accounts = Vec::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() != 7 || fields[0].is_empty() {
            continue;
        }
        let (Ok(uid), Ok(gid)) = (fields[2].parse::<u32>(), fields[3].parse::<u32>()) else {
            continue;
        };
        accounts.push(RawAccount {
            name: fields[0].to_string(),
            password_field: fields[1].to_string(),
            uid,
            gid,
            gecos: fields[4].to_string(),
            home: fields[5].to_string(),
            shell: fields[6].to_string(),
        });
    }
    accounts
}

#[derive(Debug, Clone)]
struct RawGroup {
    name: String,
    gid: u32,
    members: Vec<String>,
}

fn parse_group(text: &str) -> Vec<RawGroup> {
    let mut groups = Vec::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() != 4 || fields[0].is_empty() {
            continue;
        }
        let Ok(gid) = fields[2].parse::<u32>() else {
            continue;
        };
        let members = fields[3]
            .split(',')
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty())
            .collect();
        groups.push(RawGroup {
            name: fields[0].to_string(),
            gid,
            members,
        });
    }
    groups
}

/// The shadow fields the report uses. The password field is
/// classified on the spot and never stored beyond this parse.
#[derive(Debug, Clone)]
struct ShadowEntry {
    password_field: String,
    last_change_days: Option<u64>,
    max_days: Option<u64>,
    expire_days: Option<u64>,
}

fn parse_shadow(text: &str) -> HashMap<String, ShadowEntry> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 2 || fields[0].is_empty() {
            continue;
        }
        let days = |idx: usize| -> Option<u64> {
            fields.get(idx).and_then(|f| f.trim().parse::<u64>().ok())
        };
        map.insert(
            fields[0].to_string(),
            ShadowEntry {
                password_field: fields[1].to_string(),
                last_change_days: days(2),
                max_days: days(4),
                expire_days: days(7),
            },
        );
    }
    map
}

/// Classify a password field without ever looking past its
/// first characters: empty means no password, a leading `!`
/// or `*` means locked, anything else is a set password.
/// The passwd field `x` defers to the shadow file.
fn classify_password(shadow_field: Option<&str>, passwd_field: &str) -> PasswordStatus {
    let classify = |field: &str| -> PasswordStatus {
        if field.is_empty() {
            PasswordStatus::Empty
        } else if field == "x" {
            PasswordStatus::Unknown
        } else if field.starts_with('!') || field.starts_with('*') {
            PasswordStatus::Locked
        } else {
            PasswordStatus::Set
        }
    };
    match shadow_field {
        Some(field) => classify(field),
        None => classify(passwd_field),
    }
}

fn parse_login_defs(text: Option<&str>) -> (u32, u32) {
    let (mut uid_min, mut uid_max) = (1000u32, 60000u32);
    if let Some(text) = text {
        for line in text.lines() {
            let body = line.split('#').next().unwrap_or_default();
            let mut parts = body.split_whitespace();
            let (Some(key), Some(value)) = (parts.next(), parts.next()) else {
                continue;
            };
            match key {
                "UID_MIN" => {
                    if let Ok(v) = value.parse::<u32>() {
                        uid_min = v;
                    }
                }
                "UID_MAX" => {
                    if let Ok(v) = value.parse::<u32>() {
                        uid_max = v;
                    }
                }
                _ => {}
            }
        }
    }
    if uid_max < uid_min {
        (1000, 60000)
    } else {
        (uid_min, uid_max)
    }
}

/// One set of sudo grant subjects: user names, group names,
/// user ids (#uid), and group ids (%#gid).
#[derive(Debug, Default)]
struct GrantSet {
    users: HashSet<String>,
    groups: HashSet<String>,
    uids: HashSet<u32>,
    gids: HashSet<u32>,
}

impl GrantSet {
    fn applies(
        &self,
        name: &str,
        uid: u32,
        group_names: &HashSet<String>,
        gids: &HashSet<u32>,
    ) -> bool {
        self.users.contains(name)
            || self.uids.contains(&uid)
            || group_names.iter().any(|g| self.groups.contains(g))
            || gids.iter().any(|g| self.gids.contains(g))
    }

    fn applies_direct(&self, name: &str, uid: u32) -> bool {
        self.users.contains(name) || self.uids.contains(&uid)
    }
}

/// What the sudo rules grant, split by strength. Only rules
/// the parser can read plainly land here; alias-based rules
/// set `uses_aliases` and stay unresolved, which the report
/// names as a gap instead of guessing.
#[derive(Debug, Default)]
struct SudoGrants {
    any: GrantSet,
    full: GrantSet,
    passwordless_any: GrantSet,
    passwordless_full: GrantSet,
    uses_aliases: bool,
}

fn parse_sudoers(texts: &[&str]) -> SudoGrants {
    let mut grants = SudoGrants::default();
    for text in texts {
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            // Include directives start with # or @ in old and
            // new spellings; the included files are read
            // separately, so the directive itself grants
            // nothing here.
            if line.starts_with("#include")
                || line.starts_with("#includedir")
                || line.starts_with("@include")
                || line.starts_with("@includedir")
            {
                continue;
            }
            // A # followed by a digit is a user-id subject,
            // not a comment.
            let is_comment =
                line.starts_with('#') && !line[1..].starts_with(|c: char| c.is_ascii_digit());
            if is_comment || line.starts_with("Defaults") {
                continue;
            }
            if line.starts_with("User_Alias")
                || line.starts_with("Runas_Alias")
                || line.starts_with("Host_Alias")
                || line.starts_with("Cmnd_Alias")
            {
                grants.uses_aliases = true;
                continue;
            }
            let Some(eq) = line.find('=') else {
                continue;
            };
            let (left, right) = (&line[..eq], &line[eq + 1..]);
            let subjects = sudo_subjects(left, &mut grants.uses_aliases);
            if subjects.is_empty() {
                continue;
            }
            // The right side holds comma-separated command
            // specs. Runas lists in parentheses are stripped
            // first so their ALL is never read as a command
            // grant; each spec then judges itself, so a
            // PASSWD spec after a NOPASSWD spec keeps its own
            // password requirement.
            let stripped = strip_parenthesized(right);
            for spec in stripped.split(',') {
                let tokens: Vec<&str> = spec
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .filter(|t| !t.is_empty())
                    .collect();
                if tokens.is_empty() {
                    continue;
                }
                let full = tokens.contains(&"ALL");
                let passwordless = tokens.contains(&"NOPASSWD");
                for subject in &subjects {
                    add_grant(&mut grants.any, subject);
                    if full {
                        add_grant(&mut grants.full, subject);
                    }
                    if passwordless {
                        add_grant(&mut grants.passwordless_any, subject);
                        if full {
                            add_grant(&mut grants.passwordless_full, subject);
                        }
                    }
                }
            }
        }
    }
    grants
}

enum Subject {
    User(String),
    Group(String),
    Uid(u32),
    Gid(u32),
}

fn add_grant(set: &mut GrantSet, subject: &Subject) {
    match subject {
        Subject::User(name) => {
            set.users.insert(name.clone());
        }
        Subject::Group(name) => {
            set.groups.insert(name.clone());
        }
        Subject::Uid(uid) => {
            set.uids.insert(*uid);
        }
        Subject::Gid(gid) => {
            set.gids.insert(*gid);
        }
    }
}

/// The subjects of a sudo rule: the user list before the host
/// list. Host tokens (ALL, hostnames, addresses, +netgroups)
/// are dropped; alias names mark the rule unresolved.
fn sudo_subjects(left: &str, uses_aliases: &mut bool) -> Vec<Subject> {
    let mut subjects = Vec::new();
    for (idx, segment) in left.split(',').enumerate() {
        let words: Vec<&str> = segment.split_whitespace().collect();
        if words.is_empty() {
            continue;
        }
        // The first word of a segment is a subject; later
        // words in the segment belong to the host list. A
        // lone later segment that reads as a host (ALL, an
        // address, a netgroup) is a host, not a subject.
        let word = words[0];
        if idx > 0 && words.len() == 1 && is_host_token(word) {
            continue;
        }
        if let Some(group) = word.strip_prefix('%') {
            if let Some(gid) = group.strip_prefix('#').and_then(|g| g.parse::<u32>().ok()) {
                subjects.push(Subject::Gid(gid));
            } else if !group.is_empty() {
                subjects.push(Subject::Group(group.to_string()));
            }
        } else if let Some(uid) = word.strip_prefix('#').and_then(|u| u.parse::<u32>().ok()) {
            subjects.push(Subject::Uid(uid));
        } else if is_alias_name(word) {
            *uses_aliases = true;
        } else {
            subjects.push(Subject::User(word.to_string()));
        }
    }
    subjects
}

fn is_host_token(word: &str) -> bool {
    word == "ALL" || word.starts_with('+') || word.contains('.') || word.contains('/')
}

/// Sudo aliases are uppercase names with digits and
/// underscores; account names are not.
fn is_alias_name(word: &str) -> bool {
    word.len() >= 2
        && word
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && word.chars().any(|c| c.is_ascii_uppercase())
}

fn strip_parenthesized(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut depth = 0usize;
    for c in text.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

enum LastLoginState {
    Never,
    Seen {
        unix: Option<u64>,
        from: Option<String>,
    },
}

fn parse_lastlog(text: &str) -> HashMap<String, LastLoginState> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() || tokens[0] == "Username" {
            continue;
        }
        let name = tokens[0].to_string();
        if line.contains("**Never logged in**") {
            map.insert(name, LastLoginState::Never);
            continue;
        }
        // The date closes the line: weekday, month, day,
        // time, timezone, year. Port and From sit between
        // the name and the date, either or both possibly
        // absent, so the date is parsed from the right.
        let (unix, date_start) = if tokens.len() >= 7 {
            match parse_lastlog_date(&tokens[tokens.len() - 6..]) {
                Some(u) => (Some(u), tokens.len() - 6),
                None if tokens.len() >= 6 => {
                    match parse_lastlog_date(&tokens[tokens.len() - 5..]) {
                        Some(u) => (Some(u), tokens.len() - 5),
                        None => (None, tokens.len()),
                    }
                }
                None => (None, tokens.len()),
            }
        } else if tokens.len() == 6 {
            match parse_lastlog_date(&tokens[1..]) {
                Some(u) => (Some(u), 1),
                None => (None, tokens.len()),
            }
        } else {
            (None, tokens.len())
        };
        // The source is only named when the date parsed, so
        // a malformed line cannot invent one.
        let from = if unix.is_some() && date_start > 1 {
            Some(cap_display(tokens[date_start - 1], 64))
        } else {
            None
        };
        map.insert(name, LastLoginState::Seen { unix, from });
    }
    map
}

fn parse_lastlog_date(tokens: &[&str]) -> Option<u64> {
    let month = |name: &str| -> Option<u32> {
        match name {
            "Jan" => Some(1),
            "Feb" => Some(2),
            "Mar" => Some(3),
            "Apr" => Some(4),
            "May" => Some(5),
            "Jun" => Some(6),
            "Jul" => Some(7),
            "Aug" => Some(8),
            "Sep" => Some(9),
            "Oct" => Some(10),
            "Nov" => Some(11),
            "Dec" => Some(12),
            _ => None,
        }
    };
    let time = |text: &str| -> Option<(u32, u32, u32)> {
        let mut parts = text.split(':');
        let hh = parts.next()?.parse().ok()?;
        let mm = parts.next()?.parse().ok()?;
        let ss = parts.next()?.parse().ok()?;
        Some((hh, mm, ss))
    };
    let offset = |text: &str| -> Option<i64> {
        let (sign, digits) = match text.strip_prefix('+') {
            Some(d) => (1i64, d),
            None => (-1i64, text.strip_prefix('-')?),
        };
        if digits.len() != 4 {
            return None;
        }
        let hh: i64 = digits[..2].parse().ok()?;
        let mm: i64 = digits[2..].parse().ok()?;
        Some(sign * (hh * 3600 + mm * 60))
    };
    let (mon, day, time_text, off, year) = match tokens.len() {
        6 => (
            month(tokens[1])?,
            tokens[2].parse::<u32>().ok()?,
            tokens[3],
            offset(tokens[4])?,
            tokens[5].parse::<i64>().ok()?,
        ),
        5 => (
            month(tokens[1])?,
            tokens[2].parse::<u32>().ok()?,
            tokens[3],
            0,
            tokens[4].parse::<i64>().ok()?,
        ),
        _ => return None,
    };
    if !(1970..=2100).contains(&year) {
        return None;
    }
    let (hh, mm, ss) = time(time_text)?;
    let utc = sys::unix_from_civil(year, mon, day, hh, mm, ss)? as i64;
    u64::try_from(utc - off).ok()
}

fn parse_who(text: &str) -> HashMap<String, usize> {
    let mut sessions: HashMap<String, usize> = HashMap::new();
    for line in text.lines() {
        if let Some(user) = line.split_whitespace().next() {
            *sessions.entry(user.to_string()).or_insert(0) += 1;
        }
    }
    sessions
}

fn parse_lastb(text: &str) -> FailedLogins {
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut sampled = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("btmp begins") {
            continue;
        }
        if let Some(user) = line.split_whitespace().next() {
            sampled += 1;
            *counts.entry(cap_display(user, 64)).or_insert(0) += 1;
        }
    }
    // Most failures first; ties go to the earlier name so
    // the answer is stable.
    let mut ranked: Vec<(String, usize)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let (top_user, top_user_count) = match ranked.first() {
        Some((name, count)) => (Some(name.clone()), *count),
        None => (None, 0),
    };
    FailedLogins {
        sampled,
        sample_limit: FAILED_SAMPLE_LIMIT,
        top_user,
        top_user_count,
    }
}

/// True when the passwd database also answers from a
/// directory service, whose accounts the local files miss.
fn nsswitch_directory_backed(text: Option<&str>) -> bool {
    let Some(text) = text else {
        return false;
    };
    for line in text.lines() {
        let body = line.split('#').next().unwrap_or_default().trim();
        let Some(rest) = body.strip_prefix("passwd:") else {
            continue;
        };
        return rest
            .split_whitespace()
            .any(|t| t == "sss" || t == "ldap" || t == "winbind");
    }
    false
}

fn cap_display(text: &str, cap: usize) -> String {
    sys::sanitize_display(text)
        .trim()
        .chars()
        .take(cap)
        .collect()
}

fn full_name_of(gecos: &str) -> Option<String> {
    let first = gecos.split(',').next().unwrap_or_default();
    let name = cap_display(first, 64);
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn effective_shell(shell_field: &str) -> String {
    if shell_field.is_empty() {
        "/bin/sh".to_string()
    } else {
        shell_field.to_string()
    }
}

fn shell_allows_login(shell: &str, probes: &UserProbes) -> bool {
    let base = shell.rsplit('/').next().unwrap_or_default();
    !BLOCKED_SHELLS.contains(&base) && (probes.shell_exists)(shell)
}

/// Fault evidence gathered during collection, before the
/// faults are grouped and worded.
struct FaultEvidence<'a> {
    accounts_read: bool,
    extra_roots: &'a [String],
    empty_login: &'a [String],
    empty_nologin: &'a [String],
    duplicate_uid_groups: &'a [(u32, Vec<String>)],
    duplicate_names: &'a [String],
    missing_shell: &'a [String],
    system_login_password: &'a [String],
    missing_home: &'a [String],
    wrong_owner: &'a [String],
    human_accounts: usize,
    any_human_admin: bool,
    root_accounts: usize,
    /// Some user id 0 account can log in with a set
    /// password, so an administrator path exists even
    /// without sudo rights.
    root_password_login: bool,
    shadow_readable: bool,
}

/// Group fault evidence into faults in a fixed kind
/// order. Only states the evidence proves become faults:
/// the no-administrator fault needs the shadow file
/// readable before a locked root password can be
/// claimed, and an unreadable account list proves
/// nothing at all.
fn build_faults(ev: FaultEvidence) -> Vec<AccountFault> {
    if !ev.accounts_read {
        return Vec::new();
    }
    let mut faults: Vec<AccountFault> = Vec::new();
    fn push(
        faults: &mut Vec<AccountFault>,
        kind: AccountFaultKind,
        names: &[String],
        detail: String,
    ) {
        if names.is_empty() {
            return;
        }
        let mut accounts: Vec<String> = names.to_vec();
        accounts.sort();
        accounts.dedup();
        accounts.truncate(10);
        faults.push(AccountFault {
            kind,
            accounts,
            detail,
        });
    }

    push(
        &mut faults,
        AccountFaultKind::ExtraRoot,
        ev.extra_roots,
        format!(
            "{} {} user id 0 under another name, which is the same full power as root.",
            name_list(ev.extra_roots, ev.extra_roots.len(), 4),
            plural(ev.extra_roots.len(), "has", "have")
        ),
    );
    push(
        &mut faults,
        AccountFaultKind::EmptyPasswordLogin,
        ev.empty_login,
        format!(
            "{} {} an empty password and a shell that allows login, so anyone at the login prompt can sign in without one.",
            name_list(ev.empty_login, ev.empty_login.len(), 4),
            plural(ev.empty_login.len(), "has", "have")
        ),
    );
    push(
        &mut faults,
        AccountFaultKind::EmptyPasswordNoLogin,
        ev.empty_nologin,
        format!(
            "{} {} an empty password. The shell refuses login or the account has expired, so the login prompt cannot use it today; setting or locking the password removes the doubt.",
            name_list(ev.empty_nologin, ev.empty_nologin.len(), 4),
            plural(ev.empty_nologin.len(), "has", "have")
        ),
    );
    if ev.root_accounts == 0 {
        faults.push(AccountFault {
            kind: AccountFaultKind::NoAdministrator,
            accounts: Vec::new(),
            detail: "The account list holds no root account (user id 0). Tools that look up the root account fail, and a root login session cannot start.".to_string(),
        });
    } else if ev.human_accounts > 0
        && !ev.any_human_admin
        && !ev.root_password_login
        && ev.shadow_readable
    {
        faults.push(AccountFault {
            kind: AccountFaultKind::NoAdministrator,
            accounts: Vec::new(),
            detail: "No account can administer this machine: the root password is locked and no personal account holds administrator rights.".to_string(),
        });
    }
    if !ev.duplicate_uid_groups.is_empty() {
        let groups: Vec<String> = ev
            .duplicate_uid_groups
            .iter()
            .map(|(uid, names)| format!("user id {} is shared by {}", uid, names.join(", ")))
            .collect();
        let accounts: Vec<String> = ev
            .duplicate_uid_groups
            .iter()
            .flat_map(|(_, names)| names.iter().cloned())
            .collect();
        push(
            &mut faults,
            AccountFaultKind::DuplicateUid,
            &accounts,
            format!(
                "{}. Files belong to the user id, so each name owns the other name's files.",
                groups.join("; ")
            ),
        );
    }
    push(
        &mut faults,
        AccountFaultKind::DuplicateName,
        ev.duplicate_names,
        format!(
            "{} {} more than once in the account list; account lookups only ever see the first record, so the later record is dead weight that confuses every tool reading the list.",
            name_list(ev.duplicate_names, ev.duplicate_names.len(), 4),
            plural(ev.duplicate_names.len(), "appears", "appear")
        ),
    );
    push(
        &mut faults,
        AccountFaultKind::MissingShell,
        ev.missing_shell,
        format!(
            "The login shell recorded for {} does not exist or is not executable, so a login session cannot start. The usual cause is a shell package that was removed after the account was set to use it.",
            name_list(ev.missing_shell, ev.missing_shell.len(), 4)
        ),
    );
    push(
        &mut faults,
        AccountFaultKind::SystemLoginPassword,
        ev.system_login_password,
        format!(
            "{} {} system {} with a login shell and a password set, so {} can log in like a person. Service accounts normally refuse login.",
            name_list(
                ev.system_login_password,
                ev.system_login_password.len(),
                4
            ),
            plural(ev.system_login_password.len(), "is a", "are"),
            plural(ev.system_login_password.len(), "account", "accounts"),
            plural(ev.system_login_password.len(), "it", "they")
        ),
    );
    push(
        &mut faults,
        AccountFaultKind::MissingHome,
        ev.missing_home,
        format!(
            "{} {} no home folder at the path in the account list, so a normal login session cannot start there.",
            name_list(ev.missing_home, ev.missing_home.len(), 4),
            plural(ev.missing_home.len(), "has", "have")
        ),
    );
    push(
        &mut faults,
        AccountFaultKind::HomeWrongOwner,
        ev.wrong_owner,
        format!(
            "The home folder of {} belongs to a different user, which can break the login session and SSH key login.",
            name_list(ev.wrong_owner, ev.wrong_owner.len(), 4)
        ),
    );
    faults
}

/// Build a report from raw account files and command output.
pub fn collect_from(input: UsersInput, probes: &UserProbes) -> UsersReport {
    let now = input.now_unix;
    let (uid_min, uid_max) = parse_login_defs(input.login_defs);
    let accounts = input.passwd.map(parse_passwd).unwrap_or_default();
    let accounts_read = !accounts.is_empty();
    let groups = input.group.map(parse_group).unwrap_or_default();
    let shadow = input.shadow.map(parse_shadow).unwrap_or_default();
    let shadow_readable = input.shadow.is_some();
    let sudoers_readable = input.sudoers.is_some();
    let mut sudo_texts: Vec<&str> = Vec::new();
    if let Some(text) = input.sudoers {
        sudo_texts.push(text);
    }
    for (_, text) in input.sudoers_d {
        sudo_texts.push(text);
    }
    let grants = parse_sudoers(&sudo_texts);
    let lastlog = input.lastlog.map(parse_lastlog).unwrap_or_default();
    let sessions = input.who.map(parse_who).unwrap_or_default();
    let failed_logins = input.lastb.map(parse_lastb);

    let group_name_by_gid: HashMap<u32, String> =
        groups.iter().map(|g| (g.gid, g.name.clone())).collect();
    // Membership by group name and by gid, from the member
    // lists plus each account's primary group.
    let membership = |account: &RawAccount| -> (HashSet<String>, HashSet<u32>) {
        let mut names: HashSet<String> = HashSet::new();
        let mut gids: HashSet<u32> = HashSet::new();
        gids.insert(account.gid);
        if let Some(name) = group_name_by_gid.get(&account.gid) {
            names.insert(name.clone());
        }
        for group in &groups {
            if group.members.iter().any(|m| m == &account.name) {
                names.insert(group.name.clone());
                gids.insert(group.gid);
            }
        }
        (names, gids)
    };

    let today_days = now / 86_400;
    let password_facts =
        |account: &RawAccount| -> (PasswordStatus, Option<u64>, bool, Option<u64>) {
            let entry = shadow.get(&account.name);
            let status = classify_password(
                entry.map(|e| e.password_field.as_str()),
                &account.password_field,
            );
            let (mut last_change, mut expired, mut expires) = (None, false, None);
            if let Some(entry) = entry {
                if let Some(days) = entry.last_change_days {
                    if days == 0 {
                        // Zero means the password must change at
                        // the next login.
                        expired = true;
                    } else {
                        last_change = Some(days.saturating_mul(86_400));
                        if let Some(max) = entry.max_days {
                            if max < 99_999 && days.saturating_add(max) < today_days {
                                expired = true;
                            }
                        }
                    }
                }
                expires = entry.expire_days.map(|d| d.saturating_mul(86_400));
            }
            (status, last_change, expired, expires)
        };

    let is_human = |uid: u32| (uid_min..=uid_max).contains(&uid);
    let root_accounts = accounts.iter().filter(|a| a.uid == 0).count();
    let human_accounts = accounts.iter().filter(|a| is_human(a.uid)).count();
    let system_accounts = accounts.len() - root_accounts - human_accounts;

    let mut users: Vec<UserEntry> = Vec::new();
    let mut system_login_shells: Vec<SystemShellEntry> = Vec::new();
    let mut extra_root_accounts: Vec<String> = Vec::new();
    let mut empty_password_accounts: Vec<String> = Vec::new();
    let mut root_equivalent: Vec<RootEquivalentMember> = Vec::new();
    // Fault evidence, grouped by kind after the loop.
    let mut fault_empty_login: Vec<String> = Vec::new();
    let mut fault_empty_nologin: Vec<String> = Vec::new();
    let mut fault_missing_shell: Vec<String> = Vec::new();
    let mut fault_missing_home: Vec<String> = Vec::new();
    let mut fault_wrong_owner: Vec<String> = Vec::new();
    let mut fault_system_login_password: Vec<String> = Vec::new();
    let mut any_human_admin = false;
    let mut root_password_login = false;

    let mut sorted_accounts: Vec<&RawAccount> = accounts.iter().collect();
    sorted_accounts.sort_by(|a, b| a.uid.cmp(&b.uid).then_with(|| a.name.cmp(&b.name)));

    for account in &sorted_accounts {
        let name = cap_display(&account.name, 64);
        let shell = effective_shell(&account.shell);
        let can_log_in = shell_allows_login(&shell, probes);
        let (status, last_change, password_expired, account_expires) = password_facts(account);
        let (group_names, gids) = membership(account);

        if account.uid == 0 && account.name != "root" {
            extra_root_accounts.push(name.clone());
        }
        if status == PasswordStatus::Empty {
            empty_password_accounts.push(name.clone());
        }
        let account_expired = account_expires.map(|e| e <= now).unwrap_or(false);
        if status == PasswordStatus::Empty {
            if can_log_in && !account_expired {
                fault_empty_login.push(name.clone());
            } else {
                fault_empty_nologin.push(name.clone());
            }
        }
        let shell_base = shell.rsplit('/').next().unwrap_or_default();
        if !BLOCKED_SHELLS.contains(&shell_base) && !(probes.shell_exists)(&shell) {
            fault_missing_shell.push(name.clone());
        }
        if account.uid != 0
            && !is_human(account.uid)
            && can_log_in
            && status == PasswordStatus::Set
            && !account_expired
        {
            fault_system_login_password.push(name.clone());
        }
        if account.uid == 0 && can_log_in && status == PasswordStatus::Set {
            root_password_login = true;
        }
        for group in ROOT_EQUIVALENT_GROUPS {
            if group_names.contains(group) {
                root_equivalent.push(RootEquivalentMember {
                    user: name.clone(),
                    group: group.to_string(),
                });
            }
        }

        if account.uid != 0 && !is_human(account.uid) {
            if can_log_in {
                system_login_shells.push(SystemShellEntry {
                    name,
                    uid: account.uid,
                    shell: cap_display(&shell, 128),
                    password_status: status,
                });
            }
            continue;
        }

        let (is_administrator, admin_via, passwordless_sudo, passwordless_root, limited_sudo) =
            if account.uid == 0 {
                (true, vec!["root account".to_string()], None, None, false)
            } else if sudoers_readable {
                let mut via: Vec<String> = Vec::new();
                if grants.full.applies_direct(&account.name, account.uid) {
                    via.push("sudoers".to_string());
                }
                let group_full = group_names.iter().any(|g| grants.full.groups.contains(g))
                    || gids.iter().any(|g| grants.full.gids.contains(g));
                if group_full {
                    via.push("sudoers group rule".to_string());
                }
                let admin = !via.is_empty();
                let limited = grants
                    .any
                    .applies(&account.name, account.uid, &group_names, &gids)
                    && !admin;
                (
                    admin,
                    via,
                    Some(grants.passwordless_any.applies(
                        &account.name,
                        account.uid,
                        &group_names,
                        &gids,
                    )),
                    Some(grants.passwordless_full.applies(
                        &account.name,
                        account.uid,
                        &group_names,
                        &gids,
                    )),
                    limited,
                )
            } else {
                // Without readable sudo rules, rights fall
                // back to the standard administrator groups.
                let via: Vec<String> = ADMIN_GROUPS
                    .iter()
                    .filter(|g| group_names.contains(**g))
                    .map(|g| format!("{} group", g))
                    .collect();
                (!via.is_empty(), via, None, None, false)
            };

        if account.uid != 0 && is_administrator {
            any_human_admin = true;
        }
        let (last_login_unix, last_login_from) = match lastlog.get(&account.name) {
            Some(LastLoginState::Seen { unix, from }) => (*unix, from.clone()),
            _ => (None, None),
        };
        let sessions_now = sessions.get(&account.name).copied().unwrap_or(0);
        let (home_exists, home_owned_by_user) = (probes.home_state)(&account.home, account.uid);
        // Home faults judge accounts whose shell intends
        // a login, even when the shell program itself is
        // missing or the account has expired: both faults
        // are worth naming, and the home is still broken
        // after the shell is fixed or the account is
        // extended.
        if !BLOCKED_SHELLS.contains(&shell_base) {
            if !home_exists {
                fault_missing_home.push(name.clone());
            } else if home_owned_by_user == Some(false) {
                fault_wrong_owner.push(name.clone());
            }
        }

        users.push(UserEntry {
            name,
            uid: account.uid,
            primary_group: group_name_by_gid
                .get(&account.gid)
                .map(|n| cap_display(n, 64)),
            full_name: full_name_of(&account.gecos),
            shell: cap_display(&shell, 128),
            can_log_in,
            password_status: status,
            password_last_change_unix: last_change,
            password_expired,
            account_expires_unix: account_expires,
            is_administrator,
            admin_via,
            passwordless_sudo,
            passwordless_root,
            limited_sudo,
            last_login_unix,
            last_login_from,
            logged_in_now: sessions_now > 0,
            sessions_now,
            home: cap_display(&account.home, 256),
            home_exists,
            home_owned_by_user,
        });
    }

    extra_root_accounts.sort();
    empty_password_accounts.sort();
    system_login_shells.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.uid.cmp(&b.uid)));
    root_equivalent.sort_by(|a, b| a.group.cmp(&b.group).then_with(|| a.user.cmp(&b.user)));

    // Duplicate user ids and names, judged on the raw
    // records so system accounts count too. User id 0 is
    // the extra-root fault, not a duplicate. The nobody
    // and nfsnobody pair shares 65534 by design on the
    // Fedora family, so that one pair stays quiet.
    let mut names_by_uid: HashMap<u32, Vec<String>> = HashMap::new();
    let mut count_by_name: HashMap<String, usize> = HashMap::new();
    for account in &accounts {
        names_by_uid
            .entry(account.uid)
            .or_default()
            .push(cap_display(&account.name, 64));
        *count_by_name
            .entry(cap_display(&account.name, 64))
            .or_default() += 1;
    }
    let mut duplicate_uid_groups: Vec<(u32, Vec<String>)> = names_by_uid
        .into_iter()
        .filter_map(|(uid, mut names)| {
            names.sort();
            names.dedup();
            let designed_pair =
                uid == 65534 && names.iter().all(|n| n == "nobody" || n == "nfsnobody");
            if uid != 0 && names.len() > 1 && !designed_pair {
                Some((uid, names))
            } else {
                None
            }
        })
        .collect();
    duplicate_uid_groups.sort_by_key(|(uid, _)| *uid);
    let mut duplicate_names: Vec<String> = count_by_name
        .into_iter()
        .filter(|(_, count)| *count > 1)
        .map(|(name, _)| name)
        .collect();
    duplicate_names.sort();

    let faults = build_faults(FaultEvidence {
        accounts_read,
        extra_roots: &extra_root_accounts,
        empty_login: &fault_empty_login,
        empty_nologin: &fault_empty_nologin,
        duplicate_uid_groups: &duplicate_uid_groups,
        duplicate_names: &duplicate_names,
        missing_shell: &fault_missing_shell,
        system_login_password: &fault_system_login_password,
        missing_home: &fault_missing_home,
        wrong_owner: &fault_wrong_owner,
        human_accounts,
        any_human_admin,
        root_accounts,
        root_password_login,
        shadow_readable,
    });
    let hidden_users = users.len().saturating_sub(MAX_USERS);
    users.truncate(MAX_USERS);
    let hidden_system_login_shells = system_login_shells.len().saturating_sub(MAX_SYSTEM_SHELLS);
    system_login_shells.truncate(MAX_SYSTEM_SHELLS);

    let mut unavailable: Vec<String> = Vec::new();
    if !accounts_read {
        unavailable.push(
            "The account list in /etc/passwd could not be read, so no accounts can be listed."
                .to_string(),
        );
    } else {
        if input.group.is_none() {
            unavailable.push(
                "Group membership in /etc/group could not be read, so group-based administrator rights are unknown."
                    .to_string(),
            );
        }
        if !shadow_readable {
            unavailable.push(
                "Password status could not be read from /etc/shadow, which needs administrator access. Where /etc/passwd itself carries the status, that is used."
                    .to_string(),
            );
        }
        if !input.sudoers_present {
            unavailable.push(
                "No sudo rules file (/etc/sudoers) was found, so administrator rights are read from group membership only."
                    .to_string(),
            );
        } else if !sudoers_readable {
            unavailable.push(
                "The sudo rules in /etc/sudoers could not be read, which needs administrator access, so administrator rights are read from group membership only."
                    .to_string(),
            );
        }
        if grants.uses_aliases {
            unavailable.push(
                "The sudo rules use aliases, which this report does not resolve, so direct grants through an alias may be missed."
                    .to_string(),
            );
        }
        if input.sudoers_d_unreadable > 0 {
            unavailable.push(format!(
                "{} sudo rule {} in /etc/sudoers.d could not be read.",
                input.sudoers_d_unreadable,
                plural(input.sudoers_d_unreadable, "file", "files")
            ));
        }
        if input.lastlog.is_none() {
            unavailable.push("Last login times could not be read with lastlog.".to_string());
        }
        if input.who.is_none() {
            unavailable.push("Who is logged in now could not be read with who.".to_string());
        }
        if input.lastb.is_none() {
            unavailable.push(if input.lastb_permission_denied {
                "Failed login records could not be read: /var/log/btmp needs administrator access."
                    .to_string()
            } else {
                "Failed login records could not be read on this system.".to_string()
            });
        }
        if nsswitch_directory_backed(input.nsswitch) {
            unavailable.push(
                "This machine also takes accounts from a directory service (such as LDAP or SSSD). Only local accounts from /etc/passwd are listed."
                    .to_string(),
            );
        }
    }

    let facts = AssessFacts {
        accounts_read,
        human_accounts,
        system_accounts,
        now,
        lastlog_read: input.lastlog.is_some(),
        shadow_readable,
        never_logged_in: lastlog
            .iter()
            .filter(|(_, s)| matches!(s, LastLoginState::Never))
            .map(|(n, _)| n.clone())
            .collect(),
    };
    let (verdict, notes) = assess(AssessInput {
        users: &users,
        system_shells: &system_login_shells,
        extra_roots: &extra_root_accounts,
        empty_passwords: &empty_password_accounts,
        root_equivalent: &root_equivalent,
        faults: &faults,
        failed: failed_logins.as_ref(),
        facts: &facts,
    });

    UsersReport {
        schema_version: default_schema_version(),
        generated_at_unix: now,
        generated_at: sys::format_datetime_z(now),
        verdict,
        notes,
        uid_min,
        uid_max,
        accounts_total: accounts.len(),
        human_accounts,
        system_accounts,
        root_accounts,
        users,
        hidden_users,
        system_login_shells,
        hidden_system_login_shells,
        extra_root_accounts,
        empty_password_accounts,
        faults,
        root_equivalent_group_members: root_equivalent,
        failed_logins,
        shadow_readable,
        sudoers_readable,
        // collect_users replaces this with visudo's live
        // verdict; fixture reports keep the not-collected
        // default.
        sudo_config: SudoConfigSummary::default(),
        pam_config: PamConfigSummary::default(),
        sysusers: SysusersSummary::default(),
        login_config: LoginConfigSummary::default(),
        unavailable,
    }
}

struct AssessFacts {
    accounts_read: bool,
    human_accounts: usize,
    system_accounts: usize,
    now: u64,
    lastlog_read: bool,
    shadow_readable: bool,
    never_logged_in: HashSet<String>,
}

/// Everything the assessment reads, grouped so the
/// signature stays honest as the report grows.
struct AssessInput<'a> {
    users: &'a [UserEntry],
    system_shells: &'a [SystemShellEntry],
    extra_roots: &'a [String],
    empty_passwords: &'a [String],
    root_equivalent: &'a [RootEquivalentMember],
    faults: &'a [AccountFault],
    failed: Option<&'a FailedLogins>,
    facts: &'a AssessFacts,
}

fn assess(input: AssessInput) -> (String, Vec<Note>) {
    let AssessInput {
        users,
        system_shells,
        extra_roots,
        empty_passwords,
        root_equivalent,
        faults,
        failed,
        facts,
    } = input;
    if !facts.accounts_read {
        return (
            "No account data".to_string(),
            vec![Note {
                level: NoteLevel::Look,
                text: "No account records could be read on this system, so there is nothing to explain yet. The sections below name what was tried.".to_string(),
            }],
        );
    }

    let mut notes: Vec<Note> = Vec::new();
    let humans: Vec<&UserEntry> = users.iter().filter(|u| u.uid != 0).collect();
    let login_humans: Vec<&UserEntry> = humans.iter().filter(|u| u.can_log_in).copied().collect();
    let admins: Vec<&UserEntry> = humans
        .iter()
        .filter(|u| u.is_administrator)
        .copied()
        .collect();
    let root = users.iter().find(|u| u.uid == 0);

    // The headline: who can log in, and who holds the keys.
    if facts.human_accounts == 0 {
        notes.push(Note {
            level: NoteLevel::Good,
            text: format!(
                "No personal accounts exist on this machine. Only root and {} system {} are present, which is normal for containers and minimal servers.",
                facts.system_accounts,
                plural(facts.system_accounts, "account", "accounts")
            ),
        });
    } else if login_humans.is_empty() {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "{} personal {} exist, but none can log in: every personal shell refuses an interactive login. {} system {} run services.",
                facts.human_accounts,
                plural(facts.human_accounts, "account", "accounts"),
                facts.system_accounts,
                plural(facts.system_accounts, "account", "accounts")
            ),
        });
    } else {
        let root_text = match root {
            Some(r) if r.password_status == PasswordStatus::Locked && !admins.is_empty() => {
                " Root's password is locked, so administration goes through sudo."
            }
            _ => "",
        };
        notes.push(Note {
            level: NoteLevel::Good,
            text: format!(
                "{} {} can log in to this machine; {} {} administrator rights. {} system {} run services and cannot log in.{}",
                login_humans.len(),
                plural(login_humans.len(), "account", "accounts"),
                admins.len(),
                plural(admins.len(), "has", "have"),
                facts.system_accounts,
                plural(facts.system_accounts, "account", "accounts"),
                root_text
            ),
        });
    }

    // Empty passwords: the login prompt asks for nothing.
    // System accounts with a login shell count here too.
    let mut empty_login: Vec<String> = users
        .iter()
        .filter(|u| u.password_status == PasswordStatus::Empty && u.can_log_in)
        .map(|u| u.name.clone())
        .collect();
    empty_login.extend(
        system_shells
            .iter()
            .filter(|s| s.password_status == PasswordStatus::Empty)
            .map(|s| s.name.clone()),
    );
    empty_login.sort();
    if !empty_login.is_empty() {
        notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "{} {} an empty password, so anyone at the login prompt can sign in without one. Set a password with `sudo passwd NAME`, or lock the account with `sudo usermod -L NAME`.",
                name_list(&empty_login, empty_login.len(), 4),
                plural(empty_login.len(), "has", "have")
            ),
        });
    }
    let empty_nologin: Vec<String> = empty_passwords
        .iter()
        .filter(|n| !empty_login.contains(n))
        .cloned()
        .collect();
    if !empty_nologin.is_empty() {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "{} {} an empty password. The shell refuses login, so the empty password cannot be used at a login prompt; setting or locking it removes the doubt.",
                name_list(&empty_nologin, empty_nologin.len(), 4),
                plural(empty_nologin.len(), "has", "have")
            ),
        });
    }

    // Extra root-power accounts.
    if !extra_roots.is_empty() {
        notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "{} {} user id 0 under another name, which is the same full power as root. If that is not deliberate, it is the first account to remove.",
                name_list(extra_roots, extra_roots.len(), 4),
                plural(extra_roots.len(), "has", "have")
            ),
        });
    }

    // Faults the notes above do not already word: shared
    // user ids, repeated names, missing login shells,
    // and a missing root account. The fault detail is
    // the note, so the two never disagree.
    for fault in faults {
        let uncovered = matches!(
            fault.kind,
            AccountFaultKind::DuplicateUid
                | AccountFaultKind::DuplicateName
                | AccountFaultKind::MissingShell
        ) || (fault.kind == AccountFaultKind::NoAdministrator && root.is_none());
        if uncovered {
            notes.push(Note {
                level: NoteLevel::Look,
                text: fault.detail.clone(),
            });
        }
    }

    // Passwordless full sudo.
    let pwless_root: Vec<String> = humans
        .iter()
        .filter(|u| u.passwordless_root == Some(true))
        .map(|u| u.name.clone())
        .collect();
    if !pwless_root.is_empty() {
        notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "{} can become root with sudo without entering a password (a NOPASSWD rule in the sudo rules). Anyone who reaches that session owns the machine.",
                name_list(&pwless_root, pwless_root.len(), 4)
            ),
        });
    }

    // Root logging in directly with a password, on a machine
    // with personal accounts.
    if facts.human_accounts > 0 {
        if let Some(r) = root {
            if r.can_log_in && r.password_status == PasswordStatus::Set {
                notes.push(Note {
                    level: NoteLevel::Watch,
                    text: "Root can log in directly with a password. Most desktops lock the root password and administer through sudo instead; once sudo works, `sudo passwd -l root` locks it.".to_string(),
                });
            }
        }
    }

    // Nobody can administer the machine.
    if facts.human_accounts > 0 && admins.is_empty() {
        if let Some(r) = root {
            if r.password_status == PasswordStatus::Locked {
                notes.push(Note {
                    level: NoteLevel::Watch,
                    text: "No account can administer this machine: root's password is locked and no personal account has administrator rights. Adding one takes root access, for example from a rescue boot.".to_string(),
                });
            }
        }
    }

    // Container-runtime groups are root by another road.
    if !root_equivalent.is_empty() {
        let named: Vec<String> = root_equivalent
            .iter()
            .map(|m| format!("{} ({})", m.user, m.group))
            .collect();
        notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "{} {} in a container-runtime group, which can control the whole machine through the runtime, no sudo needed. Treat that membership like administrator rights.",
                name_list(&named, named.len(), 4),
                plural(named.len(), "is", "are")
            ),
        });
    }

    // System accounts that can log in like a person.
    let shells_set: Vec<String> = system_shells
        .iter()
        .filter(|s| s.password_status == PasswordStatus::Set)
        .map(|s| s.name.clone())
        .collect();
    if !shells_set.is_empty() {
        notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "{} {} system {} with a login shell and a password set, so {} can log in like a person. Service accounts normally refuse login; confirm {} deliberate.",
                name_list(&shells_set, shells_set.len(), 4),
                plural(shells_set.len(), "is a", "are"),
                plural(shells_set.len(), "account", "accounts"),
                plural(shells_set.len(), "it", "they"),
                plural(shells_set.len(), "this one is", "these are")
            ),
        });
    }
    let shells_other: Vec<String> = system_shells
        .iter()
        .filter(|s| {
            s.password_status != PasswordStatus::Set && s.password_status != PasswordStatus::Empty
        })
        .map(|s| s.name.clone())
        .collect();
    if !shells_other.is_empty() {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "{} {} a login shell for a system account. The password is not set, so password login is off; the shell is still worth confirming as deliberate.",
                name_list(&shells_other, shells_other.len(), 4),
                plural(shells_other.len(), "has", "have")
            ),
        });
    }

    // Home folders that break a normal session. The
    // faults judge login-intended shells, so an account
    // whose shell program is also missing still gets its
    // home named here.
    for fault in faults {
        if matches!(
            fault.kind,
            AccountFaultKind::MissingHome | AccountFaultKind::HomeWrongOwner
        ) {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: fault.detail.clone(),
            });
        }
    }

    // Expired accounts and passwords.
    let expired_accounts: Vec<String> = users
        .iter()
        .filter(|u| {
            u.account_expires_unix
                .map(|e| e <= facts.now)
                .unwrap_or(false)
        })
        .map(|u| u.name.clone())
        .collect();
    if !expired_accounts.is_empty() {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "{} {} expired, so login is refused until an administrator extends {}.",
                name_list(&expired_accounts, expired_accounts.len(), 4),
                plural(expired_accounts.len(), "has", "have"),
                plural(expired_accounts.len(), "it", "them")
            ),
        });
    }
    let expired_passwords: Vec<String> = login_humans
        .iter()
        .filter(|u| u.password_expired)
        .map(|u| u.name.clone())
        .collect();
    if !expired_passwords.is_empty() {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "The password for {} has expired; the next login will ask for a new one.",
                name_list(&expired_passwords, expired_passwords.len(), 4)
            ),
        });
    }

    // Accounts that can log in but never have.
    if facts.lastlog_read {
        let forgotten: Vec<String> = login_humans
            .iter()
            .filter(|u| {
                u.password_status == PasswordStatus::Set && facts.never_logged_in.contains(&u.name)
            })
            .map(|u| u.name.clone())
            .collect();
        if !forgotten.is_empty() {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "{} can log in but never {} logged in. Forgotten accounts are worth locking with `sudo usermod -L NAME` or removing.",
                    name_list(&forgotten, forgotten.len(), 4),
                    plural(forgotten.len(), "has", "have")
                ),
            });
        }
    }

    // Failed login pressure.
    if let Some(f) = failed {
        if f.sampled >= FAILED_LOOK_COUNT {
            notes.push(Note {
                level: NoteLevel::Look,
                text: format!(
                    "{} failed login attempts are recorded{}, which is a steady stream rather than a typo. `clinic logs` shows the recent errors around them, and the ports check in `clinic check` names what is listening.",
                    f.sampled,
                    top_user_text(f)
                ),
            });
        } else if f.sampled > 0 {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "{} failed login {} recorded{}. A few are normal on machines reachable from the internet; a steady stream aimed at one account is worth a look in `clinic logs`.",
                    f.sampled,
                    plural(f.sampled, "attempt is", "attempts are"),
                    top_user_text(f)
                ),
            });
        } else {
            notes.push(Note {
                level: NoteLevel::Good,
                text: "No failed login attempts are recorded.".to_string(),
            });
        }
    }

    // Passwordless sudo for specific commands only.
    let pwless_limited: Vec<String> = humans
        .iter()
        .filter(|u| u.passwordless_sudo == Some(true) && u.passwordless_root != Some(true))
        .map(|u| u.name.clone())
        .collect();
    if !pwless_limited.is_empty() {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "{} can run specific sudo commands without a password (a NOPASSWD rule). That is often deliberate for scripts; the commands are named in the sudo rules.",
                name_list(&pwless_limited, pwless_limited.len(), 4)
            ),
        });
    }

    // Locked passwords, said out loud so silence is clear.
    if facts.shadow_readable {
        let locked = humans
            .iter()
            .filter(|u| u.password_status == PasswordStatus::Locked)
            .count();
        if locked > 0 {
            notes.push(Note {
                level: NoteLevel::Good,
                text: format!(
                    "{} {} a locked password, so password login is off {} (SSH keys may still work).",
                    locked,
                    plural(locked, "account has", "accounts have"),
                    plural(locked, "for it", "for them")
                ),
            });
        }
    }

    // Who is here right now.
    let here: Vec<String> = users
        .iter()
        .filter(|u| u.logged_in_now)
        .map(|u| {
            if u.sessions_now > 1 {
                format!("{} ({} sessions)", u.name, u.sessions_now)
            } else {
                u.name.clone()
            }
        })
        .collect();
    if !here.is_empty() {
        notes.push(Note {
            level: NoteLevel::Good,
            text: format!("Logged in now: {}.", here.join(", ")),
        });
    }

    let verdict = if notes.iter().any(|n| n.level == NoteLevel::Look) {
        "Worth a look"
    } else {
        "All quiet"
    };
    (verdict.to_string(), notes)
}

fn top_user_text(f: &FailedLogins) -> String {
    match &f.top_user {
        Some(user) if f.top_user_count > 1 => {
            format!(", most aimed at {} ({})", user, f.top_user_count)
        }
        _ => String::new(),
    }
}

/// "a, b, c and 4 more" for note text.
fn name_list(names: &[String], total: usize, cap: usize) -> String {
    let shown: Vec<&str> = names.iter().take(cap).map(|n| n.as_str()).collect();
    let rest = total.saturating_sub(shown.len());
    if rest > 0 {
        format!("{} and {} more", shown.join(", "), rest)
    } else {
        shown.join(", ")
    }
}

fn plural(count: usize, one: &'static str, many: &'static str) -> &'static str {
    if count == 1 {
        one
    } else {
        many
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-12-07T00:00:00Z, day 20794 since the epoch.
    const NOW: u64 = 1_796_601_600;

    fn shell_exists_fixture(shell: &str) -> bool {
        matches!(
            shell,
            "/bin/bash" | "/bin/sh" | "/usr/sbin/nologin" | "/bin/false"
        )
    }

    fn home_state_fixture(home: &str, _uid: u32) -> (bool, Option<bool>) {
        match home {
            "/home/bob" => (false, None),
            "/home/dave" => (true, Some(false)),
            _ => (true, Some(true)),
        }
    }

    fn probes() -> UserProbes<'static> {
        UserProbes {
            shell_exists: &shell_exists_fixture,
            home_state: &home_state_fixture,
        }
    }

    const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/bash
toor:x:0:0:backup root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
svcbackup:x:150:150:Backup service:/var/lib/backup:/bin/bash
oldsvc:x:151:151:Old service:/var/lib/old:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
alice:x:1000:1000:Alice Liddell,,,:/home/alice:/bin/bash
bob:x:1001:1001:Bob:/home/bob:/bin/bash
carol:x:1002:1002:Carol:/home/carol:/usr/sbin/nologin
dave:x:1003:1003:Dave:/home/dave:/bin/bash
erin:x:1004:1004:Erin:/home/erin:/bin/bash
frank:x:1005:1005:Frank:/home/frank:/bin/bash
grace:x:1006:1006:Grace:/home/grace:/bin/bash
henry:x:1007:1007:Henry:/home/henry:/bin/bash
";

    const GROUP: &str = "\
root:x:0:
daemon:x:1:
www-data:x:33:
sudo:x:27:alice
docker:x:999:bob
alice:x:1000:
bob:x:1001:
carol:x:1002:
dave:x:1003:
erin:x:1004:
frank:x:1005:
grace:x:1006:
henry:x:1007:
";

    // alice: changed day 20700, never expires. bob: empty
    // password. carol: locked, max 90 days from day 20500,
    // so the password is expired. dave: account expired on
    // day 20700. svcbackup: password set. oldsvc: locked.
    const SHADOW: &str = "\
root:*::0:99999:7:::
toor:*::0:99999:7:::
daemon:*::0:99999:7:::
www-data:*::0:99999:7:::
svcbackup:$6$fixturehash:20700:0:99999:7:::
oldsvc:*:20700:0:99999:7:::
nobody:*::0:99999:7:::
alice:$6$fixturehash:20700:0:99999:7:::
bob::20600:0:99999:7:::
carol:!$6$fixturehash:20500:0:90:7:::
dave:$6$fixturehash:20750:0:99999:7::20700:
erin:$6$fixturehash:20700:0:99999:7:::
frank:$6$fixturehash:20700:0:99999:7:::
grace:$6$fixturehash:20700:0:99999:7:::
henry:$6$fixturehash:20700:0:99999:7:::
";

    const SUDOERS: &str = "\
Defaults env_reset
root ALL=(ALL:ALL) ALL
%sudo ALL=(ALL:ALL) ALL
frank ALL=(ALL) NOPASSWD: ALL
grace ALL=(root) /usr/bin/systemctl restart nginx
henry ALL=(ALL) NOPASSWD: /bin/ls, PASSWD: ALL
";

    const LASTLOG: &str = "\
Username         Port     From                                       Latest
root                                                                **Never logged in**
alice            pts/0    192.168.1.5    Mon Dec  7 01:23:45 +0330 2026
bob              tty1                    Sun Dec  6 10:00:00 +0000 2026
carol                                                               **Never logged in**
erin                                                                **Never logged in**
";

    const WHO: &str = "\
alice pts/0 2026-12-07 01:30 (192.168.1.5)
alice pts/1 2026-12-07 01:31 (192.168.1.5)
";

    const LASTB: &str = "\
root ssh:notty 203.0.113.9 Mon Dec  7 00:10 - 00:10 (00:00)
root ssh:notty 203.0.113.9 Mon Dec  7 00:11 - 00:11 (00:00)
alice ssh:notty 203.0.113.9 Mon Dec  7 00:12 - 00:12 (00:00)

btmp begins Sun Dec  6 22:12:12 2026
";

    fn rich_input() -> UsersInput<'static> {
        UsersInput {
            passwd: Some(PASSWD),
            group: Some(GROUP),
            shadow: Some(SHADOW),
            login_defs: Some("UID_MIN 1000\nUID_MAX 60000\n"),
            sudoers: Some(SUDOERS),
            sudoers_present: true,
            lastlog: Some(LASTLOG),
            who: Some(WHO),
            lastb: Some(LASTB),
            now_unix: NOW,
            ..Default::default()
        }
    }

    fn user<'a>(report: &'a UsersReport, name: &str) -> &'a UserEntry {
        report
            .users
            .iter()
            .find(|u| u.name == name)
            .unwrap_or_else(|| panic!("no user {}", name))
    }

    fn note_texts(report: &UsersReport) -> Vec<String> {
        report.notes.iter().map(|n| n.text.clone()).collect()
    }

    #[test]
    fn rich_fixture_reads_the_whole_picture() {
        let report = collect_from(rich_input(), &probes());
        assert_eq!(report.verdict, "Worth a look");
        assert_eq!(report.accounts_total, 15);
        assert_eq!(report.root_accounts, 2);
        assert_eq!(report.human_accounts, 8);
        assert_eq!(report.system_accounts, 5);
        assert_eq!(report.uid_min, 1000);
        assert_eq!(report.uid_max, 60000);
        assert!(report.shadow_readable);
        assert!(report.sudoers_readable);
        assert!(report.unavailable.is_empty(), "{:?}", report.unavailable);

        // Users sort by user id, then name.
        let names: Vec<&str> = report.users.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(
            names,
            ["root", "toor", "alice", "bob", "carol", "dave", "erin", "frank", "grace", "henry"]
        );

        let alice = user(&report, "alice");
        assert_eq!(alice.full_name.as_deref(), Some("Alice Liddell"));
        assert_eq!(alice.primary_group.as_deref(), Some("alice"));
        assert!(alice.can_log_in);
        assert_eq!(alice.password_status, PasswordStatus::Set);
        assert_eq!(alice.password_last_change_unix, Some(20_700 * 86_400));
        assert!(!alice.password_expired);
        assert!(alice.is_administrator);
        assert_eq!(alice.admin_via, ["sudoers group rule"]);
        assert_eq!(alice.passwordless_sudo, Some(false));
        assert_eq!(alice.passwordless_root, Some(false));
        assert!(!alice.limited_sudo);
        // 2026-12-07 01:23:45 at +0330 is 21:53:45 UTC the
        // day before.
        assert_eq!(alice.last_login_unix, Some(1_796_594_025));
        assert_eq!(alice.last_login_from.as_deref(), Some("192.168.1.5"));
        assert!(alice.logged_in_now);
        assert_eq!(alice.sessions_now, 2);
        assert!(alice.home_exists);
        assert_eq!(alice.home_owned_by_user, Some(true));

        let bob = user(&report, "bob");
        assert_eq!(bob.password_status, PasswordStatus::Empty);
        assert!(!bob.is_administrator);
        assert_eq!(bob.last_login_unix, Some(1_796_551_200));
        assert_eq!(bob.last_login_from.as_deref(), Some("tty1"));
        assert!(!bob.home_exists);
        assert_eq!(bob.home_owned_by_user, None);

        let carol = user(&report, "carol");
        assert_eq!(carol.password_status, PasswordStatus::Locked);
        assert!(!carol.can_log_in);
        assert!(carol.password_expired);

        let dave = user(&report, "dave");
        assert_eq!(dave.account_expires_unix, Some(20_700 * 86_400));
        assert_eq!(dave.home_owned_by_user, Some(false));

        let frank = user(&report, "frank");
        assert!(frank.is_administrator);
        assert_eq!(frank.admin_via, ["sudoers"]);
        assert_eq!(frank.passwordless_root, Some(true));

        let grace = user(&report, "grace");
        assert!(!grace.is_administrator);
        assert!(grace.limited_sudo);
        assert_eq!(grace.passwordless_sudo, Some(false));

        // NOPASSWD covers ls only; the ALL spec asks for a
        // password, so passwordless_root stays false.
        let henry = user(&report, "henry");
        assert!(henry.is_administrator);
        assert_eq!(henry.passwordless_sudo, Some(true));
        assert_eq!(henry.passwordless_root, Some(false));

        let root = user(&report, "root");
        assert_eq!(root.password_status, PasswordStatus::Locked);
        assert!(root.is_administrator);
        assert_eq!(root.admin_via, ["root account"]);
        assert_eq!(root.passwordless_sudo, None);
        assert_eq!(root.passwordless_root, None);

        assert_eq!(report.extra_root_accounts, ["toor"]);
        assert_eq!(report.empty_password_accounts, ["bob"]);
        let fault_kinds: Vec<AccountFaultKind> = report.faults.iter().map(|f| f.kind).collect();
        assert_eq!(
            fault_kinds,
            [
                AccountFaultKind::ExtraRoot,
                AccountFaultKind::EmptyPasswordLogin,
                AccountFaultKind::SystemLoginPassword,
                AccountFaultKind::MissingHome,
                AccountFaultKind::HomeWrongOwner,
            ]
        );
        assert_eq!(report.faults[1].accounts, ["bob"]);
        assert!(report.faults[1].detail.contains("empty password"));
        let shells: Vec<&str> = report
            .system_login_shells
            .iter()
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(shells, ["oldsvc", "svcbackup"]);
        assert_eq!(report.root_equivalent_group_members.len(), 1);
        assert_eq!(report.root_equivalent_group_members[0].user, "bob");
        assert_eq!(report.root_equivalent_group_members[0].group, "docker");

        let failed = report.failed_logins.as_ref().unwrap();
        assert_eq!(failed.sampled, 3);
        assert_eq!(failed.sample_limit, 200);
        assert_eq!(failed.top_user.as_deref(), Some("root"));
        assert_eq!(failed.top_user_count, 2);

        let texts = note_texts(&report).join("\n");
        assert!(texts.contains("bob has an empty password"), "{}", texts);
        assert!(texts.contains("toor has user id 0"), "{}", texts);
        assert!(texts.contains("frank can become root"), "{}", texts);
        assert!(texts.contains("bob (docker)"), "{}", texts);
        assert!(texts.contains("svcbackup is a system account"), "{}", texts);
        assert!(texts.contains("bob has no home folder"), "{}", texts);
        assert!(texts.contains("home folder of dave"), "{}", texts);
        assert!(texts.contains("dave has expired"), "{}", texts);
        assert!(
            texts.contains("erin can log in but never has logged in"),
            "{}",
            texts
        );
        assert!(
            texts.contains("3 failed login attempts are recorded"),
            "{}",
            texts
        );
        assert!(
            texts.contains("Logged in now: alice (2 sessions)"),
            "{}",
            texts
        );
        assert!(texts.contains("can log in to this machine"), "{}", texts);

        // Hash material never reaches the report.
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("fixturehash"), "hash leaked into JSON");
        assert!(!json.contains("$6$"), "hash leaked into JSON");
    }

    #[test]
    fn container_fixture_stays_quiet() {
        let report = collect_from(
            UsersInput {
                passwd: Some(
                    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
                ),
                group: Some("root:x:0:\ndaemon:x:1:\n"),
                shadow: Some("root:*::0:99999:7:::\ndaemon:*::0:99999:7:::\nnobody:*::0:99999:7:::\n"),
                sudoers_present: false,
                lastlog: Some("Username Port From Latest\nroot **Never logged in**\n"),
                who: Some(""),
                lastb: Some("\nbtmp begins Sun Dec  6 22:12:12 2026\n"),
                now_unix: NOW,
                ..Default::default()
            },
            &probes(),
        );
        assert_eq!(report.verdict, "All quiet");
        assert_eq!(report.human_accounts, 0);
        assert_eq!(report.system_accounts, 2);
        assert_eq!(report.users.len(), 1);
        assert_eq!(report.failed_logins.as_ref().unwrap().sampled, 0);
        let texts = note_texts(&report).join("\n");
        assert!(texts.contains("No personal accounts exist"), "{}", texts);
        assert!(texts.contains("No failed login attempts"), "{}", texts);
        assert!(report
            .unavailable
            .iter()
            .any(|u| u.contains("No sudo rules file")));
    }

    #[test]
    fn unreadable_shadow_and_sudoers_fall_back_to_groups() {
        let report = collect_from(
            UsersInput {
                passwd: Some(
                    "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\nbob:x:1001:1001:Bob:/home/bob:/bin/bash\n",
                ),
                group: Some("root:x:0:\nsudo:x:27:alice\nwheel:x:10:bob\nalice:x:1000:\nbob:x:1001:\n"),
                sudoers_present: true,
                now_unix: NOW,
                ..Default::default()
            },
            &probes(),
        );
        assert_eq!(report.verdict, "All quiet");
        assert!(!report.shadow_readable);
        assert!(!report.sudoers_readable);
        let alice = user(&report, "alice");
        assert_eq!(alice.password_status, PasswordStatus::Unknown);
        assert!(alice.is_administrator);
        assert_eq!(alice.admin_via, ["sudo group"]);
        assert_eq!(alice.passwordless_sudo, None);
        assert_eq!(alice.passwordless_root, None);
        let bob = user(&report, "bob");
        assert_eq!(bob.admin_via, ["wheel group"]);
        assert!(report.unavailable.iter().any(|u| u.contains("/etc/shadow")));
        assert!(report
            .unavailable
            .iter()
            .any(|u| u.contains("sudo rules in /etc/sudoers could not be read")));
        assert!(report.failed_logins.is_none());
    }

    #[test]
    fn readable_sudoers_without_a_group_rule_grants_nothing() {
        // The Arch case: wheel membership alone is not sudo
        // rights until a rule grants it.
        let report = collect_from(
            UsersInput {
                passwd: Some(
                    "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n",
                ),
                group: Some("root:x:0:\nwheel:x:10:alice\nalice:x:1000:\n"),
                shadow: Some("root:*::0:99999:7:::\nalice:$6$h:20700:0:99999:7:::\n"),
                sudoers: Some("root ALL=(ALL:ALL) ALL\n"),
                sudoers_present: true,
                now_unix: NOW,
                ..Default::default()
            },
            &probes(),
        );
        let alice = user(&report, "alice");
        assert!(!alice.is_administrator);
        assert!(alice.admin_via.is_empty());
        assert_eq!(alice.passwordless_sudo, Some(false));
    }

    #[test]
    fn password_classification_matrix() {
        assert_eq!(classify_password(Some(""), "x"), PasswordStatus::Empty);
        assert_eq!(classify_password(Some("!"), "x"), PasswordStatus::Locked);
        assert_eq!(classify_password(Some("!!"), "x"), PasswordStatus::Locked);
        assert_eq!(
            classify_password(Some("!$6$h"), "x"),
            PasswordStatus::Locked
        );
        assert_eq!(classify_password(Some("*"), "x"), PasswordStatus::Locked);
        assert_eq!(classify_password(Some("$6$h"), "x"), PasswordStatus::Set);
        assert_eq!(classify_password(Some("x"), "x"), PasswordStatus::Unknown);
        // Without a shadow entry the passwd field speaks.
        assert_eq!(classify_password(None, ""), PasswordStatus::Empty);
        assert_eq!(classify_password(None, "x"), PasswordStatus::Unknown);
        assert_eq!(classify_password(None, "*"), PasswordStatus::Locked);
        assert_eq!(classify_password(None, "$6$h"), PasswordStatus::Set);
    }

    #[test]
    fn shadow_aging_edges() {
        let report = collect_from(
            UsersInput {
                passwd: Some(
                    "root:x:0:0:root:/root:/bin/bash\nforced:x:1000:1000:F:/home/forced:/bin/bash\nedge:x:1001:1001:E:/home/edge:/bin/bash\n",
                ),
                group: Some("root:x:0:\nforced:x:1000:\nedge:x:1001:\n"),
                // forced: last change 0 means change at next
                // login. edge: 20704 + 90 = 20794 = today, so
                // not yet expired (expiry is strictly past).
                shadow: Some(
                    "root:*::0:99999:7:::\nforced:$6$h:0:0:99999:7:::\nedge:$6$h:20704:0:90:7:::\n",
                ),
                now_unix: NOW,
                ..Default::default()
            },
            &probes(),
        );
        let forced = user(&report, "forced");
        assert!(forced.password_expired);
        assert_eq!(forced.password_last_change_unix, None);
        let edge = user(&report, "edge");
        assert!(!edge.password_expired);
        assert_eq!(edge.password_last_change_unix, Some(20_704 * 86_400));
    }

    #[test]
    fn sudoers_parser_edges() {
        let grants = parse_sudoers(&[
            "# a comment\nDefaults env_reset\nUser_Alias ADMINS = alice\nADMINS ALL=(ALL) ALL\n#1000 ALL=(ALL) ALL\n%#27 ALL=(ALL) NOPASSWD: /bin/ls\n@includedir /etc/sudoers.d\n",
        ]);
        assert!(grants.uses_aliases);
        // The alias rule stays unresolved; the uid rule lands.
        assert!(!grants.full.users.contains("alice"));
        assert!(grants.full.uids.contains(&1000));
        assert!(grants.passwordless_any.gids.contains(&27));
        assert!(!grants.passwordless_full.gids.contains(&27));
        // Runas ALL is not a command grant.
        let grants = parse_sudoers(&["alice ALL=(ALL:ALL) /bin/ls\n"]);
        assert!(grants.any.users.contains("alice"));
        assert!(!grants.full.users.contains("alice"));
    }

    #[test]
    fn lastlog_dates_and_never() {
        let map = parse_lastlog(
            "Username Port From Latest\nalice pts/0 Mon Dec  7 01:23:45 2026\nbob pts/1 host.example garbage date here\ncarol **Never logged in**\n",
        );
        match map.get("alice") {
            Some(LastLoginState::Seen { unix, from }) => {
                assert_eq!(*unix, Some(1_796_606_625));
                assert_eq!(from.as_deref(), Some("pts/0"));
            }
            _ => panic!("alice should be seen"),
        }
        match map.get("bob") {
            Some(LastLoginState::Seen { unix, .. }) => assert_eq!(*unix, None),
            _ => panic!("bob should be seen with an unreadable date"),
        }
        assert!(matches!(map.get("carol"), Some(LastLoginState::Never)));
    }

    #[test]
    fn lastb_counts_and_tie_break() {
        let f = parse_lastb(
            "bob ssh:notty 203.0.113.9 Mon Dec  7 00:10 - 00:10 (00:00)\nalice ssh:notty 203.0.113.9 Mon Dec  7 00:11 - 00:11 (00:00)\n\nbtmp begins Sun Dec  6 22:12:12 2026\n",
        );
        assert_eq!(f.sampled, 2);
        assert_eq!(f.top_user.as_deref(), Some("alice"));
        assert_eq!(f.top_user_count, 1);
    }

    #[test]
    fn login_defs_and_passwd_edges() {
        assert_eq!(parse_login_defs(None), (1000, 60000));
        assert_eq!(
            parse_login_defs(Some("# comment\nUID_MIN 500\nUID_MAX 60000\n")),
            (500, 60000)
        );
        assert_eq!(parse_login_defs(Some("UID_MIN 70000\n")), (1000, 60000));
        let accounts = parse_passwd(
            "ok:x:1000:1000:Ok,,,:/home/ok:/bin/bash\nbaduid:x:nope:1000:Bad:/home/bad:/bin/bash\nshort:x:1001\n# comment\n",
        );
        assert_eq!(accounts.len(), 1);
        assert_eq!(full_name_of(&accounts[0].gecos).as_deref(), Some("Ok"));
    }

    #[test]
    fn missing_shell_and_empty_shell_field() {
        let report = collect_from(
            UsersInput {
                passwd: Some(
                    "root:x:0:0:root:/root:/bin/bash\nzed:x:1000:1000:Zed:/home/zed:/bin/zsh\nempty:x:1001:1001:Empty:/home/empty:\n",
                ),
                group: Some("root:x:0:\nzed:x:1000:\nempty:x:1001:\n"),
                shadow: Some("root:*::0:99999:7:::\nzed:$6$h:20700:0:99999:7:::\nempty:$6$h:20700:0:99999:7:::\n"),
                now_unix: NOW,
                ..Default::default()
            },
            &probes(),
        );
        // /bin/zsh is not in the fixture's existing shells.
        assert!(!user(&report, "zed").can_log_in);
        let empty = user(&report, "empty");
        assert_eq!(empty.shell, "/bin/sh");
        assert!(empty.can_log_in);
    }

    #[test]
    fn directory_accounts_and_btmp_denied_are_named() {
        let report = collect_from(
            UsersInput {
                passwd: Some("root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n"),
                group: Some("root:x:0:\nalice:x:1000:\n"),
                shadow: Some("root:*::0:99999:7:::\nalice:$6$h:20700:0:99999:7:::\n"),
                nsswitch: Some("passwd: files sss\ngroup: files sss\n"),
                lastb_permission_denied: true,
                now_unix: NOW,
                ..Default::default()
            },
            &probes(),
        );
        assert!(report
            .unavailable
            .iter()
            .any(|u| u.contains("directory service")));
        assert!(report
            .unavailable
            .iter()
            .any(|u| u.contains("/var/log/btmp needs administrator access")));
        assert!(report.failed_logins.is_none());
    }

    #[test]
    fn no_passwd_means_no_account_data() {
        let report = collect_from(
            UsersInput {
                now_unix: NOW,
                ..Default::default()
            },
            &probes(),
        );
        assert_eq!(report.verdict, "No account data");
        assert_eq!(report.accounts_total, 0);
        assert!(report.users.is_empty());
        assert!(report
            .unavailable
            .iter()
            .any(|u| u.contains("/etc/passwd could not be read")));
    }
}
