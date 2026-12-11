//! PAM configuration: will sign-in work when it is needed?
//!
//! Every sign-in on a Linux machine runs through PAM, the
//! pluggable authentication modules. Each service (the
//! console login, the SSH server, sudo, the display
//! manager) has a file under /etc/pam.d naming the modules
//! that check passwords, set up the session, and apply
//! limits, in order. When a file names a module that no
//! longer exists (a package removed, a module renamed by
//! an upgrade, a line copied from a guide for another
//! distro), PAM fails that step every time it runs. With
//! a `required` control the whole sign-in fails: the
//! password is correct, the account is fine, and the door
//! stays shut. The machine keeps running for whoever is
//! already signed in, so the breakage hides until the
//! next sign-in, reboot, or SSH connection. An included
//! file that does not exist (the common-* files every
//! Debian-family service includes) breaks the stack the
//! same way.
//!
//! The judge here is the filesystem, read the way PAM
//! reads it:
//!
//! - Only the sign-in stacks are judged: the core service
//!   files (login, sshd, sudo, su, the display managers,
//!   the shared stacks such as common-auth and
//!   system-auth, and the `other` fallback) plus every
//!   file they include, followed transitively. A leftover
//!   file for a service that is not installed is not
//!   judged, because nothing runs it.
//! - A missing module is a fault only when its control
//!   makes the failure count: `required`, `requisite`,
//!   or a bracketed control whose missing-module action
//!   is `die`. A missing `optional` or `sufficient`
//!   module is logged and stepped over, so it stays
//!   quiet, unless every module in one stack is missing
//!   and no module is left that could pass the step.
//!   The `-` prefix on a type only suppresses the log
//!   message for a missing module; a required module
//!   still fails the stack, so the prefix changes
//!   nothing here.
//! - Module names resolve the way PAM resolves them: an
//!   absolute path is checked as written, a bare name is
//!   looked up in the module folders (/usr/lib/security,
//!   /lib/security, the multiarch security folders, and
//!   the other standard homes). A module counts as
//!   present only when a regular file is there; a
//!   dangling symlink is a missing module.
//! - States the evidence cannot prove read as unknown
//!   with the reason named: no /etc/pam.d folder, no
//!   sign-in files to judge, no module folder found to
//!   resolve bare names against, a judged file that
//!   could not be read, an include cycle, or a line the
//!   parser cannot read. Unknown never claims clean.
//!
//! The pam-config check scores this summary; `clinic
//! users` carries the same summary next to the accounts
//! whose sign-in it governs, so the tool and the checkup
//! never disagree.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The users
/// report treats this exact text as "not collected".
pub const NOT_COLLECTED: &str = "PAM configuration was not collected for this report.";

/// Most faults listed in the summary; the rest are
/// counted in `hidden_faults`.
const MAX_FAULTS: usize = 10;

/// Deepest include chain followed while expanding a
/// stack. Real stacks nest two or three deep; deeper
/// reads as a cycle.
const MAX_INCLUDE_DEPTH: usize = 8;

/// Service files whose stacks decide sign-in. A file
/// that is not listed here and that no listed file
/// includes belongs to a service this check does not
/// judge.
const CORE_SERVICES: &[&str] = &[
    "login",
    "sshd",
    "sudo",
    "sudo-i",
    "su",
    "su-l",
    "runuser",
    "runuser-l",
    "passwd",
    "chpasswd",
    "chsh",
    "chfn",
    "newusers",
    "other",
    "system-auth",
    "password-auth",
    "fingerprint-auth",
    "smartcard-auth",
    "system-login",
    "system-local-login",
    "system-remote-login",
    "system-services",
    "system-session",
    "system-postlogin",
    "common-auth",
    "common-account",
    "common-password",
    "common-session",
    "common-session-noninteractive",
    "polkit-1",
    "gdm-password",
    "gdm-autologin",
    "gdm-fingerprint",
    "gdm-smartcard",
    "sddm",
    "lightdm",
    "kde",
    "gnome-screensaver",
    "xscreensaver",
    "cron",
    "crond",
    "atd",
    "systemd-user",
    "remote",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PamConfigState {
    /// Every judged stack names modules and included
    /// files that exist.
    Healthy,
    /// A judged stack names a missing module or file
    /// in a place where the failure counts.
    Broken,
    /// The sign-in stacks could not be judged.
    #[default]
    Unknown,
}

impl PamConfigState {
    pub fn label(&self) -> &'static str {
        match self {
            PamConfigState::Healthy => "healthy",
            PamConfigState::Broken => "broken",
            PamConfigState::Unknown => "could not be verified",
        }
    }
}

/// What kind of fault one entry names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PamFaultKind {
    /// A module the stack needs does not exist.
    MissingModule,
    /// An included file does not exist.
    MissingInclude,
    /// Every module in one stack is missing, so no
    /// module can pass that step.
    EmptyStack,
}

/// One proven fault in the sign-in stacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamFault {
    pub kind: PamFaultKind,
    /// The /etc/pam.d file the fault is in.
    pub file: String,
    /// The line naming the missing piece. Null for a
    /// whole-stack fault.
    pub line: Option<u64>,
    /// The module, included file, or stack step the
    /// fault is about.
    pub subject: String,
    /// The fault in plain words.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PamConfigSummary {
    pub state: PamConfigState,
    /// Proven faults, in file and line order, at most
    /// 10.
    pub faults: Vec<PamFault>,
    /// Faults beyond the cap.
    pub hidden_faults: usize,
    pub detail: String,
}

impl Default for PamConfigSummary {
    fn default() -> Self {
        PamConfigSummary {
            state: PamConfigState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

impl PamConfigSummary {
    /// Total proven faults, listed plus hidden.
    pub fn fault_count(&self) -> usize {
        self.faults.len() + self.hidden_faults
    }

    fn unknown(detail: String) -> Self {
        PamConfigSummary {
            state: PamConfigState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            detail,
        }
    }
}

/// One /etc/pam.d entry as collection found it.
#[derive(Debug, Clone)]
pub enum PamFileState {
    /// The file was read.
    Text(String),
    /// The file exists but could not be read.
    Unreadable,
    /// A symlink whose target does not exist.
    Dangling,
}

/// Everything the classification needs, gathered from
/// the real system by `collect_pam_config` and passed
/// as fixtures by tests.
pub struct PamInput<'a> {
    /// True when /etc/pam.d exists.
    pub pam_d_present: bool,
    /// True when the single-file /etc/pam.conf layout
    /// is present instead.
    pub pam_conf_present: bool,
    /// Every /etc/pam.d entry: file name and state.
    pub files: &'a [(String, PamFileState)],
    /// True when at least one PAM module folder was
    /// found, so bare module names can be resolved.
    pub module_dirs_found: bool,
    /// Whether a module token resolves to a regular
    /// file, the way PAM would load it.
    pub module_exists: &'a dyn Fn(&str) -> bool,
}

/// Collect the PAM configuration summary for the real
/// system.
pub fn collect_pam_config() -> PamConfigSummary {
    let pam_d = std::path::Path::new("/etc/pam.d");
    let pam_d_present = pam_d.is_dir();
    let pam_conf_present = std::path::Path::new("/etc/pam.conf").exists();

    let mut files: Vec<(String, PamFileState)> = Vec::new();
    if pam_d_present {
        if let Ok(entries) = std::fs::read_dir(pam_d) {
            let mut paths: Vec<std::path::PathBuf> = entries.flatten().map(|e| e.path()).collect();
            paths.sort();
            for path in paths {
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let name = name.to_string();
                let state = match sys::read_capped(&path, 256 * 1024) {
                    Some(text) => PamFileState::Text(text),
                    None => {
                        if std::fs::symlink_metadata(&path).is_ok()
                            && std::fs::metadata(&path).is_err()
                        {
                            PamFileState::Dangling
                        } else {
                            PamFileState::Unreadable
                        }
                    }
                };
                files.push((name, state));
            }
        }
    }

    let dirs = module_dirs();
    let module_dirs_found = !dirs.is_empty();
    let module_exists = |token: &str| -> bool {
        if token.starts_with('/') {
            return is_regular_file(std::path::Path::new(token));
        }
        dirs.iter().any(|dir| is_regular_file(&dir.join(token)))
    };

    evaluate(&PamInput {
        pam_d_present,
        pam_conf_present,
        files: &files,
        module_dirs_found,
        module_exists: &module_exists,
    })
}

fn is_regular_file(path: &std::path::Path) -> bool {
    std::fs::metadata(path)
        .map(|m| m.is_file())
        .unwrap_or(false)
}

/// The folders PAM loads bare module names from: the
/// standard security folders that exist on this
/// machine and hold at least one file.
fn module_dirs() -> Vec<std::path::PathBuf> {
    let mut candidates: Vec<std::path::PathBuf> = [
        "/usr/lib/security",
        "/lib/security",
        "/usr/lib64/security",
        "/lib64/security",
        "/usr/local/lib/security",
        "/usr/local/lib64/security",
    ]
    .iter()
    .map(std::path::PathBuf::from)
    .collect();
    // Multiarch homes: /usr/lib/<triplet>/security and
    // /lib/<triplet>/security.
    for base in ["/usr/lib", "/lib"] {
        if let Ok(entries) = std::fs::read_dir(base) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                if name.contains("-linux-") {
                    candidates.push(entry.path().join("security"));
                }
            }
        }
    }
    candidates.retain(|dir| {
        std::fs::read_dir(dir)
            .map(|mut entries| entries.next().is_some())
            .unwrap_or(false)
    });
    candidates.sort();
    candidates.dedup();
    candidates
}

/// One parsed stack line.
#[derive(Debug, Clone)]
enum PamLine {
    Module {
        /// auth, account, password, or session.
        step: String,
        /// Whether a missing module fails the stack.
        breaks: bool,
        module: String,
    },
    Include {
        target: String,
    },
}

/// Classify the gathered PAM state. Pure over the
/// input, so tests drive it with fixture stacks.
pub fn evaluate(input: &PamInput) -> PamConfigSummary {
    if !input.pam_d_present {
        if input.pam_conf_present {
            return PamConfigSummary::unknown(
                "sign-in uses the single-file /etc/pam.conf layout, which this check does not judge; the sign-in stacks are not judged.".to_string(),
            );
        }
        return PamConfigSummary::unknown(
            "there is no /etc/pam.d folder on this machine, so the sign-in stacks are not judged."
                .to_string(),
        );
    }

    let files: BTreeMap<&str, &PamFileState> = input
        .files
        .iter()
        .map(|(name, state)| (name.as_str(), state))
        .collect();

    let roots: Vec<&str> = CORE_SERVICES
        .iter()
        .copied()
        .filter(|name| files.contains_key(name))
        .collect();
    if roots.is_empty() {
        return PamConfigSummary::unknown(
            "no sign-in files (login, sshd, sudo, the shared stacks) were found in /etc/pam.d, so the sign-in stacks are not judged.".to_string(),
        );
    }

    let mut faults: Vec<PamFault> = Vec::new();
    let mut unjudged: Vec<String> = Vec::new();
    let mut judged: HashSet<&str> = HashSet::new();

    // Judge every reachable file once for its own
    // faults, following includes transitively.
    let mut queue: Vec<&str> = roots.clone();
    while let Some(name) = queue.pop() {
        if !judged.insert(name) {
            continue;
        }
        match files.get(name) {
            Some(PamFileState::Text(text)) => {
                for (line_no, parsed) in parse_file(text) {
                    match parsed {
                        Ok(PamLine::Module {
                            step,
                            breaks,
                            module,
                        }) => {
                            judge_module(
                                input,
                                name,
                                line_no,
                                &ModuleRef {
                                    step: &step,
                                    breaks,
                                    module: &module,
                                },
                                &mut faults,
                                &mut unjudged,
                            );
                        }
                        Ok(PamLine::Include { target }) => {
                            match include_target(&target) {
                                Some(target_name) => match files.get(target_name.as_str()) {
                                    Some(PamFileState::Text(_)) => {
                                        if !judged.contains(target_name.as_str()) {
                                            // Leak the name into the
                                            // queue lifetime: the
                                            // files map owns the
                                            // names, so find its key.
                                            if let Some(key) =
                                                files.keys().find(|k| **k == target_name)
                                            {
                                                queue.push(key);
                                            }
                                        }
                                    }
                                    Some(PamFileState::Dangling) => {
                                        faults.push(missing_include(
                                            name,
                                            line_no,
                                            &target_name,
                                            "is a link whose target does not exist",
                                        ));
                                    }
                                    Some(PamFileState::Unreadable) => {
                                        unjudged.push(format!(
                                            "/etc/pam.d/{} includes {}, which could not be read",
                                            name, target_name
                                        ));
                                    }
                                    None => {
                                        faults.push(missing_include(
                                            name,
                                            line_no,
                                            &target_name,
                                            "does not exist",
                                        ));
                                    }
                                },
                                None => {
                                    unjudged.push(format!(
                                        "/etc/pam.d/{} line {} includes a file this check does not follow ({})",
                                        name,
                                        line_no,
                                        clean(&target)
                                    ));
                                }
                            }
                        }
                        Err(reason) => {
                            unjudged
                                .push(format!("/etc/pam.d/{} line {}: {}", name, line_no, reason));
                        }
                    }
                }
            }
            Some(PamFileState::Unreadable) => {
                unjudged.push(format!("/etc/pam.d/{} could not be read", name));
            }
            Some(PamFileState::Dangling) => {
                unjudged.push(format!(
                    "/etc/pam.d/{} is a link whose target does not exist, so the service falls back to the shared rules",
                    name
                ));
            }
            None => {}
        }
    }

    // Whole-stack rule: a stack whose every module is
    // missing has no module left that could pass the
    // step, even when each missing module is optional.
    // Stacks with a proven missing-module fault already
    // carry it, so they are not counted twice.
    let mut seen_stacks: HashSet<String> = HashSet::new();
    for root in &roots {
        let Some(PamFileState::Text(_)) = files.get(root) else {
            continue;
        };
        for step in ["auth", "account", "password", "session"] {
            let mut stack: Vec<(String, String, u64)> = Vec::new();
            let mut path: Vec<&str> = Vec::new();
            expand_stack(&files, root, step, 0, &mut path, &mut stack, &mut unjudged);
            if stack.is_empty() {
                continue;
            }
            let mut any_present = false;
            let mut any_unjudged = false;
            for (_, module, _) in &stack {
                if module_judgeable(input, module) {
                    if (input.module_exists)(module) {
                        any_present = true;
                    }
                } else {
                    any_unjudged = true;
                }
            }
            if any_present || any_unjudged {
                continue;
            }
            let already_faulted = faults.iter().any(|f| {
                f.kind == PamFaultKind::MissingModule
                    && stack.iter().any(|(file, module, line)| {
                        f.file == format!("/etc/pam.d/{}", file)
                            && f.subject == clean(module)
                            && f.line == Some(*line)
                    })
            });
            if already_faulted {
                continue;
            }
            // The same stack reached through two roots
            // (a service and the shared file it includes)
            // is one fault, named for the first root.
            let signature = format!(
                "{}:{}",
                step,
                stack
                    .iter()
                    .map(|(file, module, line)| format!("{}:{}:{}", file, module, line))
                    .collect::<Vec<String>>()
                    .join(",")
            );
            if !seen_stacks.insert(signature) {
                continue;
            }
            let modules: Vec<String> = stack.iter().map(|(_, m, _)| clean(m)).collect();
            faults.push(PamFault {
                kind: PamFaultKind::EmptyStack,
                file: format!("/etc/pam.d/{}", root),
                line: None,
                subject: step.to_string(),
                detail: format!(
                    "every module in the {} stack for {} is missing ({}), so no module is left that could pass this sign-in step.",
                    step,
                    root,
                    modules.join(", ")
                ),
            });
        }
    }

    faults.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then(a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
            .then(a.subject.cmp(&b.subject))
    });
    faults.dedup_by(|a, b| {
        a.kind == b.kind && a.file == b.file && a.line == b.line && a.subject == b.subject
    });

    if !faults.is_empty() {
        let count = faults.len();
        let hidden_faults = count.saturating_sub(MAX_FAULTS);
        faults.truncate(MAX_FAULTS);
        return PamConfigSummary {
            state: PamConfigState::Broken,
            faults,
            hidden_faults,
            detail: if count == 1 {
                "the sign-in stacks name 1 piece that does not exist, so the sign-in steps that hit it fail until the rules are repaired.".to_string()
            } else {
                format!(
                    "the sign-in stacks name {} pieces that do not exist, so the sign-in steps that hit them fail until the rules are repaired.",
                    count
                )
            },
        };
    }

    if !unjudged.is_empty() {
        let first = unjudged[0].clone();
        return PamConfigSummary::unknown(format!(
            "{} sign-in {} could not be judged ({}), so the sign-in stacks are not fully judged.",
            unjudged.len(),
            if unjudged.len() == 1 { "item" } else { "items" },
            first
        ));
    }

    let checked = judged
        .iter()
        .filter(|name| matches!(files.get(**name), Some(PamFileState::Text(_))))
        .count();
    PamConfigSummary {
        state: PamConfigState::Healthy,
        faults: Vec::new(),
        hidden_faults: 0,
        detail: format!(
            "checked {} sign-in {} in /etc/pam.d ({}): every module the stacks need is installed, and every included file exists.",
            checked,
            if checked == 1 { "file" } else { "files" },
            roots.join(", ")
        ),
    }
}

/// Whether a module token can be resolved with the
/// evidence gathered: absolute paths always, bare and
/// relative names only when a module folder was found.
fn module_judgeable(input: &PamInput, module: &str) -> bool {
    module.starts_with('/') || input.module_dirs_found
}

/// One module line, borrowed for judging.
struct ModuleRef<'a> {
    step: &'a str,
    breaks: bool,
    module: &'a str,
}

fn judge_module(
    input: &PamInput,
    file: &str,
    line_no: u64,
    line: &ModuleRef,
    faults: &mut Vec<PamFault>,
    unjudged: &mut Vec<String>,
) {
    if !module_judgeable(input, line.module) {
        unjudged.push(format!(
            "/etc/pam.d/{} line {} names {}, but no PAM module folder was found to resolve it against",
            file,
            line_no,
            clean(line.module)
        ));
        return;
    }
    if (input.module_exists)(line.module) {
        return;
    }
    if line.breaks {
        faults.push(PamFault {
            kind: PamFaultKind::MissingModule,
            file: format!("/etc/pam.d/{}", file),
            line: Some(line_no),
            subject: clean(line.module),
            detail: format!(
                "the {} step names {} as required, but the module file does not exist, so PAM fails this step whenever it runs.",
                line.step,
                clean(line.module)
            ),
        });
    }
    // A missing optional or sufficient module is
    // logged and stepped over; the whole-stack rule
    // catches the case where nothing is left.
}

fn missing_include(file: &str, line_no: u64, target: &str, why: &str) -> PamFault {
    PamFault {
        kind: PamFaultKind::MissingInclude,
        file: format!("/etc/pam.d/{}", file),
        line: Some(line_no),
        subject: clean(target),
        detail: format!(
            "includes {}, but /etc/pam.d/{} {}, so PAM cannot load this part of the sign-in rules.",
            clean(target),
            clean(target),
            why
        ),
    }
}

/// The pam.d-relative name an include target resolves
/// to, or None when the target is not a plain file
/// name this check follows (a path, a parent
/// reference, an empty name).
fn include_target(target: &str) -> Option<String> {
    let target = target.trim();
    if target.is_empty()
        || target.contains('/')
        || target.contains('\\')
        || target == "."
        || target == ".."
    {
        return None;
    }
    Some(target.to_string())
}

/// Expand one service's stack for one step, following
/// includes inline. Collects (file, module, line) for
/// every module line in the stack. Include cycles and
/// over-deep chains are named as unjudged once.
fn expand_stack<'a>(
    files: &BTreeMap<&'a str, &'a PamFileState>,
    file: &'a str,
    step: &str,
    depth: usize,
    path: &mut Vec<&'a str>,
    stack: &mut Vec<(String, String, u64)>,
    unjudged: &mut Vec<String>,
) {
    if depth > MAX_INCLUDE_DEPTH {
        unjudged.push(format!(
            "/etc/pam.d/{} includes files more than {} levels deep, which reads as a cycle",
            file, MAX_INCLUDE_DEPTH
        ));
        return;
    }
    if path.contains(&file) {
        unjudged.push(format!(
            "/etc/pam.d/{} is included in a cycle in the {} stack",
            file, step
        ));
        return;
    }
    let Some(PamFileState::Text(text)) = files.get(file) else {
        return;
    };
    path.push(file);
    for (line_no, parsed) in parse_file(text) {
        match parsed {
            Ok(PamLine::Module {
                step: line_step,
                module,
                ..
            }) => {
                if line_step == step {
                    stack.push((file.to_string(), module, line_no));
                }
            }
            Ok(PamLine::Include { target }) => {
                if let Some(target_name) = include_target(&target) {
                    if let Some(key) = files.keys().find(|k| **k == target_name) {
                        expand_stack(files, key, step, depth + 1, path, stack, unjudged);
                    }
                }
            }
            Err(_) => {}
        }
    }
    path.pop();
}

/// Parse one pam.d file into (line number, parsed
/// line) pairs. Blank lines and comment lines are
/// skipped; a line the parser cannot read comes back
/// as an error with the reason, so it counts as
/// unjudged rather than silently passing.
fn parse_file(text: &str) -> Vec<(u64, Result<PamLine, String>)> {
    let mut out = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line_no = index as u64 + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        out.push((line_no, parse_line(line)));
    }
    out
}

fn parse_line(line: &str) -> Result<PamLine, String> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.is_empty() {
        return Err("the line is empty".to_string());
    }

    if tokens[0] == "@include" {
        return match tokens.get(1) {
            Some(target) => Ok(PamLine::Include {
                target: target.to_string(),
            }),
            None => Err("an @include line names no file".to_string()),
        };
    }

    // The type may carry a leading '-' (suppress the
    // log message when the module is missing). The
    // prefix changes logging only, never whether a
    // required module fails the stack.
    let step = tokens[0].trim_start_matches('-').to_lowercase();
    if !matches!(step.as_str(), "auth" | "account" | "password" | "session") {
        return Err(format!(
            "the step \"{}\" is not one PAM runs",
            clean(tokens[0])
        ));
    }

    let Some(control_start) = tokens.get(1) else {
        return Err("the line names no control".to_string());
    };

    // A bracketed control may span several tokens:
    // [success=1 default=ignore].
    let (control, next) = if control_start.starts_with('[') {
        let mut end = 1;
        let mut parts: Vec<&str> = Vec::new();
        while end < tokens.len() {
            parts.push(tokens[end]);
            if tokens[end].ends_with(']') {
                break;
            }
            end += 1;
        }
        if end >= tokens.len() {
            return Err("the bracketed control never closes".to_string());
        }
        (parts.join(" "), end + 1)
    } else {
        (control_start.to_string(), 2)
    };

    let control_lower = control.to_lowercase();
    if control_lower == "include" || control_lower == "substack" {
        return match tokens.get(next) {
            Some(target) => Ok(PamLine::Include {
                target: target.to_string(),
            }),
            None => Err("an include line names no file".to_string()),
        };
    }

    let breaks = if control_lower == "required" || control_lower == "requisite" {
        true
    } else if control_lower == "sufficient" || control_lower == "optional" {
        false
    } else if control_lower.starts_with('[') {
        bracket_breaks(&control_lower)?
    } else {
        return Err(format!(
            "the control \"{}\" is not one this check reads",
            clean(&control)
        ));
    };

    match tokens.get(next) {
        Some(module) => Ok(PamLine::Module {
            step,
            breaks,
            module: module.to_string(),
        }),
        None => Err("the line names no module".to_string()),
    }
}

/// Whether a bracketed control fails the stack when
/// the module is missing. A missing module returns
/// the module-unknown result, so the `module_unknown`
/// action decides when present, else the `default`
/// action. Only `die` fails the stack; `ignore`, `ok`,
/// `done`, `reset`, and jumps step over it.
fn bracket_breaks(control: &str) -> Result<bool, String> {
    let inner = control.trim_start_matches('[').trim_end_matches(']');
    let mut module_unknown: Option<&str> = None;
    let mut default: Option<&str> = None;
    for pair in inner.split_whitespace() {
        let Some((key, value)) = pair.split_once('=') else {
            return Err(format!(
                "the bracketed control \"{}\" is not one this check reads",
                clean(control)
            ));
        };
        match key {
            "module_unknown" => module_unknown = Some(value),
            "default" => default = Some(value),
            _ => {}
        }
    }
    let Some(action) = module_unknown.or(default) else {
        return Err("the bracketed control names no default action".to_string());
    };
    match action {
        "die" => Ok(true),
        "ignore" | "ok" | "done" | "reset" => Ok(false),
        other => {
            if other.parse::<u32>().is_ok() {
                Ok(false)
            } else {
                Err(format!(
                    "the bracketed action \"{}\" is not one this check reads",
                    clean(other)
                ))
            }
        }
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

    fn text(s: &str) -> PamFileState {
        PamFileState::Text(s.to_string())
    }

    fn run(files: &[(String, PamFileState)], present: &[&str]) -> PamConfigSummary {
        let exists = |module: &str| present.contains(&module);
        evaluate(&PamInput {
            pam_d_present: true,
            pam_conf_present: false,
            files,
            module_dirs_found: true,
            module_exists: &exists,
        })
    }

    fn run_no_dirs(files: &[(String, PamFileState)], present: &[&str]) -> PamConfigSummary {
        let exists = |module: &str| present.contains(&module);
        evaluate(&PamInput {
            pam_d_present: true,
            pam_conf_present: false,
            files,
            module_dirs_found: false,
            module_exists: &exists,
        })
    }

    fn files(pairs: &[(&str, &str)]) -> Vec<(String, PamFileState)> {
        pairs
            .iter()
            .map(|(name, body)| (name.to_string(), text(body)))
            .collect()
    }

    #[test]
    fn healthy_debian_style_stacks_pass() {
        let f = files(&[
            (
                "sshd",
                "@include common-auth\n@include common-account\nsession required pam_limits.so\n",
            ),
            ("common-auth", "auth required pam_unix.so nullok\n"),
            ("common-account", "account required pam_unix.so\n"),
        ]);
        let s = run(&f, &["pam_unix.so", "pam_limits.so"]);
        assert_eq!(s.state, PamConfigState::Healthy);
        assert!(s.detail.contains("3 sign-in files"), "{}", s.detail);
    }

    #[test]
    fn required_missing_module_is_a_fault_with_file_and_line() {
        let f = files(&[(
            "sshd",
            "#%PAM-1.0\nauth required pam_missing.so\nauth required pam_unix.so\n",
        )]);
        let s = run(&f, &["pam_unix.so"]);
        assert_eq!(s.state, PamConfigState::Broken);
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.faults[0].kind, PamFaultKind::MissingModule);
        assert_eq!(s.faults[0].file, "/etc/pam.d/sshd");
        assert_eq!(s.faults[0].line, Some(2));
        assert_eq!(s.faults[0].subject, "pam_missing.so");
    }

    #[test]
    fn optional_and_sufficient_missing_modules_stay_quiet() {
        let f = files(&[(
            "login",
            "auth optional pam_missing.so\nauth sufficient pam_also_missing.so\nauth required pam_unix.so\n",
        )]);
        let s = run(&f, &["pam_unix.so"]);
        assert_eq!(s.state, PamConfigState::Healthy);
    }

    #[test]
    fn bracket_controls_follow_the_missing_module_action() {
        let die = files(&[(
            "sudo",
            "auth [success=1 default=die] pam_missing.so\nauth required pam_unix.so\n",
        )]);
        let s = run(&die, &["pam_unix.so"]);
        assert_eq!(s.state, PamConfigState::Broken);
        assert_eq!(s.faults[0].kind, PamFaultKind::MissingModule);

        let ignore = files(&[(
            "sudo",
            "auth [success=1 default=ignore] pam_missing.so\nauth required pam_unix.so\n",
        )]);
        let s = run(&ignore, &["pam_unix.so"]);
        assert_eq!(s.state, PamConfigState::Healthy);

        // module_unknown decides over default.
        let unknown_die = files(&[(
            "sudo",
            "auth [module_unknown=die default=ignore] pam_missing.so\nauth required pam_unix.so\n",
        )]);
        let s = run(&unknown_die, &["pam_unix.so"]);
        assert_eq!(s.state, PamConfigState::Broken);
    }

    #[test]
    fn dash_prefix_suppresses_logging_not_the_failure() {
        let f = files(&[(
            "login",
            "-session optional pam_missing.so\nsession required pam_unix.so\n",
        )]);
        let s = run(&f, &["pam_unix.so"]);
        assert_eq!(s.state, PamConfigState::Healthy);

        let f = files(&[(
            "login",
            "-session required pam_missing.so\nsession required pam_unix.so\n",
        )]);
        let s = run(&f, &["pam_unix.so"]);
        assert_eq!(s.state, PamConfigState::Broken);
    }

    #[test]
    fn missing_include_is_a_fault() {
        let f = files(&[("sshd", "@include common-auth\n")]);
        let s = run(&f, &[]);
        assert_eq!(s.state, PamConfigState::Broken);
        assert_eq!(s.faults[0].kind, PamFaultKind::MissingInclude);
        assert_eq!(s.faults[0].subject, "common-auth");
    }

    #[test]
    fn include_control_form_and_substack_resolve() {
        let f = files(&[
            ("sudo", "auth include system-auth\n"),
            ("system-auth", "auth required pam_unix.so\n"),
            ("su", "auth substack system-auth\n"),
        ]);
        let s = run(&f, &["pam_unix.so"]);
        assert_eq!(s.state, PamConfigState::Healthy);
    }

    #[test]
    fn missing_substack_is_a_fault() {
        let f = files(&[("su", "auth substack system-auth\n")]);
        let s = run(&f, &[]);
        assert_eq!(s.state, PamConfigState::Broken);
        assert_eq!(s.faults[0].kind, PamFaultKind::MissingInclude);
    }

    #[test]
    fn dangling_include_target_is_a_fault_unreadable_is_unknown() {
        let f = vec![
            ("sshd".to_string(), text("@include common-auth\n")),
            ("common-auth".to_string(), PamFileState::Dangling),
        ];
        let s = run(&f, &[]);
        assert_eq!(s.state, PamConfigState::Broken);
        assert_eq!(s.faults[0].kind, PamFaultKind::MissingInclude);

        let f = vec![
            ("sshd".to_string(), text("@include common-auth\n")),
            ("common-auth".to_string(), PamFileState::Unreadable),
        ];
        let s = run(&f, &[]);
        assert_eq!(s.state, PamConfigState::Unknown);
    }

    #[test]
    fn include_cycle_is_unknown_not_clean() {
        let f = files(&[
            ("login", "@include common-auth\n"),
            ("common-auth", "@include login\n"),
        ]);
        let s = run(&f, &[]);
        assert_eq!(s.state, PamConfigState::Unknown);
        assert!(s.detail.contains("cycle"), "{}", s.detail);
    }

    #[test]
    fn all_optional_missing_stack_is_an_empty_stack_fault() {
        let f = files(&[(
            "login",
            "auth optional pam_missing.so\nauth optional pam_also_missing.so\n",
        )]);
        let s = run(&f, &[]);
        assert_eq!(s.state, PamConfigState::Broken);
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.faults[0].kind, PamFaultKind::EmptyStack);
        assert_eq!(s.faults[0].subject, "auth");
        assert_eq!(s.faults[0].line, None);
    }

    #[test]
    fn empty_stack_through_an_include_is_caught() {
        let f = files(&[
            ("sshd", "@include common-auth\n"),
            ("common-auth", "auth optional pam_missing.so\n"),
        ]);
        let s = run(&f, &[]);
        assert_eq!(s.state, PamConfigState::Broken);
        assert_eq!(s.faults[0].kind, PamFaultKind::EmptyStack);
        assert_eq!(s.faults[0].file, "/etc/pam.d/sshd");
    }

    #[test]
    fn leftover_service_files_are_not_judged() {
        let f = files(&[
            ("login", "auth required pam_unix.so\n"),
            ("some-removed-service", "auth required pam_missing.so\n"),
        ]);
        let s = run(&f, &["pam_unix.so"]);
        assert_eq!(s.state, PamConfigState::Healthy);
    }

    #[test]
    fn no_sign_in_files_is_unknown() {
        let f = files(&[("some-service", "auth required pam_unix.so\n")]);
        let s = run(&f, &["pam_unix.so"]);
        assert_eq!(s.state, PamConfigState::Unknown);
    }

    #[test]
    fn missing_pam_d_is_unknown_with_the_layout_named() {
        let f: Vec<(String, PamFileState)> = Vec::new();
        let exists = |_: &str| false;
        let s = evaluate(&PamInput {
            pam_d_present: false,
            pam_conf_present: false,
            files: &f,
            module_dirs_found: true,
            module_exists: &exists,
        });
        assert_eq!(s.state, PamConfigState::Unknown);
        assert!(s.detail.contains("no /etc/pam.d folder"), "{}", s.detail);

        let s = evaluate(&PamInput {
            pam_d_present: false,
            pam_conf_present: true,
            files: &f,
            module_dirs_found: true,
            module_exists: &exists,
        });
        assert!(s.detail.contains("pam.conf"), "{}", s.detail);
    }

    #[test]
    fn bare_names_without_module_folders_are_unknown() {
        let f = files(&[("login", "auth required pam_unix.so\n")]);
        let s = run_no_dirs(&f, &["pam_unix.so"]);
        assert_eq!(s.state, PamConfigState::Unknown);
        assert!(s.detail.contains("module folder"), "{}", s.detail);
    }

    #[test]
    fn absolute_module_paths_judge_without_module_folders() {
        let f = files(&[(
            "login",
            "auth required /nix/store/abc-pam/lib/security/pam_unix.so\n",
        )]);
        let s = run_no_dirs(&f, &[]);
        assert_eq!(s.state, PamConfigState::Broken);
        assert_eq!(s.faults[0].kind, PamFaultKind::MissingModule);

        let exists = |_: &str| true;
        let s = evaluate(&PamInput {
            pam_d_present: true,
            pam_conf_present: false,
            files: &f,
            module_dirs_found: false,
            module_exists: &exists,
        });
        assert_eq!(s.state, PamConfigState::Healthy);
    }

    #[test]
    fn unreadable_judged_file_is_unknown() {
        let f = vec![("login".to_string(), PamFileState::Unreadable)];
        let s = run(&f, &[]);
        assert_eq!(s.state, PamConfigState::Unknown);
        assert!(s.detail.contains("could not be read"), "{}", s.detail);
    }

    #[test]
    fn unparsable_line_is_unknown_not_clean() {
        let f = files(&[(
            "login",
            "auth required pam_unix.so\nauth frobnicate pam_unix.so\n",
        )]);
        let s = run(&f, &["pam_unix.so"]);
        assert_eq!(s.state, PamConfigState::Unknown);
    }

    #[test]
    fn faults_cap_with_a_hidden_count() {
        let mut body = String::new();
        for n in 1..=13 {
            body.push_str(&format!("auth required pam_missing_{}.so\n", n));
        }
        let f = files(&[("login", &body)]);
        let s = run(&f, &[]);
        assert_eq!(s.state, PamConfigState::Broken);
        assert_eq!(s.faults.len(), MAX_FAULTS);
        assert_eq!(s.hidden_faults, 3);
        assert_eq!(s.fault_count(), 13);
    }

    #[test]
    fn hostile_module_names_are_sanitized_and_capped() {
        let long = format!("auth required /{}\u{7}.so\n", "a".repeat(300));
        let f = files(&[("login", &long)]);
        let s = run(&f, &[]);
        assert_eq!(s.state, PamConfigState::Broken);
        assert!(s.faults[0].subject.chars().count() <= 200);
        assert!(!s.faults[0].subject.contains('\u{7}'));
    }
}
