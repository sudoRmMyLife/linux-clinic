//! Sudo configuration: will sudo still work when it is needed?
//!
//! Sudo reads its rules from /etc/sudoers and the files that
//! file includes, and it refuses every command when any of
//! those files carries a syntax error: one mistyped line,
//! saved with a plain editor instead of visudo, turns every
//! later `sudo` into a parse error. The machine keeps
//! running, the accounts check still reads who the rules
//! meant to grant, and nothing says the rules themselves no
//! longer parse until the owner reaches for sudo to fix
//! something else and finds the door locked. The same lock
//! closes when /etc/sudoers is missing while sudo is
//! installed, and when the file's permissions are ones sudo
//! rejects.
//!
//! The judge here is visudo, sudo's own checker: `visudo -c`
//! parses the rules exactly the way sudo does, included
//! files included, and names each error by file and line.
//! The clinic runs it read-only and classifies its verdict:
//!
//! - Syntax errors are broken, with the file and line of
//!   each one. Both the current `file:line:column` report
//!   shape and the older `parse error in ... near line N`
//!   shape parse.
//! - A missing /etc/sudoers while sudo is installed is
//!   broken: sudo finds no valid rules and refuses.
//! - Permissions sudo rejects ("bad permissions, should be
//!   mode 0440") are broken only in the gap the
//!   system-files check cannot see: a file readable by
//!   other accounts but not writable by them, owned by
//!   root. A writable file or a file owned by someone else
//!   is already scored by system-files, so here it reads
//!   as unknown instead of counting the same fault twice;
//!   visudo also stops at the permission verdict, so the
//!   rules themselves were not judged in that state.
//! - Everything that stops visudo from judging reads as
//!   unknown with the reason named: no sudo installed, no
//!   visudo, permission denied (reading the rules needs
//!   administrator access), a timeout, or warnings on an
//!   otherwise clean parse. Unknown never claims clean.
//!
//! The sudo-config check scores this summary; `clinic
//! users` carries the same summary next to the accounts
//! the rules grant rights to, so the tool and the checkup
//! never disagree.

use serde::{Deserialize, Serialize};

use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The users
/// report treats this exact text as "not collected".
pub const NOT_COLLECTED: &str = "Sudo configuration was not collected for this report.";

/// Most errors listed in the summary; the rest are counted
/// in `hidden_errors`.
const MAX_ERRORS: usize = 10;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SudoConfigState {
    /// visudo parsed the sudo rules with no error.
    Healthy,
    /// sudo will refuse commands: a syntax error, a
    /// missing rules file, or permissions sudo rejects.
    Broken,
    /// The rules could not be judged, or there is no sudo
    /// to judge.
    #[default]
    Unknown,
}

impl SudoConfigState {
    pub fn label(&self) -> &'static str {
        match self {
            SudoConfigState::Healthy => "healthy",
            SudoConfigState::Broken => "broken",
            SudoConfigState::Unknown => "could not be verified",
        }
    }
}

/// What kind of fault one error names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SudoErrorKind {
    /// visudo reports a syntax error in the rules.
    Syntax,
    /// /etc/sudoers does not exist while sudo is
    /// installed.
    MissingFile,
    /// Permissions sudo rejects on a file the
    /// system-files check does not already score.
    BadPermissions,
}

/// One proven fault in the sudo rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SudoConfigError {
    pub kind: SudoErrorKind,
    /// The file the error is in.
    pub file: String,
    /// The line visudo names. Null when it names none.
    pub line: Option<u64>,
    /// The fault in plain words.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SudoConfigSummary {
    pub state: SudoConfigState,
    /// Proven faults, in visudo's report order, at most
    /// 10.
    pub errors: Vec<SudoConfigError>,
    /// Faults beyond the cap.
    pub hidden_errors: usize,
    pub detail: String,
}

impl Default for SudoConfigSummary {
    fn default() -> Self {
        SudoConfigSummary {
            state: SudoConfigState::Unknown,
            errors: Vec::new(),
            hidden_errors: 0,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

impl SudoConfigSummary {
    /// Total proven faults, listed plus hidden.
    pub fn error_count(&self) -> usize {
        self.errors.len() + self.hidden_errors
    }

    fn healthy(detail: String) -> Self {
        SudoConfigSummary {
            state: SudoConfigState::Healthy,
            errors: Vec::new(),
            hidden_errors: 0,
            detail,
        }
    }

    fn unknown(detail: &str) -> Self {
        SudoConfigSummary {
            state: SudoConfigState::Unknown,
            errors: Vec::new(),
            hidden_errors: 0,
            detail: detail.to_string(),
        }
    }

    fn broken(mut errors: Vec<SudoConfigError>, detail: String) -> Self {
        let hidden_errors = errors.len().saturating_sub(MAX_ERRORS);
        errors.truncate(MAX_ERRORS);
        SudoConfigSummary {
            state: SudoConfigState::Broken,
            errors,
            hidden_errors,
            detail,
        }
    }
}

/// The /etc/sudoers facts the classification needs beyond
/// visudo's output: whether the file exists, and its mode
/// and owner when they could be read.
#[derive(Debug, Clone, Copy, Default)]
pub struct SudoersStat {
    pub exists: bool,
    pub mode: Option<u32>,
    pub uid: Option<u32>,
}

/// Collect the sudo configuration summary for the real
/// system.
pub fn collect_sudo_config() -> SudoConfigSummary {
    collect_with(
        sys::which("sudo"),
        sys::which("visudo"),
        sudoers_stat(),
        || sys::run_capture("visudo", &["-c"]),
    )
}

fn sudoers_stat() -> SudoersStat {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;

    match std::fs::metadata("/etc/sudoers") {
        Ok(meta) => SudoersStat {
            exists: true,
            mode: Some(meta.permissions().mode() & 0o7777),
            uid: Some(meta.uid()),
        },
        Err(_) => SudoersStat::default(),
    }
}

fn collect_with(
    sudo_present: bool,
    visudo_present: bool,
    stat: SudoersStat,
    run_visudo: impl Fn() -> Option<sys::CmdOutput>,
) -> SudoConfigSummary {
    if !sudo_present {
        return SudoConfigSummary::unknown(
            "sudo is not installed on this machine, so there are no sudo rules to judge.",
        );
    }
    if !stat.exists {
        return SudoConfigSummary::broken(
            vec![SudoConfigError {
                kind: SudoErrorKind::MissingFile,
                file: "/etc/sudoers".to_string(),
                line: None,
                detail: "sudo is installed but its rules file /etc/sudoers does not exist, so sudo finds no valid rules and refuses every command.".to_string(),
            }],
            "sudo is installed but /etc/sudoers is missing.".to_string(),
        );
    }
    if !visudo_present {
        return SudoConfigSummary::unknown(
            "visudo is not installed, so the sudo rules could not be checked the way sudo reads them.",
        );
    }
    match run_visudo() {
        Some(out) => classify_visudo(out.success, &out.stdout, &out.stderr, stat),
        None => SudoConfigSummary::unknown(
            "visudo -c could not be read (it did not finish in time), so the sudo rules are not judged.",
        ),
    }
}

/// Classify one `visudo -c` run. Pure over the captured
/// output plus the /etc/sudoers stat, so tests drive it
/// with visudo's real report shapes.
pub fn classify_visudo(
    success: bool,
    stdout: &str,
    stderr: &str,
    stat: SudoersStat,
) -> SudoConfigSummary {
    let syntax_errors = parse_syntax_errors(stderr);

    if !syntax_errors.is_empty() {
        let count = syntax_errors.len();
        return SudoConfigSummary::broken(
            syntax_errors,
            format!(
                "visudo reports {} syntax {} in the sudo rules, so sudo refuses every command until the rules parse again.",
                count,
                if count == 1 { "error" } else { "errors" }
            ),
        );
    }

    if success {
        let parsed = stdout
            .lines()
            .filter(|l| l.trim_end().ends_with(": parsed OK"))
            .count();
        let warnings: Vec<&str> = stderr
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if !warnings.is_empty() {
            // A clean exit with warnings means part of the
            // rules went unread (an included folder sudo
            // skips, a file it could not open). Claiming
            // healthy would overstate what was judged.
            return SudoConfigSummary::unknown(&format!(
                "visudo parsed the main sudo rules but reported a warning ({}), so part of the rules may not have been judged.",
                first_words(warnings[0])
            ));
        }
        if parsed == 0 {
            return SudoConfigSummary::unknown(
                "visudo finished without naming any parsed rules file, so the sudo rules are not judged.",
            );
        }
        return SudoConfigSummary::healthy(format!(
            "visudo parsed {} sudo rules {} with no error, so sudo accepts its configuration.",
            parsed,
            if parsed == 1 { "file" } else { "files" }
        ));
    }

    // visudo refused. Permission to read the rules comes
    // first: it is the common case for an unprivileged
    // checkup and proves nothing about the rules.
    if stderr.contains("Permission denied") {
        return SudoConfigSummary::unknown(
            "the sudo rules could not be read (reading them needs administrator access), so they are not judged. Run the checkup with sudo to judge them.",
        );
    }

    if let Some(line) = stderr
        .lines()
        .map(str::trim)
        .find(|l| l.contains("bad permissions") || l.contains("is owned by uid"))
    {
        return classify_bad_permissions(line, stat);
    }

    if stderr.contains("syntax error") {
        // A syntax verdict without a located error: the
        // verdict itself is the evidence.
        let first = stderr
            .lines()
            .map(str::trim)
            .find(|l| l.contains("syntax error"))
            .unwrap_or("syntax error");
        return SudoConfigSummary::broken(
            vec![SudoConfigError {
                kind: SudoErrorKind::Syntax,
                file: "/etc/sudoers".to_string(),
                line: None,
                detail: format!(
                    "visudo reports a syntax error in the sudo rules ({}), so sudo refuses every command until the rules parse again.",
                    first_words(first)
                ),
            }],
            "visudo reports a syntax error in the sudo rules.".to_string(),
        );
    }

    let first = stderr
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("visudo exited with an error");
    SudoConfigSummary::unknown(&format!(
        "visudo could not judge the sudo rules ({}), so they are not judged.",
        first_words(first)
    ))
}

/// visudo rejected the file's permissions or owner. When
/// the fault is one the system-files check already scores
/// (writable by group or everyone, or owned by someone
/// other than root), this summary stays unknown so the
/// fault is not counted twice; the readable-only gap,
/// which sudo also refuses, is broken here.
fn classify_bad_permissions(line: &str, stat: SudoersStat) -> SudoConfigSummary {
    let scored_elsewhere = match (stat.mode, stat.uid) {
        (Some(mode), Some(uid)) => mode & 0o022 != 0 || uid != 0,
        _ => false,
    };
    if scored_elsewhere {
        return SudoConfigSummary::unknown(
            "visudo will not judge the sudo rules while sudo rejects the rules file's permissions or owner; the system-files check scores that fault, and fixing it lets this check parse the rules.",
        );
    }
    let mode_text = stat
        .mode
        .map(|m| format!(" Its mode is {:o}; sudo expects 440.", m))
        .unwrap_or_default();
    SudoConfigSummary::broken(
        vec![SudoConfigError {
            kind: SudoErrorKind::BadPermissions,
            file: "/etc/sudoers".to_string(),
            line: None,
            detail: format!(
                "sudo rejects the permissions on /etc/sudoers ({}), so it refuses every command even though the rules themselves may be fine.{}",
                first_words(line),
                mode_text
            ),
        }],
        "sudo rejects the permissions on /etc/sudoers.".to_string(),
    )
}

/// Located syntax errors from visudo's stderr, in report
/// order. The current shape is `file:line:column: message`
/// followed by the offending line and a caret; the older
/// shape is `parse error in file near line N` beside a
/// `>>> file: syntax error near line N <<<` banner, which
/// is the same error twice, so only the parse-error line
/// counts.
fn parse_syntax_errors(stderr: &str) -> Vec<SudoConfigError> {
    let mut errors = Vec::new();
    for raw in stderr.lines() {
        let line = raw.trim();
        if let Some(error) = parse_located_error(line) {
            errors.push(error);
        } else if let Some(error) = parse_legacy_error(line) {
            errors.push(error);
        }
    }
    errors
}

fn parse_located_error(line: &str) -> Option<SudoConfigError> {
    // file:line:column: message. The file is a path, so it
    // carries a slash; the caret and source lines visudo
    // prints under the error never match this shape.
    let mut parts = line.splitn(4, ':');
    let file = parts.next()?;
    let line_no: u64 = parts.next()?.trim().parse().ok()?;
    let _column: u64 = parts.next()?.trim().parse().ok()?;
    let message = parts.next()?.trim();
    if !file.contains('/') || message.is_empty() {
        return None;
    }
    Some(SudoConfigError {
        kind: SudoErrorKind::Syntax,
        file: clean(file),
        line: Some(line_no),
        detail: format!(
            "visudo reports a syntax error at line {}: {}.",
            line_no,
            clean(message)
        ),
    })
}

fn parse_legacy_error(line: &str) -> Option<SudoConfigError> {
    let rest = line.strip_prefix("parse error in ")?;
    let (file, tail) = rest.split_once(" near line ")?;
    let line_no: u64 = tail.trim().trim_end_matches(['<', ' ']).parse().ok()?;
    if !file.contains('/') {
        return None;
    }
    Some(SudoConfigError {
        kind: SudoErrorKind::Syntax,
        file: clean(file),
        line: Some(line_no),
        detail: format!(
            "visudo reports a syntax error at line {} of this file.",
            line_no
        ),
    })
}

/// Display-safe text from visudo output: control
/// characters stripped by the shared sanitizer, length
/// capped so a hostile file name cannot flood the report.
fn clean(text: &str) -> String {
    let cleaned = sys::sanitize_display(text);
    cleaned.chars().take(200).collect()
}

fn first_words(text: &str) -> String {
    let cleaned = clean(text);
    let mut words: Vec<&str> = cleaned.split_whitespace().collect();
    words.truncate(12);
    words.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stat(mode: u32, uid: u32) -> SudoersStat {
        SudoersStat {
            exists: true,
            mode: Some(mode),
            uid: Some(uid),
        }
    }

    #[test]
    fn clean_parse_is_healthy_with_the_file_count() {
        let s = classify_visudo(
            true,
            "/etc/sudoers: parsed OK\n/etc/sudoers.d/README: parsed OK\n",
            "",
            stat(0o440, 0),
        );
        assert_eq!(s.state, SudoConfigState::Healthy);
        assert!(s.detail.contains("2 sudo rules files"), "{}", s.detail);
    }

    #[test]
    fn located_syntax_error_names_file_and_line() {
        let s = classify_visudo(
            false,
            "",
            "/etc/sudoers:2:9: syntax error\nthis is broken\n        ^~~~~~\n",
            stat(0o440, 0),
        );
        assert_eq!(s.state, SudoConfigState::Broken);
        assert_eq!(s.errors.len(), 1);
        assert_eq!(s.errors[0].kind, SudoErrorKind::Syntax);
        assert_eq!(s.errors[0].file, "/etc/sudoers");
        assert_eq!(s.errors[0].line, Some(2));
    }

    #[test]
    fn included_file_error_is_attributed_to_that_file() {
        let s = classify_visudo(
            false,
            "",
            "/etc/sudoers.d/extra:1:11: syntax error\nbogus line\n          ^\n",
            stat(0o440, 0),
        );
        assert_eq!(s.state, SudoConfigState::Broken);
        assert_eq!(s.errors[0].file, "/etc/sudoers.d/extra");
        assert_eq!(s.errors[0].line, Some(1));
    }

    #[test]
    fn legacy_parse_error_shape_counts_once() {
        let s = classify_visudo(
            false,
            "",
            ">>> /etc/sudoers: syntax error near line 5 <<<\nparse error in /etc/sudoers near line 5\n",
            stat(0o440, 0),
        );
        assert_eq!(s.state, SudoConfigState::Broken);
        assert_eq!(s.errors.len(), 1);
        assert_eq!(s.errors[0].line, Some(5));
    }

    #[test]
    fn permission_denied_is_unknown_not_broken() {
        let s = classify_visudo(
            false,
            "",
            "visudo: unable to open /etc/sudoers: Permission denied\n",
            stat(0o440, 0),
        );
        assert_eq!(s.state, SudoConfigState::Unknown);
        assert!(s.detail.contains("administrator access"), "{}", s.detail);
    }

    #[test]
    fn readable_only_mode_gap_is_broken() {
        let s = classify_visudo(
            false,
            "",
            "/etc/sudoers: bad permissions, should be mode 0440\n",
            stat(0o644, 0),
        );
        assert_eq!(s.state, SudoConfigState::Broken);
        assert_eq!(s.errors[0].kind, SudoErrorKind::BadPermissions);
        assert!(
            s.errors[0].detail.contains("mode is 644"),
            "{}",
            s.errors[0].detail
        );
    }

    #[test]
    fn writable_mode_stays_unknown_for_system_files_to_score() {
        let s = classify_visudo(
            false,
            "",
            "/etc/sudoers: bad permissions, should be mode 0440\n",
            stat(0o664, 0),
        );
        assert_eq!(s.state, SudoConfigState::Unknown);
        assert!(s.detail.contains("system-files"), "{}", s.detail);
    }

    #[test]
    fn wrong_owner_stays_unknown_for_system_files_to_score() {
        let s = classify_visudo(
            false,
            "",
            "sudo: /etc/sudoers is owned by uid 1000, should be 0\n",
            stat(0o440, 1000),
        );
        assert_eq!(s.state, SudoConfigState::Unknown);
    }

    #[test]
    fn clean_exit_with_a_warning_is_unknown() {
        let s = classify_visudo(
            true,
            "/etc/sudoers: parsed OK\n",
            "visudo: /etc/sudoers.d is owned by gid 0, should be 4294967295\n",
            stat(0o440, 0),
        );
        assert_eq!(s.state, SudoConfigState::Unknown);
        assert!(s.detail.contains("warning"), "{}", s.detail);
    }

    #[test]
    fn clean_exit_without_a_parsed_file_is_unknown() {
        let s = classify_visudo(true, "", "", stat(0o440, 0));
        assert_eq!(s.state, SudoConfigState::Unknown);
    }

    #[test]
    fn unlocated_syntax_verdict_is_still_broken() {
        let s = classify_visudo(
            false,
            "",
            "sudo: syntax error in sudoers file\n",
            stat(0o440, 0),
        );
        assert_eq!(s.state, SudoConfigState::Broken);
        assert_eq!(s.errors[0].line, None);
    }

    #[test]
    fn unrecognized_refusal_is_unknown_with_its_words() {
        let s = classify_visudo(
            false,
            "",
            "visudo: something else went wrong\n",
            stat(0o440, 0),
        );
        assert_eq!(s.state, SudoConfigState::Unknown);
        assert!(s.detail.contains("something else"), "{}", s.detail);
    }

    #[test]
    fn missing_sudoers_with_sudo_installed_is_broken() {
        let s = collect_with(true, true, SudoersStat::default(), || {
            panic!("visudo must not run when the file is missing")
        });
        assert_eq!(s.state, SudoConfigState::Broken);
        assert_eq!(s.errors[0].kind, SudoErrorKind::MissingFile);
    }

    #[test]
    fn no_sudo_installed_is_unknown() {
        let s = collect_with(false, false, SudoersStat::default(), || {
            panic!("visudo must not run without sudo")
        });
        assert_eq!(s.state, SudoConfigState::Unknown);
        assert!(s.detail.contains("not installed"), "{}", s.detail);
    }

    #[test]
    fn sudo_without_visudo_is_unknown() {
        let s = collect_with(true, false, stat(0o440, 0), || {
            panic!("visudo must not run when absent")
        });
        assert_eq!(s.state, SudoConfigState::Unknown);
        assert!(s.detail.contains("visudo is not installed"), "{}", s.detail);
    }

    #[test]
    fn visudo_timeout_is_unknown() {
        let s = collect_with(true, true, stat(0o440, 0), || None);
        assert_eq!(s.state, SudoConfigState::Unknown);
        assert!(s.detail.contains("did not finish"), "{}", s.detail);
    }

    #[test]
    fn many_errors_cap_with_a_hidden_count() {
        let mut stderr = String::new();
        for n in 1..=13 {
            stderr.push_str(&format!("/etc/sudoers:{}:1: syntax error\n", n));
        }
        let s = classify_visudo(false, "", &stderr, stat(0o440, 0));
        assert_eq!(s.state, SudoConfigState::Broken);
        assert_eq!(s.errors.len(), MAX_ERRORS);
        assert_eq!(s.hidden_errors, 3);
        assert_eq!(s.error_count(), 13);
    }

    #[test]
    fn hostile_file_names_are_sanitized_and_capped() {
        let long = format!("/{}\u{7}:1:1: syntax error\n", "a".repeat(300));
        let s = classify_visudo(false, "", &long, stat(0o440, 0));
        assert_eq!(s.state, SudoConfigState::Broken);
        assert!(s.errors[0].file.chars().count() <= 200);
        assert!(!s.errors[0].file.contains('\u{7}'));
    }
}
