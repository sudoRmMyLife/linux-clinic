//! Sudo configuration: sudo rules sudo itself refuses.
//!
//! The accounts check scores what the account files say
//! and the system-files check scores who can change the
//! files that decide who is root, but nothing judged
//! whether the sudo rules still parse. Sudo refuses every
//! command when any rules file carries a syntax error, so
//! one line mistyped in a plain editor (visudo exists
//! precisely to catch it before saving) locks the owner
//! out of sudo while the machine otherwise looks fine.
//! The lock is usually discovered at the worst moment:
//! sudo is reached for to fix something else, and it
//! answers with a parse error. A missing /etc/sudoers
//! while sudo is installed, and permissions sudo rejects
//! on a file nobody else can write, close the same door.
//!
//! The check scores the shared sudo configuration summary
//! (see clinic-core's sudo_config module), whose judge is
//! visudo, sudo's own checker, run read-only. Only proven
//! states score: a syntax error visudo names by file and
//! line, a missing rules file, or a permission verdict in
//! the gap the system-files check cannot see. A rules
//! file writable by other accounts or owned by someone
//! else is scored by system-files, so it is not counted
//! twice here, and a state visudo could not judge (the
//! rules need administrator access to read, no sudo
//! installed) skips with the reason named.
//!
//! Report only, with the exact repair route. Editing the
//! sudo rules is the one edit that can lock the editor
//! out of the machine's administration, so the clinic
//! names each error and the visudo route (visudo checks
//! before saving and refuses to save a broken file) and
//! changes nothing. When sudo is already broken, the
//! route names the ways back in: a root shell through
//! `su -` or a recovery boot.

use clinic_core::firewall::in_container;
use clinic_core::sudo_config::{SudoConfigState, SudoConfigSummary, SudoErrorKind};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct SudoConfigCheck;

impl Check for SudoConfigCheck {
    fn id(&self) -> &'static str {
        "sudo-config"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        if in_container() {
            return CheckOutcome::skipped(
                "running in a container; the container image owns the sudo rules",
            );
        }
        let summary = clinic_core::sudo_config::collect_sudo_config();
        self.run_with(&summary)
    }
}

impl SudoConfigCheck {
    fn run_with(&self, summary: &SudoConfigSummary) -> CheckOutcome {
        match summary.state {
            SudoConfigState::Healthy => CheckOutcome::clean(),
            SudoConfigState::Unknown => CheckOutcome::skipped(summary.detail.clone()),
            SudoConfigState::Broken => {
                let count = summary.error_count();
                let has_syntax = summary
                    .errors
                    .iter()
                    .any(|e| e.kind == SudoErrorKind::Syntax);
                let has_missing = summary
                    .errors
                    .iter()
                    .any(|e| e.kind == SudoErrorKind::MissingFile);

                let points = if has_syntax {
                    (5.0 + 0.5 * (count.saturating_sub(1) as f32)).min(6.0)
                } else {
                    4.0
                };

                let title = if has_syntax {
                    format!(
                        "sudo refuses its own rules: {} syntax {}",
                        count,
                        if count == 1 { "error" } else { "errors" }
                    )
                } else if has_missing {
                    "sudo is installed but its rules file is missing".to_string()
                } else {
                    "sudo rejects the permissions on its rules file".to_string()
                };

                let mut lines: Vec<String> = summary
                    .errors
                    .iter()
                    .map(|e| {
                        let at = match e.line {
                            Some(line) => format!("{} line {}", e.file, line),
                            None => e.file.clone(),
                        };
                        format!("{}: {}", at, e.detail)
                    })
                    .collect();
                if summary.hidden_errors > 0 {
                    lines.push(format!(
                        "...and {} more. `visudo -c` lists them all.",
                        summary.hidden_errors
                    ));
                }

                let repair = if has_missing {
                    "Repair: recreate the rules with `visudo` (it creates /etc/sudoers with the right owner and mode and checks the rules before saving), or reinstall the sudo package, which restores the distribution's file. Then run `visudo -c` to confirm the rules parse, and test with `sudo -l` before relying on sudo again."
                } else if has_syntax {
                    "Repair: fix each error with `visudo` (for an included file, `visudo -f /etc/sudoers.d/NAME`). visudo parses the rules before saving and refuses to save a broken file, so the repair cannot make the lock worse. Never edit the sudo rules with a plain editor again; that is how this state happens. After saving, run `visudo -c` to confirm every file parses, then test with `sudo -l`."
                } else {
                    "Repair: set the mode sudo expects with `chmod 440 /etc/sudoers` from a root shell, then run `visudo -c` to confirm the rules parse and test with `sudo -l`."
                };

                let explanation = format!(
                    "{}\n{}\n{}\n\
                     Sudo reads these rules before every command it runs, and \
                     it refuses all of them while the rules do not parse, \
                     while its rules file is missing, or while the file's \
                     permissions are ones it rejects. Nothing else on the \
                     machine has to look wrong: accounts, services, and \
                     updates keep reporting as usual, so this scores even \
                     though the lock only shows when sudo is reached for. \
                     If sudo is already refusing, get a root shell first: \
                     `su -` with the root password where one is set, the \
                     provider's console on a rented server, or a recovery \
                     boot on a machine you can touch. This is report only: \
                     editing the sudo rules is the one edit that can lock \
                     the editor out of administering the machine, and the \
                     repair belongs in visudo, which checks before it \
                     saves. The clinic names each fault and the exact \
                     route and changes nothing. Run the repair above, then \
                     run the checkup again to confirm sudo accepts its \
                     rules.",
                    summary.detail,
                    lines.join("\n"),
                    repair
                );

                let reason = if has_syntax {
                    format!(
                        "{} syntax {} in the sudo rules",
                        count,
                        if count == 1 { "error" } else { "errors" }
                    )
                } else if has_missing {
                    "Missing /etc/sudoers with sudo installed".to_string()
                } else {
                    "sudo rejects the permissions on /etc/sudoers".to_string()
                };

                let finding = Finding::new(
                    "sudo-config",
                    self.id(),
                    Family::Hygiene,
                    title,
                    explanation,
                    Severity::High,
                )
                .with_deduction(Deduction::new(
                    ScoreCategory::Hygiene,
                    points,
                    reason,
                ));
                CheckOutcome::findings(vec![finding])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::sudo_config::SudoConfigError;

    fn summary(state: SudoConfigState, errors: Vec<SudoConfigError>) -> SudoConfigSummary {
        SudoConfigSummary {
            state,
            errors,
            hidden_errors: 0,
            detail: "detail".to_string(),
        }
    }

    fn syntax_error(file: &str, line: u64) -> SudoConfigError {
        SudoConfigError {
            kind: SudoErrorKind::Syntax,
            file: file.to_string(),
            line: Some(line),
            detail: format!(
                "visudo reports a syntax error at line {}: syntax error.",
                line
            ),
        }
    }

    #[test]
    fn healthy_state_is_clean_and_unknown_skips_with_its_reason() {
        let clean = SudoConfigCheck.run_with(&summary(SudoConfigState::Healthy, vec![]));
        assert!(clean.findings.is_empty());
        assert!(clean.skipped.is_none());

        let skipped = SudoConfigCheck.run_with(&summary(SudoConfigState::Unknown, vec![]));
        assert!(skipped.findings.is_empty());
        assert_eq!(skipped.skipped.as_deref(), Some("detail"));
    }

    #[test]
    fn one_syntax_error_scores_high_with_the_visudo_route() {
        let out = SudoConfigCheck.run_with(&summary(
            SudoConfigState::Broken,
            vec![syntax_error("/etc/sudoers", 7)],
        ));
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.deduction.as_ref().unwrap().points, 5.0);
        assert!(f.title.contains("1 syntax error"), "{}", f.title);
        assert!(
            f.explanation.contains("/etc/sudoers line 7"),
            "{}",
            f.explanation
        );
        assert!(f.explanation.contains("visudo -c"), "{}", f.explanation);
        assert!(f.explanation.contains("su -"), "{}", f.explanation);
        assert!(f.fix.is_none(), "report only: no fix plan");
    }

    #[test]
    fn syntax_points_grow_per_error_and_cap() {
        let out = SudoConfigCheck.run_with(&summary(
            SudoConfigState::Broken,
            vec![
                syntax_error("/etc/sudoers", 3),
                syntax_error("/etc/sudoers.d/extra", 1),
                syntax_error("/etc/sudoers.d/extra", 9),
            ],
        ));
        let f = &out.findings[0];
        assert_eq!(f.deduction.as_ref().unwrap().points, 6.0);
        assert!(
            f.explanation.contains("/etc/sudoers.d/extra line 1"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn missing_file_scores_high_with_the_recreate_route() {
        let out = SudoConfigCheck.run_with(&summary(
            SudoConfigState::Broken,
            vec![SudoConfigError {
                kind: SudoErrorKind::MissingFile,
                file: "/etc/sudoers".to_string(),
                line: None,
                detail: "sudo is installed but its rules file does not exist.".to_string(),
            }],
        ));
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.deduction.as_ref().unwrap().points, 4.0);
        assert!(f.title.contains("rules file is missing"), "{}", f.title);
        assert!(
            f.explanation.contains("reinstall the sudo package"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn bad_permissions_scores_high_with_the_chmod_route() {
        let out = SudoConfigCheck.run_with(&summary(
            SudoConfigState::Broken,
            vec![SudoConfigError {
                kind: SudoErrorKind::BadPermissions,
                file: "/etc/sudoers".to_string(),
                line: None,
                detail: "sudo rejects the permissions. Its mode is 644; sudo expects 440."
                    .to_string(),
            }],
        ));
        let f = &out.findings[0];
        assert_eq!(f.deduction.as_ref().unwrap().points, 4.0);
        assert!(f.title.contains("rejects the permissions"), "{}", f.title);
        assert!(f.explanation.contains("chmod 440"), "{}", f.explanation);
    }

    #[test]
    fn hidden_errors_are_named_beside_the_listed_ones() {
        let mut s = summary(
            SudoConfigState::Broken,
            vec![syntax_error("/etc/sudoers", 2)],
        );
        s.hidden_errors = 4;
        let out = SudoConfigCheck.run_with(&s);
        let f = &out.findings[0];
        assert!(f.title.contains("5 syntax errors"), "{}", f.title);
        assert!(f.explanation.contains("...and 4 more"), "{}", f.explanation);
    }
}
