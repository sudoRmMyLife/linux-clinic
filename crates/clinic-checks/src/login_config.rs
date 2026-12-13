//! Account settings: sources and defaults that no
//! longer match the machine.
//!
//! Two files decide how accounts are found and how
//! new ones are made. `/etc/nsswitch.conf` names the
//! sources every program consults for the account
//! databases (passwd, group, shadow, gshadow), and
//! `/etc/login.defs` carries the defaults the account
//! tools apply to new accounts: id ranges, password
//! aging, umask and home mode, the encryption
//! method. Both go stale in silence: a directory
//! client is removed and its source stays on the
//! passwd line, an appended second passwd line
//! replaces the first instead of merging with it, an
//! id range is edited empty, a value is mistyped and
//! a built-in default quietly takes its place.
//! Sign-in and account creation then behave as if
//! the settings were other than written, and nothing
//! on the machine says so.
//!
//! The check scores the shared login-config summary
//! (see clinic-core's login_config module), which
//! judges only proven states: an account database
//! line with no colon or no sources, a database
//! written twice, an action clause the C library
//! cannot read, a source whose module file is gone,
//! a login.defs value its reader cannot honor, and
//! a range whose low end sits above its high end.
//! Other databases, unknown keys, and policy values
//! stay quiet, and a missing file means the working
//! defaults apply. States the evidence cannot prove
//! (a container, where the host owns the accounts, a
//! file that could not be read, a module layout that
//! cannot be seen) skip or count as unjudgeable with
//! the reason named.
//!
//! Report only, with the exact repair routes. Which
//! side is wrong (the setting, or the package that
//! was removed) is the owner's call, and a wrong
//! edit to the account sources can lock every
//! account out at once, so the clinic names each
//! fault, the routes to repair it, and how to prove
//! the result, and changes nothing.

use clinic_core::login_config::{collect_login_config, LoginConfigState, LoginConfigSummary};
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct LoginConfigCheck;

impl Check for LoginConfigCheck {
    fn id(&self) -> &'static str {
        "login-config"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        self.run_with(&collect_login_config())
    }
}

impl LoginConfigCheck {
    fn run_with(&self, summary: &LoginConfigSummary) -> CheckOutcome {
        match summary.state {
            LoginConfigState::Unknown => CheckOutcome::skipped(summary.detail.clone()),
            LoginConfigState::Healthy if summary.files_checked == 0 => {
                CheckOutcome::skipped(summary.detail.clone())
            }
            LoginConfigState::Healthy => CheckOutcome::clean(),
            LoginConfigState::Broken => {
                let count = summary.fault_count();
                let points = (2.5 + 0.5 * (count.saturating_sub(1) as f32)).min(4.5);
                let title = format!(
                    "Account settings that do not work as written: {} {}",
                    count,
                    if count == 1 { "fault" } else { "faults" }
                );
                let mut lines: Vec<String> = summary
                    .faults
                    .iter()
                    .map(|f| {
                        let at = match f.line {
                            Some(line) => format!("{} line {}", f.file, line),
                            None => f.file.clone(),
                        };
                        format!("{}: {}", at, f.detail)
                    })
                    .collect();
                if summary.hidden_faults > 0 {
                    lines.push(format!(
                        "...and {} more in the same state.",
                        summary.hidden_faults
                    ));
                }
                let explanation = format!(
                    "{}\n{}\n\
                     What these settings do: /etc/nsswitch.conf names the sources every program consults to find accounts (the local files, a directory service, systemd's dynamic users), and /etc/login.defs carries the defaults the account tools apply when accounts are created and passwords age. A fault above is a setting its reader cannot apply as written, so lookups try a source that is gone, a written line is replaced or ignored, or a built-in default quietly stands in for the value on the page. Accounts only a missing source knows are invisible, and new accounts draw ids, modes, and aging from ranges and values nobody chose.\n\
                     Repair routes, by kind: for a source whose module file is gone, decide which side is wrong: if the directory service is still meant to answer, reinstall its client package so the module returns; if the service is gone for good, remove the source from the line, keeping `files` so local accounts always resolve. For a database written twice, merge the sources you want onto one line and remove the other, because only the last line takes effect. For a line with no colon or no sources, write the line in full, such as `passwd: files`, or remove it so the defaults apply. For an action clause the C library cannot read, fix the spelling (the statuses are SUCCESS, NOTFOUND, UNAVAIL, and TRYAGAIN, and the actions are return, continue, and merge, as in `[!UNAVAIL=return]`), or remove the clause. For a login.defs value its reader cannot honor, write a value of the documented kind: a plain number for the id, retry, and rounds keys, yes or no for the switches, octal permissions such as 022 or 750 for UMASK, HOME_MODE, and TTYPERM, and a known method name for ENCRYPT_METHOD. For a range whose low end is above its high end, or a sub-id count larger than its range, widen the range or lower the count so the tools have ids to hand out. Then prove the repair: `getent passwd NAME` and `getent group NAME` should resolve a local account and, where a directory source is configured, a directory account, and prove new-account defaults on a throwaway account (`sudo useradd -m clinic-test`, check `id clinic-test` and the home folder mode, then `sudo userdel -r clinic-test`).\n\
                     These settings are read by every program that looks an account up and every tool that creates one, so each fault above means the machine has been finding and making accounts some other way than the files describe, however long they have sat there looking right. This is report only: the clinic does not edit these files itself, because a wrong edit to the account sources can lock every account out at once and whether the setting or the removed package is the wrong side is your call, so it names each fault and the exact route and changes nothing. Run the repair above, then run the checkup again to confirm every source names a module that exists and every default is a value its reader can apply.",
                    summary.detail,
                    lines.join("\n")
                );
                let reason = if count == 1 {
                    "1 account setting that does not work as written".to_string()
                } else {
                    format!("{} account setting faults", count)
                };
                let finding = Finding::new(
                    "login-config",
                    self.id(),
                    Family::Hygiene,
                    title,
                    explanation,
                    Severity::Medium,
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
    use clinic_core::login_config::{LoginConfigFault, LoginConfigFaultKind};

    fn summary(state: LoginConfigState, faults: Vec<LoginConfigFault>) -> LoginConfigSummary {
        LoginConfigSummary {
            state,
            faults,
            hidden_faults: 0,
            entries_checked: 6,
            files_checked: 2,
            unjudgeable: 0,
            detail: "detail".to_string(),
        }
    }

    fn fault(kind: LoginConfigFaultKind) -> LoginConfigFault {
        LoginConfigFault {
            kind,
            file: "/etc/nsswitch.conf".to_string(),
            line: Some(1),
            subject: Some("sss".to_string()),
            detail: "the passwd line names the sss source, but its module file is gone."
                .to_string(),
        }
    }

    #[test]
    fn healthy_configuration_is_clean_and_none_skips() {
        let check = LoginConfigCheck;
        let out = check.run_with(&summary(LoginConfigState::Healthy, vec![]));
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_none());

        let mut none = summary(LoginConfigState::Healthy, vec![]);
        none.files_checked = 0;
        let out = check.run_with(&none);
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_some());
    }

    #[test]
    fn unknown_skips_with_the_reason() {
        let out = LoginConfigCheck.run_with(&summary(LoginConfigState::Unknown, vec![]));
        assert!(out.findings.is_empty());
        assert_eq!(out.skipped.as_deref(), Some("detail"));
    }

    #[test]
    fn missing_module_is_medium_hygiene_report_only() {
        let out = LoginConfigCheck.run_with(&summary(
            LoginConfigState::Broken,
            vec![fault(LoginConfigFaultKind::MissingModule)],
        ));
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.family, Family::Hygiene);
        assert!(f.fix.is_none(), "report only, no fix plan");
        assert!(f.explanation.contains("getent passwd NAME"));
        assert!(f.explanation.contains("does not edit these files"));
        let deduction = f.deduction.as_ref().unwrap();
        assert_eq!(deduction.category, ScoreCategory::Hygiene);
        assert_eq!(deduction.points, 2.5);
    }

    #[test]
    fn points_grow_capped() {
        let faults: Vec<LoginConfigFault> = (0..12)
            .map(|_| fault(LoginConfigFaultKind::MissingModule))
            .collect();
        let out = LoginConfigCheck.run_with(&summary(LoginConfigState::Broken, faults));
        assert_eq!(out.findings[0].deduction.as_ref().unwrap().points, 4.5);
    }
}
