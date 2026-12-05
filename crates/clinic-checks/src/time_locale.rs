//! Time and locale sanity: the settings every program quietly trusts.
//!
//! A wrong clock breaks TLS certificates, two-factor codes, and log
//! ordering. A timezone that points at a missing zone file makes
//! programs fall back to UTC without saying so. A configured locale
//! that was never generated makes programs print "Cannot set LC_ALL"
//! warnings and fall back to the C locale, which changes sorting,
//! dates, and character handling. None of these announce themselves
//! clearly, which is why they belong in a checkup.
//!
//! The rules stay conservative, because containers and deliberate
//! setups must not raise alarms:
//!
//! - A missing `/etc/localtime` alone is not a finding. Containers
//!   often run without one. A dangling symlink is a finding: someone
//!   set a timezone and the file it names is gone.
//! - Clock synchronization is only flagged when the clock is not
//!   synchronized and no NTP service is running. "Not synchronized
//!   yet" with NTP active is a normal state right after boot or
//!   without network, so it stays quiet.
//! - The C and POSIX locales are always available and never flagged.
//!   A configured locale is only flagged when `locale -a` proves it
//!   was never generated, with lenient matching for codeset spelling
//!   (`en_US.UTF-8` matches the generated `en_US.utf8`).
//! - The RTC-in-local-time note is Low severity and report only:
//!   dual-boot machines sometimes set it deliberately, and changing
//!   it affects the other operating system too.
//!
//! The one fix offered turns NTP on with `timedatectl set-ntp true`
//! and undoes with `set-ntp false`. Everything else is report only
//! with the exact command a person would run, because timezone and
//! locale choices are deliberate settings the clinic should not
//! guess at.

use std::path::Path;

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, DistroFamily, Family, Finding, FixPlan, FixStep,
    Safety, ScoreCategory, Severity,
};

pub struct TimeLocaleCheck;

impl Check for TimeLocaleCheck {
    fn id(&self) -> &'static str {
        "time-locale"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let timedatectl = sys::run_capture("timedatectl", &[])
            .filter(|o| o.success)
            .map(|o| o.stdout);
        let generated = sys::run_capture("locale", &["-a"])
            .filter(|o| o.success)
            .map(|o| o.stdout);
        let env: Vec<(String, String)> = ["LC_ALL", "LANG"]
            .iter()
            .filter_map(|key| std::env::var(key).ok().map(|v| (key.to_string(), v)))
            .collect();
        evaluate(
            Path::new("/"),
            timedatectl.as_deref(),
            generated.as_deref(),
            &env,
            ctx.distro.family,
        )
    }
}

/// What `timedatectl` reported, when it could be read.
#[derive(Debug, Default, PartialEq)]
struct TimedatectlInfo {
    zone: Option<String>,
    synchronized: Option<bool>,
    ntp_active: Option<bool>,
    rtc_local: Option<bool>,
}

fn evaluate(
    root: &Path,
    timedatectl_text: Option<&str>,
    generated_text: Option<&str>,
    env: &[(String, String)],
    distro_family: DistroFamily,
) -> CheckOutcome {
    let mut findings: Vec<Finding> = Vec::new();
    let mut saw_evidence = false;

    // Timezone from the filesystem.
    let localtime = localtime_state(root);
    if localtime.present {
        saw_evidence = true;
    }
    let etc_timezone = read_trimmed_file(&root.join("etc/timezone"))
        .map(|v| clean_value(&v))
        .filter(|v| !v.is_empty());
    if etc_timezone.is_some() {
        saw_evidence = true;
    }
    let zoneinfo = root.join("usr/share/zoneinfo");

    if localtime.dangling {
        findings.push(tz_broken_finding(&localtime));
    } else if let Some(named) = &etc_timezone {
        if is_plausible_zone_name(named) && !zone_file_exists(&zoneinfo, named) {
            findings.push(tz_named_missing_finding(named));
        } else if let Some(effective) = &localtime.zone {
            if named != effective {
                findings.push(tz_mismatch_finding(named, effective));
            }
        }
    }

    // Clock state from timedatectl.
    if let Some(text) = timedatectl_text {
        saw_evidence = true;
        let info = parse_timedatectl(text);
        if info.synchronized == Some(false) && info.ntp_active == Some(false) {
            findings.push(clock_unsynced_finding());
        }
        if info.rtc_local == Some(true) {
            findings.push(rtc_local_finding());
        }
        // timedatectl reporting no zone while a localtime symlink
        // exists means the symlink target could not be read as a
        // zone. The dangling case is already covered above; this
        // covers a symlink to a file that is not a zone file.
        if info.zone.is_none() && localtime.present && !localtime.dangling {
            findings.push(tz_unreadable_finding());
        }
    }

    // Locale configuration against the generated list. Alpine is
    // exempt: musl does not generate locales the glibc way, and its
    // `locale -a` list is not comparable, so judging Alpine by it
    // would raise false alarms.
    if distro_family != DistroFamily::Alpine {
        if let Some(generated) = generated_text {
            saw_evidence = true;
            let configured = configured_locales(root, env);
            let missing: Vec<&ConfiguredLocale> = configured
                .iter()
                .filter(|c| !locale_is_generated(&c.value, generated))
                .collect();
            if !missing.is_empty() {
                findings.push(locale_missing_finding(&missing, distro_family));
            }
        }
    }

    if findings.is_empty() {
        if saw_evidence {
            CheckOutcome::clean()
        } else {
            CheckOutcome::skipped("time and locale settings could not be read")
        }
    } else {
        CheckOutcome::findings(findings)
    }
}

#[derive(Debug, Default)]
struct LocaltimeState {
    present: bool,
    dangling: bool,
    /// Zone name taken from the symlink target, when it points into
    /// a zoneinfo directory.
    zone: Option<String>,
    /// Display text of the symlink target, for the broken finding.
    target_text: String,
}

fn localtime_state(root: &Path) -> LocaltimeState {
    let path = root.join("etc/localtime");
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(_) => return LocaltimeState::default(),
    };
    if !meta.file_type().is_symlink() {
        // A regular file (some installers copy the zone file). It
        // works, and its zone name cannot be read from the path.
        return LocaltimeState {
            present: true,
            ..Default::default()
        };
    }
    let target = match std::fs::read_link(&path) {
        Ok(t) => t,
        Err(_) => {
            return LocaltimeState {
                present: true,
                ..Default::default()
            }
        }
    };
    let resolved = if target.is_absolute() {
        // Re-root absolute targets so tests can point at a fixture.
        // On the real system root is "/", so this is the target.
        root.join(target.strip_prefix("/").unwrap_or(&target))
    } else {
        root.join("etc").join(&target)
    };
    let zone = zone_name_from_path(&target);
    LocaltimeState {
        present: true,
        dangling: std::fs::metadata(&resolved).is_err(),
        zone,
        target_text: clean_value(&target.display().to_string()),
    }
}

/// The zone name in a path like `/usr/share/zoneinfo/Asia/Tehran`:
/// everything after the `zoneinfo` component.
fn zone_name_from_path(path: &Path) -> Option<String> {
    let parts: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    let idx = parts.iter().position(|p| p == "zoneinfo")?;
    let name = parts[idx + 1..].join("/");
    if is_plausible_zone_name(&name) {
        Some(name)
    } else {
        None
    }
}

/// Zone names are relative paths of plain characters. Anything else
/// (parent references, absolute paths, odd bytes) is not a zone name
/// the clinic should repeat back or join onto a directory.
fn is_plausible_zone_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('/')
        && !name.split('/').any(|part| part == ".." || part.is_empty())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '.' | '/'))
}

fn zone_file_exists(zoneinfo: &Path, name: &str) -> bool {
    // Without a zoneinfo directory there is nothing to check
    // against; assume the name is fine rather than alarm.
    if !zoneinfo.is_dir() {
        return true;
    }
    zoneinfo.join(name).is_file()
}

fn parse_timedatectl(text: &str) -> TimedatectlInfo {
    let mut info = TimedatectlInfo::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        match key.as_str() {
            "time zone" => {
                let name = value.split_whitespace().next().unwrap_or("");
                if !name.is_empty() && name != "n/a" {
                    info.zone = Some(name.to_string());
                }
            }
            "system clock synchronized" | "ntp synchronized" => {
                info.synchronized = parse_yes_no(value);
            }
            "ntp service" => {
                info.ntp_active = match value.to_ascii_lowercase().as_str() {
                    "active" => Some(true),
                    "inactive" => Some(false),
                    _ => None,
                };
            }
            "network time on" | "ntp enabled" => {
                info.ntp_active = parse_yes_no(value);
            }
            "rtc in local tz" => {
                info.rtc_local = parse_yes_no(value);
            }
            _ => {}
        }
    }
    info
}

fn parse_yes_no(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" => Some(true),
        "no" | "false" => Some(false),
        _ => None,
    }
}

#[derive(Debug)]
struct ConfiguredLocale {
    value: String,
    source: String,
}

/// Locale values the system is configured to use: the process
/// environment (the user's session) and the system locale files.
/// The C family is always available and is left out.
fn configured_locales(root: &Path, env: &[(String, String)]) -> Vec<ConfiguredLocale> {
    let mut out: Vec<ConfiguredLocale> = Vec::new();
    let mut push = |value: &str, source: &str| {
        let value = clean_value(value);
        if value.is_empty() || is_always_available_locale(&value) {
            return;
        }
        if out.iter().any(|c: &ConfiguredLocale| c.value == value) {
            return;
        }
        out.push(ConfiguredLocale {
            value,
            source: source.to_string(),
        });
    };
    for (key, value) in env {
        if key == "LC_ALL" || key == "LANG" {
            push(value, &format!("the {} environment variable", key));
        }
    }
    for (file, source) in [
        ("etc/locale.conf", "/etc/locale.conf"),
        ("etc/default/locale", "/etc/default/locale"),
    ] {
        if let Some(text) = read_trimmed_file(&root.join(file)) {
            for line in text.lines() {
                let Some((key, value)) = line.split_once('=') else {
                    continue;
                };
                let key = key.trim();
                if key == "LANG" || key == "LC_ALL" {
                    push(value, source);
                }
            }
        }
    }
    out
}

/// The C and POSIX locales ship inside the C library itself, so
/// they exist whether or not `locale -a` lists them.
fn is_always_available_locale(value: &str) -> bool {
    matches!(normalize_locale(value).as_str(), "c" | "posix" | "cutf8")
}

/// Lowercase alphanumeric form: `en_US.UTF-8` and `en_US.utf8`
/// both become `enusutf8`.
fn normalize_locale(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Split a locale name into (language and territory, codeset,
/// modifier), each normalized. `de_DE.iso885915@euro` becomes
/// ("dede", "iso885915", "euro").
fn locale_parts(value: &str) -> (String, String, String) {
    let (before_modifier, modifier) = match value.split_once('@') {
        Some((b, m)) => (b, m),
        None => (value, ""),
    };
    let (base, codeset) = match before_modifier.split_once('.') {
        Some((b, c)) => (b, c),
        None => (before_modifier, ""),
    };
    (
        normalize_locale(base),
        normalize_locale(codeset),
        normalize_locale(modifier),
    )
}

/// True when the generated list contains the configured locale.
/// Matching is lenient about codeset spelling, and a configured
/// locale without a codeset accepts any generated codeset for the
/// same language, territory, and modifier. A false alarm here
/// would send someone regenerating locales that already work.
fn locale_is_generated(configured: &str, generated_text: &str) -> bool {
    let (base, codeset, modifier) = locale_parts(configured);
    generated_text.lines().any(|line| {
        let (g_base, g_codeset, g_modifier) = locale_parts(line.trim());
        g_base == base && g_modifier == modifier && (codeset.is_empty() || g_codeset == codeset)
    })
}

fn tz_broken_finding(localtime: &LocaltimeState) -> Finding {
    let target = if localtime.target_text.is_empty() {
        "a zone file that does not exist".to_string()
    } else {
        format!("{}, which does not exist", localtime.target_text)
    };
    Finding::new(
        "time-locale-tz-broken",
        "time-locale",
        Family::Hygiene,
        "The system timezone points at a missing zone file".to_string(),
        format!(
            "/etc/localtime is a link to {}. Programs that cannot read \
             the zone file quietly fall back to UTC, so clocks, logs, \
             and scheduled jobs run on the wrong time without any \
             error. The clinic offers no automatic fix, because the \
             right timezone is your choice. Set it again with \
             `sudo timedatectl set-timezone <zone>` (for example \
             Asia/Tehran), or reinstall the tzdata package if zone \
             files are missing.",
            target
        ),
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        3.0,
        "/etc/localtime points at a missing zone file".to_string(),
    ))
}

fn tz_named_missing_finding(named: &str) -> Finding {
    Finding::new(
        "time-locale-tz-broken",
        "time-locale",
        Family::Hygiene,
        format!("/etc/timezone names a zone that does not exist: {}", named),
        format!(
            "/etc/timezone says {}, but there is no matching zone \
             file under /usr/share/zoneinfo. Tools that read \
             /etc/timezone cannot resolve it and fall back to UTC or \
             fail outright. The clinic offers no automatic fix, \
             because the right timezone is your choice. Set it again \
             with `sudo timedatectl set-timezone <zone>`, and check \
             the spelling against `timedatectl list-timezones`.",
            named
        ),
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        3.0,
        format!("/etc/timezone names missing zone {}", named),
    ))
}

fn tz_unreadable_finding() -> Finding {
    Finding::new(
        "time-locale-tz-broken",
        "time-locale",
        Family::Hygiene,
        "The system timezone file cannot be read as a zone".to_string(),
        "/etc/localtime exists, but timedatectl cannot read a \
         timezone from it. Programs that need the local zone fall \
         back to UTC without saying so, so clocks, logs, and \
         scheduled jobs can run on the wrong time. The clinic \
         offers no automatic fix, because the right timezone is \
         your choice. Set it again with \
         `sudo timedatectl set-timezone <zone>` (for example \
         Asia/Tehran)."
            .to_string(),
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        3.0,
        "/etc/localtime cannot be read as a timezone".to_string(),
    ))
}

fn tz_mismatch_finding(named: &str, effective: &str) -> Finding {
    Finding::new(
        "time-locale-tz-mismatch",
        "time-locale",
        Family::Hygiene,
        format!("Timezone files disagree: {} against {}", named, effective),
        format!(
            "/etc/timezone says {}, but /etc/localtime points at {}. \
             Most programs follow /etc/localtime, while some scripts \
             and installers read /etc/timezone, so the two groups \
             disagree about the local time. The clinic offers no \
             automatic fix, because which one is right is your call. \
             Running `sudo timedatectl set-timezone {}` rewrites \
             both to the zone already in effect.",
            named, effective, effective
        ),
        Severity::Low,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        1.0,
        format!(
            "/etc/timezone ({}) disagrees with /etc/localtime ({})",
            named, effective
        ),
    ))
}

fn clock_unsynced_finding() -> Finding {
    let fix = FixPlan::new(
        "Turn on network time synchronization",
        Safety::Confirm,
        vec![FixStep::Command {
            program: "timedatectl".into(),
            args: vec!["set-ntp".into(), "true".into()],
            sudo: true,
            description: "Enable NTP so the clock stays synchronized".into(),
            undo: Some(Box::new(FixStep::Command {
                program: "timedatectl".into(),
                args: vec!["set-ntp".into(), "false".into()],
                sudo: true,
                description: "Turn NTP back off".into(),
                undo: None,
            })),
        }],
    )
    .with_warning(
        "If the clock is far off, the first correction can step it \
         by minutes or more. Running jobs that compare timestamps \
         may notice the jump. Undo turns NTP back off; it does not \
         move the clock back.",
    );
    Finding::new(
        "time-locale-clock-unsynced",
        "time-locale",
        Family::Hygiene,
        "The system clock is not synchronized and NTP is off".to_string(),
        "timedatectl reports that the clock is not synchronized and \
         no NTP service is running, so the clock drifts on its own. \
         A clock that is off by minutes breaks TLS certificates and \
         two-factor codes, and log timestamps stop lining up across \
         machines. The fix turns NTP on, which keeps the clock \
         correct from then on. If you run a different time daemon \
         on purpose, decline the fix and check that daemon instead."
            .to_string(),
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        3.0,
        "Clock not synchronized, NTP service inactive".to_string(),
    ))
    .with_fix(fix)
}

fn rtc_local_finding() -> Finding {
    Finding::new(
        "time-locale-rtc-local",
        "time-locale",
        Family::Hygiene,
        "The hardware clock is kept in local time".to_string(),
        "The RTC (hardware clock) is set to local time instead of \
         UTC. On a machine that only runs Linux this can make the \
         clock jump by an hour at daylight-saving changes, because \
         two pieces of software each try to apply the shift. On \
         dual-boot machines this setting is sometimes deliberate, \
         so the clinic offers no automatic fix. If this machine \
         does not dual-boot with Windows, \
         `sudo timedatectl set-local-rtc 0` switches the hardware \
         clock to UTC, the usual Linux setup."
            .to_string(),
        Severity::Low,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        1.0,
        "Hardware clock kept in local time".to_string(),
    ))
}

fn locale_missing_finding(missing: &[&ConfiguredLocale], family: DistroFamily) -> Finding {
    let list = missing
        .iter()
        .map(|c| format!("{} (from {})", c.value, c.source))
        .collect::<Vec<_>>()
        .join(", ");
    let first = &missing[0].value;
    let guidance = match family {
        DistroFamily::Debian => format!(
            "Generate it with `sudo locale-gen {}` (the locales \
             package provides that command), then start a new \
             session.",
            first
        ),
        DistroFamily::Arch => format!(
            "Uncomment the {} line in /etc/locale.gen, run \
             `sudo locale-gen`, then start a new session.",
            first
        ),
        DistroFamily::Fedora => {
            let lang = first.split(['_', '.']).next().unwrap_or("en");
            format!(
                "Install the language pack with \
                 `sudo dnf install glibc-langpack-{}`, then start a \
                 new session.",
                lang
            )
        }
        DistroFamily::Suse => "Install the locale data with \
             `sudo zypper install glibc-locale`, then start a new \
             session. (openSUSE ships locales precompiled; there is \
             no locale-gen step.)"
            .to_string(),
        // Alpine never reaches this finding (see evaluate), but the
        // match stays exhaustive.
        DistroFamily::Alpine | DistroFamily::Unknown => format!(
            "Generate the {} locale with your distro's locale \
             tool, then start a new session.",
            first
        ),
    };
    Finding::new(
        "time-locale-locale-missing",
        "time-locale",
        Family::Hygiene,
        format!("Configured locale is not generated: {}", first),
        format!(
            "The system is configured to use {}, but `locale -a` \
             shows that locale was never generated. Programs fall \
             back to the C locale instead, which prints \"Cannot \
             set LC_ALL to default locale\" warnings and changes \
             sorting, date formats, and character handling. The \
             clinic offers no automatic fix, because generating \
             locales differs per distro and the choice of locale \
             is yours. {}",
            list, guidance
        ),
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Hygiene,
        3.0,
        format!("Configured locale {} is not generated", first),
    ))
}

fn read_trimmed_file(path: &Path) -> Option<String> {
    sys::read_capped(path, 8192).map(|s| s.trim().to_string())
}

/// Trim whitespace and surrounding quotes, cap the length, and
/// strip anything that could disturb a terminal. Values here come
/// from system files and the environment, so they are display text,
/// never trusted input.
fn clean_value(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    sys::sanitize_display(&trimmed.chars().take(128).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    const GENERATED: &str = "C\nC.utf8\nPOSIX\nen_US.utf8\nfa_IR.utf8\n";

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(root.join("usr/share/zoneinfo/Asia")).unwrap();
        fs::write(root.join("usr/share/zoneinfo/Asia/Tehran"), "zone").unwrap();
        fs::write(root.join("usr/share/zoneinfo/UTC"), "zone").unwrap();
        (tmp, root)
    }

    fn link_localtime(root: &Path, target: &str) {
        std::os::unix::fs::symlink(target, root.join("etc/localtime")).unwrap();
    }

    fn run(
        root: &Path,
        timedatectl: Option<&str>,
        generated: Option<&str>,
        env: &[(&str, &str)],
    ) -> CheckOutcome {
        let env: Vec<(String, String)> = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        evaluate(root, timedatectl, generated, &env, DistroFamily::Debian)
    }

    #[test]
    fn healthy_system_is_clean() {
        let (_tmp, root) = fixture();
        link_localtime(&root, "/usr/share/zoneinfo/Asia/Tehran");
        fs::write(root.join("etc/timezone"), "Asia/Tehran\n").unwrap();
        let tdc = "               Time zone: Asia/Tehran (+0330, +0330)\n\
                   System clock synchronized: yes\n\
                   NTP service: active\n\
                   RTC in local TZ: no\n";
        let outcome = run(
            &root,
            Some(tdc),
            Some(GENERATED),
            &[("LANG", "en_US.UTF-8")],
        );
        assert!(outcome.findings.is_empty(), "{:?}", outcome.findings);
        assert!(outcome.skipped.is_none());
    }

    #[test]
    fn container_without_localtime_is_quiet() {
        let (_tmp, root) = fixture();
        let outcome = run(&root, None, Some(GENERATED), &[("LANG", "C.UTF-8")]);
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.is_none());
    }

    #[test]
    fn alpine_locale_list_is_not_judged() {
        // musl's `locale -a` is not comparable to glibc's generated
        // list, so a configured locale missing from it must not
        // raise the locale finding on Alpine. The same setup on
        // Debian does raise it.
        let (_tmp, root) = fixture();
        link_localtime(&root, "/usr/share/zoneinfo/Asia/Tehran");
        let env = vec![("LANG".to_string(), "de_DE.UTF-8".to_string())];
        let alpine = evaluate(&root, None, Some(GENERATED), &env, DistroFamily::Alpine);
        assert!(
            alpine
                .findings
                .iter()
                .all(|f| f.id != "time-locale-locale-missing"),
            "{:?}",
            alpine.findings
        );
        let debian = evaluate(&root, None, Some(GENERATED), &env, DistroFamily::Debian);
        assert!(
            debian
                .findings
                .iter()
                .any(|f| f.id == "time-locale-locale-missing"),
            "{:?}",
            debian.findings
        );
    }

    #[test]
    fn nothing_readable_skips() {
        let tmp = tempfile::tempdir().unwrap();
        let outcome = run(tmp.path(), None, None, &[]);
        assert_eq!(
            outcome.skipped.as_deref(),
            Some("time and locale settings could not be read")
        );
    }

    #[test]
    fn dangling_localtime_is_a_finding() {
        let (_tmp, root) = fixture();
        link_localtime(&root, "/usr/share/zoneinfo/Asia/Teheran");
        let outcome = run(&root, None, Some(GENERATED), &[]);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.id, "time-locale-tz-broken");
        assert_eq!(f.severity, Severity::Medium);
        assert!(f.explanation.contains("Asia/Teheran"), "{}", f.explanation);
        assert!(f.fix.is_none());
    }

    #[test]
    fn relative_localtime_link_resolves() {
        let (_tmp, root) = fixture();
        link_localtime(&root, "../usr/share/zoneinfo/Asia/Tehran");
        fs::write(root.join("etc/timezone"), "Asia/Tehran\n").unwrap();
        let outcome = run(&root, None, Some(GENERATED), &[]);
        assert!(outcome.findings.is_empty(), "{:?}", outcome.findings);
    }

    #[test]
    fn timezone_file_disagreement_is_low() {
        let (_tmp, root) = fixture();
        link_localtime(&root, "/usr/share/zoneinfo/Asia/Tehran");
        fs::write(root.join("etc/timezone"), "UTC\n").unwrap();
        let outcome = run(&root, None, Some(GENERATED), &[]);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.id, "time-locale-tz-mismatch");
        assert_eq!(f.severity, Severity::Low);
        assert_eq!(f.deduction.as_ref().unwrap().points, 1.0);
    }

    #[test]
    fn timezone_file_naming_missing_zone_is_broken() {
        let (_tmp, root) = fixture();
        fs::write(root.join("etc/timezone"), "Mars/Olympus\n").unwrap();
        let outcome = run(&root, None, Some(GENERATED), &[]);
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].id, "time-locale-tz-broken");
        assert!(outcome.findings[0].title.contains("Mars/Olympus"));
    }

    #[test]
    fn unsynced_clock_with_ntp_off_offers_fix_with_undo() {
        let (_tmp, root) = fixture();
        link_localtime(&root, "/usr/share/zoneinfo/UTC");
        let tdc = "               Time zone: UTC (UTC, +0000)\n\
                   System clock synchronized: no\n\
                   NTP service: inactive\n\
                   RTC in local TZ: no\n";
        let outcome = run(&root, Some(tdc), Some(GENERATED), &[]);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.id, "time-locale-clock-unsynced");
        let fix = f.fix.as_ref().expect("NTP fix offered");
        assert_eq!(fix.safety, Safety::Confirm);
        assert!(fix.warning.is_some());
        match &fix.steps[0] {
            FixStep::Command {
                program,
                args,
                sudo,
                undo,
                ..
            } => {
                assert_eq!(program, "timedatectl");
                assert_eq!(args, &vec!["set-ntp".to_string(), "true".to_string()]);
                assert!(*sudo);
                match undo.as_deref() {
                    Some(FixStep::Command { args, .. }) => {
                        assert_eq!(args, &vec!["set-ntp".to_string(), "false".to_string()]);
                    }
                    _ => panic!("undo must turn NTP back off"),
                }
            }
            _ => panic!("fix must be a command step"),
        }
    }

    #[test]
    fn unsynced_clock_with_ntp_active_stays_quiet() {
        // NTP is running but has not converged yet: a normal state
        // right after boot or without network.
        let (_tmp, root) = fixture();
        link_localtime(&root, "/usr/share/zoneinfo/UTC");
        let tdc = "               Time zone: UTC (UTC, +0000)\n\
                   System clock synchronized: no\n\
                   NTP service: active\n\
                   RTC in local TZ: no\n";
        let outcome = run(&root, Some(tdc), Some(GENERATED), &[]);
        assert!(outcome.findings.is_empty(), "{:?}", outcome.findings);
    }

    #[test]
    fn old_timedatectl_format_parses() {
        let info = parse_timedatectl(
            "      Time zone: Europe/Berlin (CET, +0100)\n\
             Network time on: no\n\
             NTP synchronized: no\n\
             RTC in local TZ: yes\n",
        );
        assert_eq!(info.zone.as_deref(), Some("Europe/Berlin"));
        assert_eq!(info.synchronized, Some(false));
        assert_eq!(info.ntp_active, Some(false));
        assert_eq!(info.rtc_local, Some(true));
    }

    #[test]
    fn rtc_in_local_time_is_a_low_note() {
        let (_tmp, root) = fixture();
        link_localtime(&root, "/usr/share/zoneinfo/UTC");
        let tdc = "               Time zone: UTC (UTC, +0000)\n\
                   System clock synchronized: yes\n\
                   NTP service: active\n\
                   RTC in local TZ: yes\n";
        let outcome = run(&root, Some(tdc), Some(GENERATED), &[]);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.id, "time-locale-rtc-local");
        assert_eq!(f.severity, Severity::Low);
        assert!(f.fix.is_none());
        assert!(f.explanation.contains("dual-boot"), "{}", f.explanation);
    }

    #[test]
    fn ungenerated_locale_from_env_is_a_finding() {
        let (_tmp, root) = fixture();
        let outcome = run(&root, None, Some(GENERATED), &[("LANG", "de_DE.UTF-8")]);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.id, "time-locale-locale-missing");
        assert!(f.title.contains("de_DE.UTF-8"), "{}", f.title);
        assert!(
            f.explanation.contains("sudo locale-gen de_DE.UTF-8"),
            "{}",
            f.explanation
        );
        assert!(f.fix.is_none());
    }

    #[test]
    fn ungenerated_locale_from_locale_conf_is_a_finding() {
        let (_tmp, root) = fixture();
        fs::write(root.join("etc/locale.conf"), "LANG=\"fr_FR.UTF-8\"\n").unwrap();
        let outcome = run(&root, None, Some(GENERATED), &[]);
        assert_eq!(outcome.findings.len(), 1);
        assert!(
            outcome.findings[0].explanation.contains("/etc/locale.conf"),
            "{}",
            outcome.findings[0].explanation
        );
    }

    #[test]
    fn codeset_spelling_and_bare_names_match() {
        assert!(locale_is_generated("en_US.UTF-8", GENERATED));
        assert!(locale_is_generated("en_US.utf8", GENERATED));
        // No codeset configured: any generated codeset counts.
        assert!(locale_is_generated("fa_IR", GENERATED));
        assert!(!locale_is_generated("fa_IR.ISO-8859-1", GENERATED));
        assert!(!locale_is_generated("de_DE.UTF-8", GENERATED));
    }

    #[test]
    fn c_locale_configuration_never_flags() {
        let (_tmp, root) = fixture();
        let outcome = run(
            &root,
            None,
            Some("en_US.utf8\n"),
            &[("LANG", "C.UTF-8"), ("LC_ALL", "POSIX")],
        );
        assert!(outcome.findings.is_empty(), "{:?}", outcome.findings);
    }

    #[test]
    fn zone_name_parsing() {
        assert_eq!(
            zone_name_from_path(Path::new("/usr/share/zoneinfo/Asia/Tehran")).as_deref(),
            Some("Asia/Tehran")
        );
        assert_eq!(
            zone_name_from_path(Path::new("../usr/share/zoneinfo/Etc/UTC")).as_deref(),
            Some("Etc/UTC")
        );
        assert_eq!(zone_name_from_path(Path::new("/etc/localtime")), None);
        assert!(!is_plausible_zone_name("../etc/passwd"));
        assert!(!is_plausible_zone_name("/Asia/Tehran"));
        assert!(is_plausible_zone_name("America/Port-au-Prince"));
    }
}
