//! End-of-life distro detection: is this release still receiving
//! security updates?
//!
//! An end-of-life release gets no security fixes, so every newly found
//! hole stays open. That is one of the most important things a checkup
//! can say, and also one of the easiest to get wrong: a false alarm
//! here would cost the clinic its credibility. The rules are strict:
//!
//! - If os-release carries `SUPPORT_END`, that date wins. It is the
//!   distro's own statement, read from the machine itself.
//! - Otherwise a small built-in table of well-known releases applies,
//!   keyed by distro id and release. Dates are the end of standard
//!   (free) support, including free LTS periods.
//! - A release newer than anything in the table is treated as
//!   supported. The clinic never guesses that a new release is dead.
//! - A release older than the oldest table entry is end of life, and
//!   the finding says so in those terms instead of inventing a date.
//! - Rolling-release distros have no end of life and pass quietly.
//! - Anything else is skipped with a plain reason, never guessed.
//!
//! There is no automatic fix: a release upgrade is a deliberate job
//! that starts with a backup. The finding says that and points at the
//! usual in-place upgrade route for the distro family.

use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, DistroInfo, Family, Finding, ScoreCategory,
    Severity,
};

pub struct DistroEolCheck;

/// Days before the support end date when the clinic starts warning.
const WARN_WITHIN_DAYS: i64 = 90;

impl Check for DistroEolCheck {
    fn id(&self) -> &'static str {
        "distro-eol"
    }

    fn family(&self) -> Family {
        Family::Packages
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        evaluate(&ctx.distro, ctx.now_unix)
    }
}

/// What the table lookup concluded about a release.
#[derive(Debug, PartialEq)]
enum Support {
    /// Rolling release: no end of life exists.
    Rolling,
    /// Support ends on this date (YYYY-MM-DD).
    EndsOn(String),
    /// Older than the oldest release in the table, whose support
    /// ended on the given date.
    OlderThanTable {
        oldest_release: String,
        oldest_end: String,
    },
    /// Newer than every release in the table: assumed supported.
    NewerThanTable,
    /// No data for this distro or release.
    Unknown,
}

fn evaluate(distro: &DistroInfo, now_unix: u64) -> CheckOutcome {
    let now_days = (now_unix / 86_400) as i64;

    // The distro's own SUPPORT_END beats the built-in table.
    if let Some(end) = &distro.support_end {
        if let Some(end_days) = parse_date(end) {
            return verdict(distro, end, end_days, now_days, true);
        }
        // An unreadable SUPPORT_END falls through to the table.
    }

    match lookup(distro) {
        Support::Rolling | Support::NewerThanTable => CheckOutcome::clean(),
        Support::Unknown => CheckOutcome::skipped(format!(
            "no support end data for {} {}",
            distro.name,
            if distro.version_id.is_empty() {
                "with no version".to_string()
            } else {
                distro.version_id.clone()
            }
        )),
        Support::EndsOn(end) => match parse_date(&end) {
            Some(end_days) => verdict(distro, &end, end_days, now_days, false),
            None => CheckOutcome::skipped("support end data unreadable"),
        },
        Support::OlderThanTable {
            oldest_release,
            oldest_end,
        } => {
            let label = release_label(distro);
            let finding = Finding::new(
                "distro-eol",
                "distro-eol",
                Family::Packages,
                format!("{} no longer receives security updates", label),
                format!(
                    "{} is older than {} {}, whose support ended on {}. \
                     A release this old receives no security fixes, so holes found \
                     since then stay open on this machine. Paid extended support \
                     exists for some releases; if this machine has it, this finding \
                     can be ignored. {}",
                    label,
                    distro.name,
                    oldest_release,
                    oldest_end,
                    upgrade_hint(distro)
                ),
                Severity::High,
            )
            .with_deduction(Deduction::new(
                ScoreCategory::PackageFreshness,
                6.0,
                format!("{} is past its support end", label),
            ));
            CheckOutcome::findings(vec![finding])
        }
    }
}

/// Turn a known support end date into clean, a warning, or a finding.
fn verdict(
    distro: &DistroInfo,
    end: &str,
    end_days: i64,
    now_days: i64,
    from_os_release: bool,
) -> CheckOutcome {
    let label = release_label(distro);
    let source = if from_os_release {
        " That date comes from this system's own os-release file."
    } else {
        ""
    };
    if now_days > end_days {
        let ago = now_days - end_days;
        let ago_text = if ago == 1 {
            "1 day ago".to_string()
        } else {
            format!("{} days ago", ago)
        };
        let finding = Finding::new(
            "distro-eol",
            "distro-eol",
            Family::Packages,
            format!("{} no longer receives security updates", label),
            format!(
                "Support for {} ended on {} ({}).{} Since then this release \
                 receives no security fixes, so holes found after that date stay \
                 open on this machine. Paid extended support exists for some \
                 releases; if this machine has it, this finding can be ignored. {}",
                label,
                end,
                ago_text,
                source,
                upgrade_hint(distro)
            ),
            Severity::High,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::PackageFreshness,
            6.0,
            format!("{} support ended on {}", label, end),
        ));
        CheckOutcome::findings(vec![finding])
    } else if end_days - now_days <= WARN_WITHIN_DAYS {
        let left = end_days - now_days;
        let left_text = if left == 1 {
            "1 day".to_string()
        } else {
            format!("{} days", left)
        };
        let finding = Finding::new(
            "distro-eol-soon",
            "distro-eol",
            Family::Packages,
            format!("Support for {} ends on {}", label, end),
            format!(
                "{} is still supported, but only for {} more.{} After {} it \
                 receives no security fixes. Planning the upgrade now, while \
                 there is no hurry, beats doing it under pressure later. {}",
                label,
                left_text,
                source,
                end,
                upgrade_hint(distro)
            ),
            Severity::Medium,
        )
        .with_deduction(Deduction::new(
            ScoreCategory::PackageFreshness,
            2.0,
            format!("{} support ends on {}", label, end),
        ));
        CheckOutcome::findings(vec![finding])
    } else {
        CheckOutcome::clean()
    }
}

fn release_label(distro: &DistroInfo) -> String {
    if distro.version_id.is_empty() {
        distro.name.clone()
    } else {
        format!("{} {}", distro.name, distro.version_id)
    }
}

fn upgrade_hint(distro: &DistroInfo) -> &'static str {
    match distro.id.as_str() {
        "ubuntu" | "pop" => {
            "The clinic offers no automatic fix for this. Ubuntu and Pop!_OS \
             upgrade in place to the next release (do-release-upgrade on \
             Ubuntu) after a backup; set aside an hour and a full battery."
        }
        "debian" | "raspbian" => {
            "The clinic offers no automatic fix for this. Debian upgrades in \
             place one release at a time by moving the package sources to the \
             next release and running a full upgrade; back up first and read \
             the release notes for the target release."
        }
        "linuxmint" => {
            "The clinic offers no automatic fix for this. Linux Mint upgrades \
             in place through its Update Manager and the mintupgrade tool; \
             back up first with Timeshift or your usual backup."
        }
        "fedora" => {
            "The clinic offers no automatic fix for this. Fedora upgrades in \
             place with dnf system-upgrade; back up first, then set aside \
             half an hour for the reboot into the upgrade."
        }
        "rhel" | "rocky" | "almalinux" | "centos" => {
            "The clinic offers no automatic fix for this. Enterprise Linux \
             releases usually mean a fresh install of the next major release \
             or a vendor upgrade tool (leapp on RHEL); back up first and \
             plan the move like a migration, not an update."
        }
        "opensuse-leap" => {
            "The clinic offers no automatic fix for this. openSUSE Leap \
             upgrades in place by moving the repositories to the next \
             release and running zypper dup; back up first."
        }
        "alpine" => {
            "The clinic offers no automatic fix for this. Alpine upgrades by \
             pointing the package repositories at the next release branch \
             and running apk upgrade; back up first, and check containers \
             built on this release too."
        }
        _ => {
            "The clinic offers no automatic fix for this. Moving to a \
             supported release is a deliberate job: back up first, then \
             follow the distro's own upgrade guide."
        }
    }
}

/// Rolling-release distro ids: no support end date exists.
const ROLLING_IDS: &[&str] = &[
    "arch",
    "manjaro",
    "endeavouros",
    "garuda",
    "artix",
    "cachyos",
    "opensuse-tumbleweed",
];

/// One table row: (release, support end date YYYY-MM-DD). Rows in a
/// table are ordered oldest first.
type ReleaseTable = &'static [(&'static str, &'static str)];

/// Support end dates are the end of standard, free support (including
/// free LTS periods where a distro offers them). Paid extensions are
/// not counted; the finding text mentions them.
const UBUNTU: ReleaseTable = &[
    ("18.04", "2023-05-31"),
    ("18.10", "2019-07-18"),
    ("19.04", "2020-01-23"),
    ("19.10", "2020-07-06"),
    ("20.04", "2025-05-31"),
    ("20.10", "2021-07-22"),
    ("21.04", "2022-01-20"),
    ("21.10", "2022-07-14"),
    ("22.04", "2027-06-01"),
    ("22.10", "2023-07-20"),
    ("23.04", "2024-01-20"),
    ("23.10", "2024-07-12"),
    ("24.04", "2029-05-31"),
    ("24.10", "2025-07-10"),
    ("25.04", "2026-01-17"),
    ("25.10", "2026-07-01"),
    ("26.04", "2031-05-29"),
    ("26.10", "2027-07-15"),
];

const POP_OS: ReleaseTable = &[
    ("20.04", "2025-04-30"),
    ("21.04", "2022-03-13"),
    ("21.10", "2022-07-24"),
    ("22.04", "2027-04-25"),
    ("24.04", "2029-05-31"),
    ("26.04", "2031-05-29"),
];

const DEBIAN: ReleaseTable = &[
    ("10", "2024-06-30"),
    ("11", "2026-08-31"),
    ("12", "2028-06-30"),
    ("13", "2030-06-30"),
];

const FEDORA: ReleaseTable = &[
    ("36", "2023-05-16"),
    ("37", "2023-12-05"),
    ("38", "2024-05-21"),
    ("39", "2024-11-26"),
    ("40", "2025-05-13"),
    ("41", "2025-12-15"),
    ("42", "2026-05-27"),
    ("43", "2026-12-01"),
    ("44", "2027-06-02"),
    ("45", "2027-12-08"),
];

/// Linux Mint point releases share one support end per major series,
/// so Mint is keyed by major version. "6" and "7" are the LMDE
/// releases (based on Debian 12 and 13); classic Mint 6 and 7 are
/// far older and end of life either way.
const MINT: ReleaseTable = &[
    ("6", "2026-01-01"),
    ("7", "2030-06-30"),
    ("19", "2023-04-01"),
    ("20", "2025-04-30"),
    ("21", "2027-04-30"),
    ("22", "2029-04-30"),
];

const RHEL: ReleaseTable = &[
    ("7", "2024-06-30"),
    ("8", "2029-05-31"),
    ("9", "2032-05-31"),
    ("10", "2035-05-31"),
];

const RHEL_CLONES: ReleaseTable = &[
    ("8", "2029-05-31"),
    ("9", "2032-05-31"),
    ("10", "2035-05-31"),
];

/// CentOS 8 is ambiguous (Linux 8 ended 2021-12-31, Stream 8 ended
/// 2024-05-31). The later date is used so the finding never overstates
/// how long support has been gone. 9 and 10 are Stream releases.
const CENTOS: ReleaseTable = &[
    ("7", "2024-06-30"),
    ("8", "2024-05-31"),
    ("9", "2027-05-31"),
    ("10", "2030-05-31"),
];

const OPENSUSE_LEAP: ReleaseTable = &[
    ("15.3", "2022-12-31"),
    ("15.4", "2023-12-07"),
    ("15.5", "2024-12-31"),
    ("15.6", "2026-04-30"),
    ("16.0", "2027-10-31"),
];

const ALPINE: ReleaseTable = &[
    ("3.16", "2024-05-23"),
    ("3.17", "2024-11-22"),
    ("3.18", "2025-05-09"),
    ("3.19", "2025-11-01"),
    ("3.20", "2026-04-01"),
    ("3.21", "2026-11-01"),
    ("3.22", "2027-05-01"),
    ("3.23", "2027-11-01"),
    ("3.24", "2028-06-01"),
    ("3.25", "2028-11-01"),
];

fn table_for(id: &str) -> Option<ReleaseTable> {
    match id {
        "ubuntu" => Some(UBUNTU),
        "pop" => Some(POP_OS),
        "debian" | "raspbian" => Some(DEBIAN),
        "fedora" => Some(FEDORA),
        "linuxmint" => Some(MINT),
        "rhel" => Some(RHEL),
        "rocky" | "almalinux" => Some(RHEL_CLONES),
        "centos" => Some(CENTOS),
        "opensuse-leap" => Some(OPENSUSE_LEAP),
        "alpine" => Some(ALPINE),
        _ => None,
    }
}

/// Reduce a VERSION_ID to the release key the table uses.
fn release_key(id: &str, version_id: &str) -> Option<String> {
    let v = version_id.trim();
    if v.is_empty() {
        return None;
    }
    match id {
        // Keyed by major version: "12", "41", "9.4" all reduce to the
        // leading number. Mint point releases share one end date.
        "debian" | "raspbian" | "fedora" | "linuxmint" | "rhel" | "rocky" | "almalinux"
        | "centos" => {
            let major: String = v.chars().take_while(|c| c.is_ascii_digit()).collect();
            if major.is_empty() {
                None
            } else {
                Some(major)
            }
        }
        // Keyed by major.minor: Alpine ships patch releases ("3.21.3").
        "alpine" => {
            let mut parts = v.split('.');
            let major = parts.next()?;
            let minor = parts.next()?;
            if major.chars().all(|c| c.is_ascii_digit())
                && minor.chars().all(|c| c.is_ascii_digit())
                && !major.is_empty()
                && !minor.is_empty()
            {
                Some(format!("{}.{}", major, minor))
            } else {
                None
            }
        }
        // Ubuntu-style YY.MM and Leap X.Y match the table as written.
        _ => Some(v.to_string()),
    }
}

fn lookup(distro: &DistroInfo) -> Support {
    if ROLLING_IDS.contains(&distro.id.as_str()) {
        return Support::Rolling;
    }
    let table = match table_for(&distro.id) {
        Some(t) => t,
        None => return Support::Unknown,
    };
    let key = match release_key(&distro.id, &distro.version_id) {
        Some(k) => k,
        None => return Support::Unknown,
    };
    for (release, end) in table {
        if *release == key {
            return Support::EndsOn(end.to_string());
        }
    }
    // Not an exact table release. Compare numerically: newer than
    // every table row means supported (the clinic never declares a
    // new release dead), older than the oldest row means end of
    // life. A release between rows stays Unknown: short-lived
    // releases end on their own schedule, and guessing a date for
    // one would risk a false alarm.
    let oldest = table.first().unwrap();
    let newest = table.last().unwrap();
    if version_less(&key, oldest.0) {
        return Support::OlderThanTable {
            oldest_release: oldest.0.to_string(),
            oldest_end: oldest.1.to_string(),
        };
    }
    if version_less(newest.0, &key) {
        return Support::NewerThanTable;
    }
    Support::Unknown
}

/// Numeric dotted-version comparison: true when a < b.
fn version_less(a: &str, b: &str) -> bool {
    let pa: Vec<u64> = a
        .split('.')
        .map(|p| p.parse::<u64>().unwrap_or(0))
        .collect();
    let pb: Vec<u64> = b
        .split('.')
        .map(|p| p.parse::<u64>().unwrap_or(0))
        .collect();
    for i in 0..pa.len().max(pb.len()) {
        let x = pa.get(i).copied().unwrap_or(0);
        let y = pb.get(i).copied().unwrap_or(0);
        if x != y {
            return x < y;
        }
    }
    false
}

/// Parse a strict YYYY-MM-DD date into days since the unix epoch.
fn parse_date(s: &str) -> Option<i64> {
    let mut parts = s.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day == 0 || day > days_in_month {
        return None;
    }
    Some(days_from_civil(year, month, day))
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's
/// algorithm, the inverse of the conversion in clinic-core sys).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::{Config, DistroFamily};
    use std::path::PathBuf;

    fn distro(id: &str, name: &str, version: &str) -> DistroInfo {
        DistroInfo {
            id: id.into(),
            name: name.into(),
            version_id: version.into(),
            family: DistroFamily::Unknown,
            support_end: None,
        }
    }

    fn ctx(distro: DistroInfo, now_unix: u64) -> CheckContext {
        CheckContext {
            home: PathBuf::from("/tmp"),
            config: Config::default(),
            distro,
            now_unix,
        }
    }

    /// Unix seconds for a YYYY-MM-DD date at noon UTC.
    fn noon(date: &str) -> u64 {
        (parse_date(date).unwrap() * 86_400 + 43_200) as u64
    }

    #[test]
    fn date_math_round_trips() {
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(parse_date("2023-11-14"), Some(19_675));
        assert_eq!(parse_date("2024-02-29"), Some(19_782));
        assert_eq!(parse_date("2023-02-29"), None);
        assert_eq!(parse_date("2026-13-01"), None);
        assert_eq!(parse_date("2026-04-31"), None);
        assert_eq!(parse_date("soon"), None);
        assert_eq!(parse_date("2026-12-05-extra"), None);
    }

    #[test]
    fn ubuntu_past_eol_is_a_high_finding() {
        let out = DistroEolCheck.run(&ctx(
            distro("ubuntu", "Ubuntu", "20.04"),
            noon("2026-12-05"),
        ));
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.id, "distro-eol");
        assert_eq!(f.severity, Severity::High);
        assert!(f.title.contains("Ubuntu 20.04"));
        assert!(f.explanation.contains("2025-05-31"));
        assert!(f.fix.is_none());
        let d = f.deduction.as_ref().unwrap();
        assert_eq!(d.category, ScoreCategory::PackageFreshness);
        assert_eq!(d.points, 6.0);
    }

    #[test]
    fn ubuntu_supported_is_clean() {
        let out = DistroEolCheck.run(&ctx(
            distro("ubuntu", "Ubuntu", "24.04"),
            noon("2026-12-05"),
        ));
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_none());
    }

    #[test]
    fn fedora_43_just_ended() {
        // Fedora 43 support ended 2026-12-01.
        let out = DistroEolCheck.run(&ctx(
            distro("fedora", "Fedora Linux", "43"),
            noon("2026-12-05"),
        ));
        assert_eq!(out.findings.len(), 1);
        assert!(out.findings[0].explanation.contains("4 days ago"));
        let out = DistroEolCheck.run(&ctx(
            distro("fedora", "Fedora Linux", "44"),
            noon("2026-12-05"),
        ));
        assert!(out.findings.is_empty());
    }

    #[test]
    fn near_eol_warns_with_medium_severity() {
        // Ubuntu 25.04 ended 2026-01-17; 45 days before that warns.
        let out = DistroEolCheck.run(&ctx(
            distro("ubuntu", "Ubuntu", "25.04"),
            noon("2025-12-03"),
        ));
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f.id, "distro-eol-soon");
        assert_eq!(f.severity, Severity::Medium);
        assert!(f.explanation.contains("45 days"));
        assert_eq!(f.deduction.as_ref().unwrap().points, 2.0);
        // 120 days before the end is still quiet.
        let out = DistroEolCheck.run(&ctx(
            distro("ubuntu", "Ubuntu", "25.04"),
            noon("2025-09-19"),
        ));
        assert!(out.findings.is_empty());
    }

    #[test]
    fn eol_day_itself_is_still_supported() {
        let out = DistroEolCheck.run(&ctx(
            distro("ubuntu", "Ubuntu", "25.04"),
            noon("2026-01-17"),
        ));
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].id, "distro-eol-soon");
        let out = DistroEolCheck.run(&ctx(
            distro("ubuntu", "Ubuntu", "25.04"),
            noon("2026-01-18"),
        ));
        assert_eq!(out.findings[0].id, "distro-eol");
    }

    #[test]
    fn rolling_distros_pass_quietly() {
        for id in ["arch", "manjaro", "opensuse-tumbleweed"] {
            let out = DistroEolCheck.run(&ctx(distro(id, "Rolling", ""), noon("2026-12-05")));
            assert!(out.findings.is_empty(), "{}", id);
            assert!(out.skipped.is_none(), "{}", id);
        }
    }

    #[test]
    fn newer_than_table_is_clean_never_a_guess() {
        let out = DistroEolCheck.run(&ctx(
            distro("fedora", "Fedora Linux", "47"),
            noon("2026-12-05"),
        ));
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_none());
        let out = DistroEolCheck.run(&ctx(
            distro("ubuntu", "Ubuntu", "27.04"),
            noon("2026-12-05"),
        ));
        assert!(out.findings.is_empty());
    }

    #[test]
    fn older_than_table_is_eol_without_invented_date() {
        let out = DistroEolCheck.run(&ctx(
            distro("debian", "Debian GNU/Linux", "9"),
            noon("2026-12-05"),
        ));
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert!(f.explanation.contains("older than Debian GNU/Linux 10"));
        assert!(f.explanation.contains("2024-06-30"));
    }

    #[test]
    fn unknown_distro_skips_with_reason() {
        let out = DistroEolCheck.run(&ctx(
            distro("exotic", "Exotic Linux", "1.0"),
            noon("2026-12-05"),
        ));
        assert!(out.findings.is_empty());
        assert!(out.skipped.unwrap().contains("Exotic Linux 1.0"));
    }

    #[test]
    fn missing_version_skips() {
        let out = DistroEolCheck.run(&ctx(distro("ubuntu", "Ubuntu", ""), noon("2026-12-05")));
        assert!(out.findings.is_empty());
        assert!(out.skipped.is_some());
    }

    #[test]
    fn support_end_from_os_release_wins() {
        let mut d = distro("opensuse-leap", "openSUSE Leap", "15.6");
        d.support_end = Some("2030-01-01".into());
        let out = DistroEolCheck.run(&ctx(d, noon("2026-12-05")));
        assert!(out.findings.is_empty(), "os-release date must win");
        let mut d = distro("opensuse-leap", "openSUSE Leap", "16.0");
        d.support_end = Some("2026-01-01".into());
        let out = DistroEolCheck.run(&ctx(d, noon("2026-12-05")));
        assert_eq!(out.findings.len(), 1);
        assert!(out.findings[0].explanation.contains("os-release file"));
    }

    #[test]
    fn unreadable_support_end_falls_back_to_table() {
        let mut d = distro("ubuntu", "Ubuntu", "20.04");
        d.support_end = Some("not-a-date".into());
        let out = DistroEolCheck.run(&ctx(d, noon("2026-12-05")));
        assert_eq!(out.findings.len(), 1);
        assert!(out.findings[0].explanation.contains("2025-05-31"));
    }

    #[test]
    fn version_keys_reduce_correctly() {
        assert_eq!(release_key("alpine", "3.21.3").as_deref(), Some("3.21"));
        assert_eq!(release_key("rocky", "9.4").as_deref(), Some("9"));
        assert_eq!(release_key("linuxmint", "22.1").as_deref(), Some("22"));
        assert_eq!(release_key("debian", "12").as_deref(), Some("12"));
        assert_eq!(release_key("ubuntu", "24.04").as_deref(), Some("24.04"));
        assert_eq!(release_key("fedora", ""), None);
        assert!(version_less("9", "10"));
        assert!(version_less("3.9", "3.21"));
        assert!(!version_less("24.04", "24.04"));
        assert!(!version_less("26.10", "26.04"));
    }

    #[test]
    fn alpine_patch_release_matches_table() {
        let out = DistroEolCheck.run(&ctx(
            distro("alpine", "Alpine Linux", "3.21.3"),
            noon("2026-12-05"),
        ));
        assert_eq!(out.findings.len(), 1);
        assert!(out.findings[0].explanation.contains("2026-11-01"));
    }

    #[test]
    fn table_dates_all_parse() {
        for id in [
            "ubuntu",
            "pop",
            "debian",
            "fedora",
            "linuxmint",
            "rhel",
            "rocky",
            "centos",
            "opensuse-leap",
            "alpine",
        ] {
            let table = table_for(id).unwrap();
            for (release, end) in table {
                assert!(
                    parse_date(end).is_some(),
                    "{} {} has bad date {}",
                    id,
                    release,
                    end
                );
            }
        }
    }
}
