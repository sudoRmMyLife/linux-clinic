//! TLS certificates: the certificate a service presents must
//! still be valid, and its renewal must not be silently failing.
//!
//! A TLS certificate is the identity a website, mail server, or
//! other service shows its visitors. When it expires, browsers
//! and mail clients refuse the connection with a warning most
//! visitors will not click past, so the service is down for
//! everyone even though every process is running. Certificates
//! from Let's Encrypt last 90 days and renew automatically:
//! certbot renews about 30 days before expiry, acme.sh on a
//! similar schedule. A certificate inside three weeks of expiry
//! therefore means renewal has already been failing for days,
//! usually because the renewal timer stopped, a DNS or firewall
//! change broke the challenge, or the web server stopped
//! reloading. Nothing in the checkup read those dates before.
//!
//! Only the machine's own serving certificates are judged: the
//! Let's Encrypt lineages under /etc/letsencrypt/live (and the
//! snap certbot tree) and acme.sh certificates in the home
//! folder. The distribution's CA bundle is never judged; the
//! package manager owns it. Only the public certificate file is
//! read, through openssl, for its validity dates and names.
//! Private keys are never opened. A certificate counts only
//! when openssl could read it: expired, not yet valid, seven
//! days or less left, and twenty-one days or less left score,
//! in that order of urgency. A certificate with more than
//! three weeks left is inside its normal renewal window and
//! stays quiet.
//!
//! Report only: renewal talks to a certificate authority over
//! the network, proves control of a domain, and reloads a
//! server, so the repair belongs in the machine owner's hands.
//! The finding names the exact commands that show why renewal
//! is failing. A certificate file that cannot be read (the
//! archive folders are usually administrator-only) is named
//! instead of silently counted as healthy.

use std::path::{Path, PathBuf};

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct CertExpiryCheck;

/// At most this many certificate lineages are examined, so a
/// machine hosting hundreds of sites stays fast.
const MAX_CERTS: usize = 40;
/// Renewal is overdue inside this window: certbot and acme.sh
/// both renew earlier than this, so reaching it means renewal
/// has been failing.
const OVERDUE_DAYS: i64 = 21;
/// Inside this window the service breaks within the week.
const URGENT_DAYS: i64 = 7;
const DAY: i64 = 86_400;

#[derive(Debug, Clone)]
enum Evidence {
    Read {
        name: String,
        path: PathBuf,
        not_before: u64,
        not_after: u64,
    },
    Unreadable {
        name: String,
        path: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum State {
    /// More than three weeks left: the normal renewal window.
    Healthy,
    /// Twenty-one days or less: renewal should have happened.
    Overdue,
    /// Seven days or less.
    Urgent,
    /// The validity window has not started.
    NotYetValid,
    /// The validity window has ended.
    Expired,
}

impl State {
    fn points(self) -> f32 {
        match self {
            State::Healthy => 0.0,
            State::Overdue => 2.0,
            State::Urgent => 4.0,
            State::NotYetValid => 4.0,
            State::Expired => 5.0,
        }
    }
}

fn classify(now: u64, not_before: u64, not_after: u64) -> State {
    let now = now as i64;
    if (not_after as i64) <= now {
        return State::Expired;
    }
    if (not_before as i64) > now {
        return State::NotYetValid;
    }
    let days_left = (not_after as i64 - now) / DAY;
    if days_left <= URGENT_DAYS {
        State::Urgent
    } else if days_left <= OVERDUE_DAYS {
        State::Overdue
    } else {
        State::Healthy
    }
}

struct Flagged {
    name: String,
    path: PathBuf,
    state: State,
    not_before: u64,
    not_after: u64,
}

impl Check for CertExpiryCheck {
    fn id(&self) -> &'static str {
        "cert-expiry"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let candidates = discover(ctx);
        if candidates.is_empty() {
            return CheckOutcome::skipped(
                "no Let's Encrypt or acme.sh certificates found on this machine",
            );
        }
        if !sys::which("openssl") {
            return CheckOutcome::skipped(
                "openssl is not installed, so certificate dates cannot be read",
            );
        }
        let evidence: Vec<Evidence> = candidates
            .into_iter()
            .take(MAX_CERTS)
            .map(|(name, path)| read_cert(name, path))
            .collect();
        self.run_with(ctx, &evidence)
    }
}

impl CertExpiryCheck {
    fn run_with(&self, ctx: &CheckContext, evidence: &[Evidence]) -> CheckOutcome {
        let mut flagged: Vec<Flagged> = Vec::new();
        let mut unreadable: Vec<(String, PathBuf)> = Vec::new();
        let mut readable = 0usize;
        for item in evidence {
            match item {
                Evidence::Read {
                    name,
                    path,
                    not_before,
                    not_after,
                } => {
                    readable += 1;
                    let state = classify(ctx.now_unix, *not_before, *not_after);
                    if state != State::Healthy {
                        flagged.push(Flagged {
                            name: name.clone(),
                            path: path.clone(),
                            state,
                            not_before: *not_before,
                            not_after: *not_after,
                        });
                    }
                }
                Evidence::Unreadable { name, path } => {
                    unreadable.push((name.clone(), path.clone()));
                }
            }
        }
        if flagged.is_empty() {
            if readable == 0 {
                return CheckOutcome::skipped(
                    "certificate files were found but none could be read; \
                     reading them may need administrator access (run with sudo)",
                );
            }
            if !unreadable.is_empty() {
                let reason = format!(
                    "{} certificate file{} could not be read, so their dates \
                     were not judged; reading them may need administrator \
                     access (run with sudo)",
                    unreadable.len(),
                    if unreadable.len() == 1 { "" } else { "s" }
                );
                return CheckOutcome::skipped(&reason);
            }
            return CheckOutcome::clean();
        }

        flagged.sort_by_key(|f| f.not_after);
        let worst = flagged.iter().map(|f| f.state).max().unwrap();
        let points = (worst.points() + 0.5 * (flagged.len() - 1) as f32).min(6.0);
        let severity = if worst >= State::Urgent {
            Severity::High
        } else {
            Severity::Medium
        };
        let now = ctx.now_unix as i64;
        let first = &flagged[0];
        let title = if flagged.len() == 1 {
            match first.state {
                State::Expired => format!(
                    "The TLS certificate for {} expired {}",
                    first.name,
                    ago(now - first.not_after as i64)
                ),
                State::NotYetValid => format!(
                    "The TLS certificate for {} is not valid yet (starts {})",
                    first.name,
                    sys::format_date(first.not_before)
                ),
                State::Urgent | State::Overdue => format!(
                    "The TLS certificate for {} expires in {}",
                    first.name,
                    in_days(first.not_after as i64 - now)
                ),
                State::Healthy => unreachable!("healthy certificates are not flagged"),
            }
        } else if flagged.iter().any(|f| f.state == State::Expired) {
            format!(
                "{} TLS certificates need attention, the oldest expired {}",
                flagged.len(),
                ago(now - first.not_after as i64)
            )
        } else {
            format!(
                "{} TLS certificates expire within three weeks, the soonest in {}",
                flagged.len(),
                in_days(first.not_after as i64 - now)
            )
        };

        let mut lines: Vec<String> = Vec::new();
        for f in &flagged {
            let when = match f.state {
                State::Expired => format!(
                    "expired {} ({})",
                    ago(now - f.not_after as i64),
                    sys::format_date(f.not_after)
                ),
                State::NotYetValid => format!(
                    "not valid until {} (a certificate clients with a correct \
                     clock reject today; check this machine's clock too)",
                    sys::format_date(f.not_before)
                ),
                _ => format!(
                    "expires in {} ({})",
                    in_days(f.not_after as i64 - now),
                    sys::format_date(f.not_after)
                ),
            };
            lines.push(format!("{}: {} [{}]", f.name, when, f.path.display()));
        }
        let mut explanation = format!(
            "These certificates are the identity your services show their \
             visitors:\n{}\n\
             When a certificate expires, browsers and mail clients refuse \
             the connection with a warning most visitors will not click \
             past, so the service is down for everyone even though every \
             process is still running. Let's Encrypt certificates last 90 \
             days and renew automatically: certbot renews about 30 days \
             before expiry, and acme.sh on a similar schedule. A \
             certificate this close to expiry means renewal has already \
             been failing, usually because the renewal timer stopped, a \
             DNS or firewall change broke the ownership check, or the web \
             server stopped reloading after renewal.\n\
             To see why renewal is failing, run `sudo certbot renew \
             --dry-run` for certbot (it changes nothing) and `systemctl \
             status certbot.timer` to check the timer, or \
             `~/.acme.sh/acme.sh --renew-all` for acme.sh. \
             `sudo certbot certificates` lists every lineage and its \
             expiry. If a certificate belongs to a site that moved away \
             for good, remove it with `sudo certbot delete --cert-name \
             <name>` so it stops counting. The clinic does not renew \
             certificates itself: renewal talks to a certificate \
             authority over the network, proves control of the domain, \
             and reloads your server, so it belongs in your hands with \
             those commands in view.",
            lines.join("\n")
        );
        if !unreadable.is_empty() {
            let names: Vec<String> = unreadable
                .iter()
                .map(|(n, p)| format!("{} [{}]", n, p.display()))
                .collect();
            explanation.push_str(&format!(
                "\nThese certificate files could not be read, so their \
                 dates were not judged; reading them may need \
                 administrator access (run with sudo):\n{}",
                names.join("\n")
            ));
        }

        let reason = if flagged.len() == 1 {
            match first.state {
                State::Expired => format!("TLS certificate expired: {}", first.name),
                State::NotYetValid => {
                    format!("TLS certificate not valid yet: {}", first.name)
                }
                _ => format!(
                    "TLS certificate expires in {}: {}",
                    in_days(first.not_after as i64 - now),
                    first.name
                ),
            }
        } else {
            format!(
                "{} TLS certificates expired or expiring within three weeks",
                flagged.len()
            )
        };

        CheckOutcome::findings(vec![Finding::new(
            "cert-expiry",
            self.id(),
            Family::Hygiene,
            title,
            explanation,
            severity,
        )
        .with_deduction(Deduction::new(ScoreCategory::Hygiene, points, reason))])
    }
}

/// "3 days ago", "today", "1 day ago" for a positive span.
fn ago(seconds: i64) -> String {
    let days = seconds / DAY;
    match days {
        0 => "today".to_string(),
        1 => "1 day ago".to_string(),
        d => format!("{} days ago", d),
    }
}

/// "5 days", "1 day", "less than a day" for a positive span.
fn in_days(seconds: i64) -> String {
    let days = seconds / DAY;
    match days {
        0 => "less than a day".to_string(),
        1 => "1 day".to_string(),
        d => format!("{} days", d),
    }
}

/// The certificate lineages this machine serves: Let's Encrypt
/// live folders (each holding cert.pem) and acme.sh folders in
/// the home directory (each holding fullchain.cer). Returns the
/// lineage name and the public certificate file. Private keys
/// are never touched.
fn discover(ctx: &CheckContext) -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    let le_roots = [
        PathBuf::from("/etc/letsencrypt/live"),
        PathBuf::from("/var/snap/certbot/common/etc/letsencrypt/live"),
    ];
    for root in &le_roots {
        collect(root, "cert.pem", &mut out);
    }
    collect(&ctx.home.join(".acme.sh"), "fullchain.cer", &mut out);
    out.sort();
    out.dedup();
    out
}

fn collect(root: &Path, file_name: &str, out: &mut Vec<(String, PathBuf)>) {
    let entries = match std::fs::read_dir(root) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if !is_dir {
            continue;
        }
        let cert = path.join(file_name);
        // The lineage's certificate file is a link into the
        // archive; following it reads the certificate the
        // service actually presents. Only existence is tested
        // here, never the private key beside it.
        if cert.exists() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                out.push((sys::sanitize_display(name), cert));
            }
        }
    }
}

fn read_cert(name: String, path: PathBuf) -> Evidence {
    let path_arg = path.to_string_lossy().into_owned();
    let out = sys::run_capture_timeout(
        "openssl",
        &["x509", "-noout", "-dates", "-subject", "-in", &path_arg],
        std::time::Duration::from_secs(5),
    );
    let parsed = out
        .filter(|o| o.success)
        .and_then(|o| parse_openssl_dates(&o.stdout));
    match parsed {
        Some((not_before, not_after, subject_name)) => Evidence::Read {
            name: subject_name.unwrap_or(name),
            path,
            not_before,
            not_after,
        },
        None => Evidence::Unreadable { name, path },
    }
}

/// Parse `openssl x509 -dates -subject` output: the notBefore
/// and notAfter lines plus the subject common name when one is
/// present. Dates use the ASN.1 print form
/// ("Jun 10 12:00:00 2027 GMT").
fn parse_openssl_dates(text: &str) -> Option<(u64, u64, Option<String>)> {
    let mut not_before = None;
    let mut not_after = None;
    let mut name = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("notBefore=") {
            not_before = parse_asn1_time(v.trim());
        } else if let Some(v) = line.strip_prefix("notAfter=") {
            not_after = parse_asn1_time(v.trim());
        } else if let Some(v) = line.strip_prefix("subject=") {
            name = subject_cn(v.trim());
        }
    }
    Some((not_before?, not_after?, name))
}

fn subject_cn(subject: &str) -> Option<String> {
    for part in subject.split(',') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("CN=") {
            let v = v.trim();
            if !v.is_empty() {
                return Some(sys::sanitize_display(v));
            }
        }
        if let Some(v) = part.strip_prefix("CN =") {
            let v = v.trim();
            if !v.is_empty() {
                return Some(sys::sanitize_display(v));
            }
        }
    }
    None
}

fn parse_asn1_time(text: &str) -> Option<u64> {
    // "Jun 10 12:00:00 2027 GMT"; the day may carry a leading
    // space, which split_whitespace absorbs.
    let parts: Vec<&str> = text.split_whitespace().collect();
    if parts.len() != 5 || parts[4] != "GMT" {
        return None;
    }
    let month = match parts[0] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let day: u32 = parts[1].parse().ok()?;
    let mut clock = parts[2].split(':');
    let hour: u32 = clock.next()?.parse().ok()?;
    let minute: u32 = clock.next()?.parse().ok()?;
    let second: u32 = clock.next()?.parse().ok()?;
    if clock.next().is_some() {
        return None;
    }
    let year: i64 = parts[3].parse().ok()?;
    sys::unix_from_civil(year, month, day, hour, minute, second)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::{Config, DistroInfo};

    const NOW: u64 = 1_700_000_000;

    fn ctx() -> CheckContext {
        CheckContext {
            home: PathBuf::from("/home/tester"),
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: NOW,
        }
    }

    fn read(name: &str, not_before: u64, not_after: u64) -> Evidence {
        Evidence::Read {
            name: name.to_string(),
            path: PathBuf::from(format!("/etc/letsencrypt/live/{}/cert.pem", name)),
            not_before,
            not_after,
        }
    }

    fn days(n: i64) -> u64 {
        (NOW as i64 + n * DAY) as u64
    }

    #[test]
    fn asn1_dates_parse_including_padded_days() {
        assert_eq!(
            parse_asn1_time("Jun 10 12:00:00 2027 GMT"),
            sys::unix_from_civil(2027, 6, 10, 12, 0, 0)
        );
        assert_eq!(
            parse_asn1_time("Feb  5 00:00:01 2028 GMT"),
            sys::unix_from_civil(2028, 2, 5, 0, 0, 1)
        );
        assert_eq!(
            parse_asn1_time("Dec 31 23:59:59 2026 GMT"),
            sys::unix_from_civil(2026, 12, 31, 23, 59, 59)
        );
        assert!(parse_asn1_time("Jun 10 12:00:00 2027 UTC").is_none());
        assert!(parse_asn1_time("not a date").is_none());
        assert!(parse_asn1_time("Foo 10 12:00:00 2027 GMT").is_none());
    }

    #[test]
    fn openssl_output_parses_dates_and_name() {
        let text = "notBefore=Mar  1 00:00:00 2026 GMT\n\
                    notAfter=May 30 00:00:00 2026 GMT\n\
                    subject=CN = example.com\n";
        let (before, after, name) = parse_openssl_dates(text).unwrap();
        assert_eq!(before, sys::unix_from_civil(2026, 3, 1, 0, 0, 0).unwrap());
        assert_eq!(after, sys::unix_from_civil(2026, 5, 30, 0, 0, 0).unwrap());
        assert_eq!(name.as_deref(), Some("example.com"));
        assert!(parse_openssl_dates("notAfter=May 30 00:00:00 2026 GMT").is_none());
    }

    #[test]
    fn classification_respects_the_renewal_window() {
        assert_eq!(classify(NOW, days(-80), days(10)), State::Overdue);
        assert_eq!(classify(NOW, days(-80), days(22)), State::Healthy);
        assert_eq!(classify(NOW, days(-80), days(21)), State::Overdue);
        assert_eq!(classify(NOW, days(-80), days(7)), State::Urgent);
        assert_eq!(classify(NOW, days(-80), days(8)), State::Overdue);
        assert_eq!(classify(NOW, days(-90), days(-1)), State::Expired);
        assert_eq!(classify(NOW, days(2), days(90)), State::NotYetValid);
        // An expired window wins over a future start in
        // malformed evidence: the end date is what clients see.
        assert_eq!(classify(NOW, days(2), days(-1)), State::Expired);
    }

    #[test]
    fn expired_certificate_scores_high_with_repair_commands() {
        let outcome = CertExpiryCheck.run_with(&ctx(), &[read("example.com", days(-93), days(-3))]);
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.deduction.as_ref().unwrap().points, 5.0);
        assert!(finding.title.contains("expired 3 days ago"));
        assert!(finding.explanation.contains("certbot renew --dry-run"));
        assert!(finding.fix.is_none());
    }

    #[test]
    fn expiring_within_a_week_scores_high_and_three_weeks_medium() {
        let urgent = CertExpiryCheck.run_with(&ctx(), &[read("a.example", days(-85), days(5))]);
        assert_eq!(urgent.findings[0].severity, Severity::High);
        assert_eq!(urgent.findings[0].deduction.as_ref().unwrap().points, 4.0);
        assert!(urgent.findings[0].title.contains("expires in 5 days"));

        let overdue = CertExpiryCheck.run_with(&ctx(), &[read("a.example", days(-75), days(15))]);
        assert_eq!(overdue.findings[0].severity, Severity::Medium);
        assert_eq!(overdue.findings[0].deduction.as_ref().unwrap().points, 2.0);
    }

    #[test]
    fn healthy_certificates_stay_quiet() {
        let outcome = CertExpiryCheck.run_with(
            &ctx(),
            &[
                read("a.example", days(-10), days(80)),
                read("b.example", days(-60), days(30)),
            ],
        );
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.is_none());
    }

    #[test]
    fn several_flagged_certificates_share_one_capped_finding() {
        let outcome = CertExpiryCheck.run_with(
            &ctx(),
            &[
                read("a.example", days(-90), days(-2)),
                read("b.example", days(-85), days(4)),
                read("c.example", days(-75), days(14)),
                read("d.example", days(-10), days(80)),
            ],
        );
        assert_eq!(outcome.findings.len(), 1);
        let finding = &outcome.findings[0];
        // Worst tier 5.0 plus 0.5 per extra flagged certificate.
        assert_eq!(finding.deduction.as_ref().unwrap().points, 6.0);
        assert!(finding.title.contains("3 TLS certificates"));
        // Oldest expiry first in the listing.
        let a = finding.explanation.find("a.example").unwrap();
        let b = finding.explanation.find("b.example").unwrap();
        assert!(a < b);
    }

    #[test]
    fn unreadable_certificates_skip_instead_of_claiming_clean() {
        let unreadable = Evidence::Unreadable {
            name: "a.example".to_string(),
            path: PathBuf::from("/etc/letsencrypt/live/a.example/cert.pem"),
        };
        let outcome = CertExpiryCheck.run_with(&ctx(), std::slice::from_ref(&unreadable));
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.unwrap().contains("administrator access"));

        // One healthy readable certificate does not clear the
        // unreadable one.
        let outcome = CertExpiryCheck.run_with(
            &ctx(),
            &[read("b.example", days(-10), days(80)), unreadable],
        );
        assert!(outcome.findings.is_empty());
        assert!(outcome.skipped.unwrap().contains("not judged"));
    }

    #[test]
    fn unreadable_certificates_are_named_beside_a_finding() {
        let outcome = CertExpiryCheck.run_with(
            &ctx(),
            &[
                read("a.example", days(-90), days(-1)),
                Evidence::Unreadable {
                    name: "b.example".to_string(),
                    path: PathBuf::from("/etc/letsencrypt/live/b.example/cert.pem"),
                },
            ],
        );
        assert_eq!(outcome.findings.len(), 1);
        assert!(outcome.findings[0].explanation.contains("b.example"));
        assert!(outcome.findings[0].explanation.contains("were not judged"));
    }

    #[test]
    fn not_yet_valid_certificate_scores_with_the_clock_note() {
        let outcome = CertExpiryCheck.run_with(&ctx(), &[read("a.example", days(3), days(90))]);
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].severity, Severity::High);
        assert_eq!(outcome.findings[0].deduction.as_ref().unwrap().points, 4.0);
        assert!(outcome.findings[0].title.contains("not valid yet"));
        assert!(outcome.findings[0].explanation.contains("machine's clock"));
    }
}
