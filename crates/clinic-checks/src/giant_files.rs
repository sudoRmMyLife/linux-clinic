//! Giant old files: report only. Your files are your business; the clinic
//! just points at the ones gathering dust.

use clinic_core::sys;
use clinic_core::{Check, CheckContext, CheckOutcome, Family, Finding, Impact, Severity};

const MAX_DEPTH: usize = 5;
const MAX_LISTED: usize = 10;

pub struct GiantFilesCheck;

impl Check for GiantFilesCheck {
    fn id(&self) -> &'static str {
        "giant-files"
    }

    fn family(&self) -> Family {
        Family::Disk
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let min_bytes = ctx.config.thresholds.giant_file_bytes;
        let min_age = ctx.config.thresholds.giant_age_days;
        let trash = ctx.config.trash_dir();
        let mut giants: Vec<(std::path::PathBuf, u64, u64)> = Vec::new();

        sys::walk_bounded(&ctx.home, MAX_DEPTH, false, &mut |path, meta, _depth| {
            if !meta.is_file() || meta.len() < min_bytes {
                return;
            }
            if path.starts_with(&trash) || ctx.config.is_protected(path) {
                return;
            }
            if let Some(age) = sys::age_days(path, ctx.now_unix) {
                if age >= min_age {
                    giants.push((path.to_path_buf(), meta.len(), age));
                }
            }
        });

        if giants.is_empty() {
            return CheckOutcome::clean();
        }
        giants.sort_by_key(|a| std::cmp::Reverse(a.1));
        let total: u64 = giants.iter().map(|(_, b, _)| *b).sum();
        let listed: Vec<String> = giants
            .iter()
            .take(MAX_LISTED)
            .map(|(p, b, age)| {
                format!(
                    "{} ({}, untouched {} days)",
                    p.display(),
                    sys::human_bytes(*b),
                    age
                )
            })
            .collect();

        let finding = Finding::new(
            "giant-old-files",
            self.id(),
            Family::Disk,
            format!(
                "{} giant files untouched for {}+ days ({})",
                giants.len(),
                min_age,
                sys::human_bytes(total)
            ),
            format!(
                "These files are each at least {} and have not been modified in {}+ days. \
                 The clinic never deletes your files; this is just a pointer in case some \
                 are forgotten downloads or old exports:\n{}",
                sys::human_bytes(min_bytes),
                min_age,
                listed.join("\n")
            ),
            Severity::Info,
        )
        .with_impact(Impact::bytes(total));
        CheckOutcome::findings(vec![finding])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::{Config, DistroInfo};

    #[test]
    fn reports_giant_old_file() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let big = home.join("old-video.mkv");
        std::fs::write(&big, vec![0u8; 1024]).unwrap();
        // Shrink thresholds for the test via config.
        let mut config = Config::default();
        config.thresholds.giant_file_bytes = 512;
        config.thresholds.giant_age_days = 0;
        let ctx = CheckContext {
            home: home.to_path_buf(),
            config,
            distro: DistroInfo::unknown(),
            now_unix: sys::now_unix(),
        };
        let outcome = GiantFilesCheck.run(&ctx);
        assert_eq!(outcome.findings.len(), 1);
        assert!(outcome.findings[0].fix.is_none());
    }
}
