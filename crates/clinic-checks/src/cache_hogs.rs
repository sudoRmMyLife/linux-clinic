//! ~/.cache hogs: per-app caches that ballooned.

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Impact,
    Safety, ScoreCategory, Severity,
};

const MAX_FINDINGS: usize = 8;

pub struct CacheHogsCheck;

impl Check for CacheHogsCheck {
    fn id(&self) -> &'static str {
        "cache-hogs"
    }

    fn family(&self) -> Family {
        Family::Disk
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let cache_root = ctx.home.join(".cache");
        if !cache_root.is_dir() {
            return CheckOutcome::clean();
        }
        let min = ctx.config.thresholds.cache_hog_min_bytes;
        let mut hogs: Vec<(String, std::path::PathBuf, u64)> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&cache_root) {
            for e in entries.flatten() {
                let path = e.path();
                if !path.is_dir() || ctx.config.is_protected(&path) {
                    continue;
                }
                let bytes = sys::dir_size(&path);
                if bytes >= min {
                    hogs.push((e.file_name().to_string_lossy().into_owned(), path, bytes));
                }
            }
        }
        hogs.sort_by_key(|a| std::cmp::Reverse(a.2));
        hogs.truncate(MAX_FINDINGS);

        if hogs.is_empty() {
            return CheckOutcome::clean();
        }

        let findings = hogs
            .into_iter()
            .map(|(name, path, bytes)| {
                let gb = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
                let points = (gb * 0.6).clamp(0.5, 2.5) as f32;
                Finding::new(
                    format!(
                        "cache-hog-{}",
                        name.replace(|c: char| !c.is_ascii_alphanumeric(), "-")
                    ),
                    self.id(),
                    Family::Disk,
                    format!("{} cache is {}", name, sys::human_bytes(bytes)),
                    format!(
                        "The {} cache under ~/.cache has grown to {}. Caches rebuild \
                         themselves as needed; clearing this one frees the space now and \
                         costs at most a slower first launch or a re-download.",
                        name,
                        sys::human_bytes(bytes)
                    ),
                    Severity::Low,
                )
                .with_impact(Impact::bytes(bytes))
                .with_deduction(Deduction::new(
                    ScoreCategory::ReclaimableJunk,
                    points,
                    format!("{} cache {}", name, sys::human_bytes(bytes)),
                ))
                .with_fix(FixPlan::new(
                    format!("Trash the {} cache", name),
                    Safety::Safe,
                    vec![FixStep::Trash {
                        paths: vec![path],
                        sudo: false,
                        description: format!("Move ~/.cache/{} to trash", name),
                    }],
                ))
            })
            .collect();
        CheckOutcome::findings(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::{Config, DistroInfo};

    #[test]
    fn finds_big_cache_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let hog = home.join(".cache").join("someapp");
        std::fs::create_dir_all(&hog).unwrap();
        // Sparse file: reports 600MB without filling the disk.
        let f = std::fs::File::create(hog.join("blob")).unwrap();
        f.set_len(600 * 1024 * 1024).unwrap();

        let ctx = CheckContext {
            home: home.to_path_buf(),
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: sys::now_unix(),
        };
        let outcome = CacheHogsCheck.run(&ctx);
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].id, "cache-hog-someapp");
    }
}
