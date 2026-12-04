//! User configuration: `~/.config/clinic/config.toml`.
//!
//! All fields optional; sane defaults apply. Example:
//!
//! ```toml
//! ignored_checks = ["ports"]
//! protected_paths = ["/home/me/important"]
//!
//! [thresholds]
//! journal_cap_mb = 500
//! artifact_age_days = 90
//! ```

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Thresholds {
    /// Journal size cap in MiB; above this the journal check fires.
    pub journal_cap_mb: u64,
    /// Dev artifacts untouched for this many days count as graveyards.
    pub artifact_age_days: u64,
    /// Files at least this large are "giant".
    pub giant_file_bytes: u64,
    /// Giant files untouched for this many days get reported.
    pub giant_age_days: u64,
    /// Trash items older than this many days can be emptied.
    pub trash_age_days: u64,
    /// A ~/.cache subdirectory at least this large is a "hog".
    pub cache_hog_min_bytes: u64,
    /// Minimum journal size worth reporting (avoid noise on small journals).
    pub journal_min_report_bytes: u64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            journal_cap_mb: 500,
            artifact_age_days: 90,
            giant_file_bytes: 1024 * 1024 * 1024, // 1 GiB
            giant_age_days: 180,
            trash_age_days: 30,
            cache_hog_min_bytes: 500 * 1024 * 1024, // 500 MiB
            journal_min_report_bytes: 100 * 1024 * 1024, // 100 MiB
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub thresholds: Thresholds,
    /// Check ids to skip entirely.
    #[serde(default)]
    pub ignored_checks: Vec<String>,
    /// Paths no fix may ever touch.
    #[serde(default)]
    pub protected_paths: Vec<PathBuf>,
}

/// Partial mirror for TOML merging (all fields optional).
#[derive(Debug, Default, Deserialize)]
struct PartialConfig {
    thresholds: Option<PartialThresholds>,
    ignored_checks: Option<Vec<String>>,
    protected_paths: Option<Vec<PathBuf>>,
}

#[derive(Debug, Default, Deserialize)]
struct PartialThresholds {
    journal_cap_mb: Option<u64>,
    artifact_age_days: Option<u64>,
    giant_file_bytes: Option<u64>,
    giant_age_days: Option<u64>,
    trash_age_days: Option<u64>,
    cache_hog_min_bytes: Option<u64>,
    journal_min_report_bytes: Option<u64>,
}

impl Config {
    /// Parse TOML text into a Config merged over defaults.
    pub fn from_toml(text: &str) -> Result<Config, String> {
        let partial: PartialConfig =
            toml::from_str(text).map_err(|e| format!("invalid config: {}", e))?;
        let mut cfg = Config::default();
        if let Some(t) = partial.thresholds {
            let d = &mut cfg.thresholds;
            if let Some(v) = t.journal_cap_mb {
                d.journal_cap_mb = v;
            }
            if let Some(v) = t.artifact_age_days {
                d.artifact_age_days = v;
            }
            if let Some(v) = t.giant_file_bytes {
                d.giant_file_bytes = v;
            }
            if let Some(v) = t.giant_age_days {
                d.giant_age_days = v;
            }
            if let Some(v) = t.trash_age_days {
                d.trash_age_days = v;
            }
            if let Some(v) = t.cache_hog_min_bytes {
                d.cache_hog_min_bytes = v;
            }
            if let Some(v) = t.journal_min_report_bytes {
                d.journal_min_report_bytes = v;
            }
        }
        if let Some(v) = partial.ignored_checks {
            cfg.ignored_checks = v;
        }
        if let Some(v) = partial.protected_paths {
            cfg.protected_paths = v;
        }
        Ok(cfg)
    }

    /// Load from `~/.config/clinic/config.toml`; defaults when absent.
    /// A malformed file returns Err so the caller can warn, not crash.
    pub fn load() -> Result<Config, String> {
        let path = crate::sys::config_dir().join("clinic").join("config.toml");
        match std::fs::read_to_string(&path) {
            Ok(text) => Config::from_toml(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("cannot read {}: {}", path.display(), e)),
        }
    }

    pub fn is_ignored(&self, check_id: &str) -> bool {
        self.ignored_checks.iter().any(|c| c == check_id)
    }

    /// True if `path` is inside (or equal to) a protected path.
    pub fn is_protected(&self, path: &std::path::Path) -> bool {
        self.protected_paths
            .iter()
            .any(|p| path == p || path.starts_with(p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane() {
        let c = Config::default();
        assert_eq!(c.thresholds.journal_cap_mb, 500);
        assert_eq!(c.thresholds.artifact_age_days, 90);
        assert!(c.ignored_checks.is_empty());
    }

    #[test]
    fn parses_partial_toml() {
        let c = Config::from_toml(
            "ignored_checks = [\"ports\"]\nprotected_paths = [\"/home/me/keep\"]\n[thresholds]\njournal_cap_mb = 200\n",
        )
        .unwrap();
        assert!(c.is_ignored("ports"));
        assert_eq!(c.thresholds.journal_cap_mb, 200);
        assert_eq!(c.thresholds.artifact_age_days, 90);
        assert!(c.is_protected(std::path::Path::new("/home/me/keep/file.txt")));
        assert!(!c.is_protected(std::path::Path::new("/home/me/other")));
    }

    #[test]
    fn bad_toml_errors() {
        assert!(Config::from_toml("this is [not toml").is_err());
    }
}
