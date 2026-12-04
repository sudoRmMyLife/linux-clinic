//! User configuration: `~/.config/linux-clinic/config.toml`.
//!
//! All fields optional; sane defaults apply. The older
//! `~/.config/clinic/config.toml` path is still read when present: the
//! legacy file loads first and the new file is layered on top of it, so
//! existing setups keep working. A malformed file is skipped with a
//! warning (see `load_warnings`) instead of discarding the other file's
//! settings. Example:
//!
//! ```toml
//! ignored_checks = ["ports"]
//! protected_paths = ["/home/me/important"]
//! trash_dir = "/home/me/.local/share/Trash"
//!
//! [thresholds]
//! journal_cap_mb = 500
//! artifact_age_days = 90
//!
//! [score_weights]
//! boot = 15
//! hygiene = 15
//! ```
//!
//! Score weight keys are the category keys: `disk-pressure`, `boot`,
//! `failed-services`, `reclaimable-junk`, `hygiene`, and
//! `package-freshness`. Weights are relative shares; scoring scales them
//! to the 0 to 100 range, and a weight of 0 stops that category from
//! affecting the score while its findings still show.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::finding::ScoreCategory;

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
    /// Optional trash directory override. Defaults to the freedesktop
    /// trash under the XDG data directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trash_dir: Option<PathBuf>,
    /// Optional score category weights by stable key. Missing keys use
    /// the built-in weights. The final score is scaled to 0-100.
    #[serde(default)]
    pub score_weights: BTreeMap<String, f32>,
    /// Config files that were actually read, in load order. Empty when
    /// the built-in defaults are in use. Not part of the TOML format.
    #[serde(default, skip_serializing)]
    pub loaded_from: Vec<PathBuf>,
    /// Problems found while loading, for example a malformed file that
    /// was skipped or an unknown score weight key. Loading from the
    /// default locations never fails on a bad file: the layers that did
    /// parse still apply, and the caller shows these warnings.
    #[serde(default, skip_serializing)]
    pub load_warnings: Vec<String>,
}

/// Partial mirror for TOML merging (all fields optional). Unknown keys
/// are rejected so a typo (ignored_check for ignored_checks) fails loudly
/// instead of silently doing nothing.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialConfig {
    thresholds: Option<PartialThresholds>,
    ignored_checks: Option<Vec<String>>,
    protected_paths: Option<Vec<PathBuf>>,
    trash_dir: Option<PathBuf>,
    score_weights: Option<BTreeMap<String, f32>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialThresholds {
    journal_cap_mb: Option<u64>,
    artifact_age_days: Option<u64>,
    giant_file_bytes: Option<u64>,
    giant_age_days: Option<u64>,
    trash_age_days: Option<u64>,
    cache_hog_min_bytes: Option<u64>,
    journal_min_report_bytes: Option<u64>,
}

/// The primary config path: `~/.config/linux-clinic/config.toml`.
pub fn primary_config_path() -> PathBuf {
    crate::sys::config_dir()
        .join("linux-clinic")
        .join("config.toml")
}

/// The legacy config path: `~/.config/clinic/config.toml`.
pub fn legacy_config_path() -> PathBuf {
    crate::sys::config_dir().join("clinic").join("config.toml")
}

impl Config {
    /// Parse TOML text into a Config merged over defaults.
    pub fn from_toml(text: &str) -> Result<Config, String> {
        let mut cfg = Config::default();
        cfg.apply_toml(text)?;
        Ok(cfg)
    }

    /// Layer one TOML document over the current values. Fields the
    /// document does not mention keep their current values, which is
    /// what makes the legacy-then-primary layering work.
    pub fn apply_toml(&mut self, text: &str) -> Result<(), String> {
        let partial: PartialConfig =
            toml::from_str(text).map_err(|e| format!("invalid config: {}", e))?;
        // Snapshot so a rejected layer leaves no partial changes behind.
        let before = self.clone();
        let cfg = self;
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
            cfg.protected_paths = v.into_iter().map(expand_home).collect();
        }
        if let Some(v) = partial.trash_dir {
            cfg.trash_dir = Some(expand_home(v));
        }
        if let Some(v) = partial.score_weights {
            let known: Vec<&str> = ScoreCategory::all().iter().map(|c| c.key()).collect();
            for key in v.keys() {
                if !known.contains(&key.as_str()) {
                    cfg.load_warnings.push(format!(
                        "unknown score weight '{}' ignored (known keys: {})",
                        key,
                        known.join(", ")
                    ));
                }
            }
            cfg.score_weights = v;
        }
        if let Err(e) = cfg.validate_thresholds() {
            *cfg = before;
            return Err(e);
        }
        Ok(())
    }

    fn validate_thresholds(&self) -> Result<(), String> {
        let t = &self.thresholds;
        // Bounds keep arithmetic (days * 86400, mb * 1024 * 1024) far
        // from overflow and catch unit mistakes early.
        let day_fields = [
            ("artifact_age_days", t.artifact_age_days),
            ("giant_age_days", t.giant_age_days),
            ("trash_age_days", t.trash_age_days),
        ];
        for (name, v) in day_fields {
            if v > 36_500 {
                return Err(format!(
                    "invalid config: thresholds.{} = {} is over 100 years of days",
                    name, v
                ));
            }
        }
        if t.journal_cap_mb > 10_000_000 {
            return Err(format!(
                "invalid config: thresholds.journal_cap_mb = {} is implausibly large",
                t.journal_cap_mb
            ));
        }
        let byte_fields = [
            ("giant_file_bytes", t.giant_file_bytes),
            ("cache_hog_min_bytes", t.cache_hog_min_bytes),
            ("journal_min_report_bytes", t.journal_min_report_bytes),
        ];
        for (name, v) in byte_fields {
            if v > (1u64 << 62) {
                return Err(format!(
                    "invalid config: thresholds.{} = {} is implausibly large",
                    name, v
                ));
            }
        }
        Ok(())
    }

    /// Load configuration. The legacy file
    /// (`~/.config/clinic/config.toml`) is read first when present, then
    /// the primary file (`~/.config/linux-clinic/config.toml`) is layered
    /// on top. Missing files simply mean defaults. A malformed or
    /// unreadable file is skipped with a warning in `load_warnings`, so
    /// one bad file never discards the settings from the other.
    pub fn load() -> Result<Config, String> {
        Config::load_from(&legacy_config_path(), &primary_config_path())
    }

    /// Load from explicit legacy and primary paths (used by tests).
    pub fn load_from(legacy: &Path, primary: &Path) -> Result<Config, String> {
        let mut cfg = Config::default();
        let mut paths: Vec<&Path> = Vec::new();
        if legacy != primary {
            paths.push(legacy);
        }
        paths.push(primary);
        for path in paths {
            match std::fs::read_to_string(path) {
                Ok(text) => match cfg.apply_toml(&text) {
                    Ok(()) => cfg.loaded_from.push(path.to_path_buf()),
                    Err(e) => cfg.load_warnings.push(format!(
                        "{}: {} (this file was skipped; other settings still apply)",
                        path.display(),
                        e
                    )),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => cfg.load_warnings.push(format!(
                    "cannot read {}: {} (this file was skipped)",
                    path.display(),
                    e
                )),
            }
        }
        // The same warning can fire once per layer (a migrated primary
        // file copies the legacy settings). Say each thing once.
        let mut seen: Vec<String> = Vec::new();
        cfg.load_warnings.retain(|w| {
            if seen.contains(w) {
                false
            } else {
                seen.push(w.clone());
                true
            }
        });
        Ok(cfg)
    }

    /// Load exactly one file (the `--config` flag). A missing or
    /// malformed file is an error here, because the user named it.
    pub fn load_file(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
        let mut cfg = Config::from_toml(&text).map_err(|e| format!("{}: {}", path.display(), e))?;
        cfg.loaded_from.push(path.to_path_buf());
        Ok(cfg)
    }

    pub fn weight_for(&self, category: ScoreCategory) -> f32 {
        self.score_weights
            .get(category.key())
            .copied()
            .filter(|w| w.is_finite())
            .map(|w| w.clamp(0.0, 100.0))
            .unwrap_or_else(|| category.weight())
    }

    pub fn trash_dir(&self) -> PathBuf {
        self.trash_dir.clone().unwrap_or_else(crate::sys::trash_dir)
    }

    /// The weight scoring effectively gives a category: the configured
    /// weights scaled so they add up to 100. Matches how the score
    /// scales category weights to the 0 to 100 range.
    pub fn effective_weight(&self, category: ScoreCategory) -> f32 {
        let total: f32 = ScoreCategory::all()
            .iter()
            .map(|c| self.weight_for(*c))
            .sum();
        if total <= 0.0 {
            return category.weight();
        }
        self.weight_for(category) / total * 100.0
    }

    /// True when the user set any score weight.
    pub fn weights_custom(&self) -> bool {
        !self.score_weights.is_empty()
    }

    /// A starter config file with every option explained. Used by
    /// `clinic config --init`; guaranteed to parse (see tests).
    pub fn example_toml() -> &'static str {
        EXAMPLE_TOML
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

fn expand_home(path: PathBuf) -> PathBuf {
    expand_home_with(&path, &crate::sys::home_dir())
}

/// Expand a leading `~/` (or a bare `~`) against `home`. Relative paths
/// are taken relative to `home` so a config never depends on the working
/// directory the clinic was started from.
pub fn expand_home_with(path: &Path, home: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if text == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = text.strip_prefix("~/") {
        return home.join(rest);
    }
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        home.join(path)
    }
}

const EXAMPLE_TOML: &str = "# Linux Clinic configuration.
# Every setting is optional. Delete a line to get the default back.
# Check ids for ignored_checks are listed in CHECKS.md.

# Checks to skip entirely, by id.
ignored_checks = []

# Paths no fix may ever touch.
protected_paths = []

# Where trashed files go. The default is ~/.local/share/Trash.
# trash_dir = \"~/.local/share/Trash\"

[thresholds]
# Journal size cap in MiB. Above this, the journal check suggests a vacuum.
journal_cap_mb = 500
# Dev artifacts (node_modules, target, .venv) untouched this long count as junk.
artifact_age_days = 90
# Files at least this many bytes are reported as giant files.
giant_file_bytes = 1073741824
# Giant files untouched this long get reported.
giant_age_days = 180
# Trash items older than this many days can be emptied (asks first).
trash_age_days = 30
# A ~/.cache subdirectory at least this many bytes is a cache hog.
cache_hog_min_bytes = 524288000
# Journals smaller than this are not reported at all.
journal_min_report_bytes = 104857600

[score_weights]
# How much each area counts toward the 0 to 100 health score.
# These are relative shares: they are scaled to add up to 100, so raising
# one lowers the others. Set a weight to 0 to stop that area from
# affecting the score (its findings are still shown with their reasons).
disk-pressure = 25
boot = 20
failed-services = 20
reclaimable-junk = 15
hygiene = 10
package-freshness = 10
";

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
    fn unknown_keys_are_rejected() {
        // A typo must fail loudly, not silently do nothing.
        assert!(Config::from_toml("ignored_check = [\"ports\"]\n").is_err());
        assert!(Config::from_toml("[thresholds]\njournal_cap_gb = 2\n").is_err());
    }

    #[test]
    fn absurd_thresholds_are_rejected() {
        assert!(Config::from_toml("[thresholds]\ntrash_age_days = 999999999\n").is_err());
        assert!(Config::from_toml("[thresholds]\njournal_cap_mb = 99999999999\n").is_err());
        // A rejected layer leaves no partial changes behind.
        let mut c = Config::from_toml("ignored_checks = [\"ports\"]\n").unwrap();
        assert!(c
            .apply_toml("[thresholds]\ntrash_age_days = 999999999\n")
            .is_err());
        assert!(c.is_ignored("ports"));
        assert_eq!(
            c.thresholds.trash_age_days,
            Config::default().thresholds.trash_age_days
        );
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

    #[test]
    fn parses_weights_and_trash_dir() {
        let c = Config::from_toml(
            "trash_dir = \"/tmp/clinic-trash\"\n[score_weights]\nboot = 15\nhygiene = 15\n",
        )
        .unwrap();
        assert_eq!(c.weight_for(ScoreCategory::Boot), 15.0);
        assert_eq!(c.weight_for(ScoreCategory::Hygiene), 15.0);
        assert_eq!(
            c.weight_for(ScoreCategory::DiskPressure),
            ScoreCategory::DiskPressure.weight()
        );
        assert_eq!(c.trash_dir(), PathBuf::from("/tmp/clinic-trash"));
    }

    #[test]
    fn legacy_file_is_layered_under_primary() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("clinic").join("config.toml");
        let primary = dir.path().join("linux-clinic").join("config.toml");
        std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        std::fs::create_dir_all(primary.parent().unwrap()).unwrap();
        std::fs::write(
            &legacy,
            "ignored_checks = [\"ports\"]\n[thresholds]\njournal_cap_mb = 200\n",
        )
        .unwrap();
        std::fs::write(&primary, "[thresholds]\nartifact_age_days = 30\n").unwrap();
        let c = Config::load_from(&legacy, &primary).unwrap();
        assert!(c.is_ignored("ports"));
        assert_eq!(c.thresholds.journal_cap_mb, 200);
        assert_eq!(c.thresholds.artifact_age_days, 30);
        assert_eq!(c.loaded_from, vec![legacy, primary]);
        assert!(c.load_warnings.is_empty());
    }

    #[test]
    fn malformed_primary_warns_and_keeps_legacy() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("legacy.toml");
        let primary = dir.path().join("config.toml");
        std::fs::write(&legacy, "ignored_checks = [\"ports\"]\n").unwrap();
        std::fs::write(&primary, "this is [not toml").unwrap();
        let c = Config::load_from(&legacy, &primary).unwrap();
        assert!(c.is_ignored("ports"));
        assert_eq!(c.loaded_from, vec![legacy]);
        assert_eq!(c.load_warnings.len(), 1);
        assert!(c.load_warnings[0].contains("skipped"));
    }

    #[test]
    fn missing_files_mean_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let c = Config::load_from(&dir.path().join("nope.toml"), &dir.path().join("also.toml"))
            .unwrap();
        assert!(c.loaded_from.is_empty());
        assert!(c.load_warnings.is_empty());
        assert_eq!(c.thresholds.journal_cap_mb, 500);
    }

    #[test]
    fn load_file_errors_on_missing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Config::load_file(&dir.path().join("missing.toml")).is_err());
    }

    #[test]
    fn unknown_weight_key_warns() {
        let c = Config::from_toml("[score_weights]\nboot = 10\nnonsense = 5\n").unwrap();
        assert_eq!(c.weight_for(ScoreCategory::Boot), 10.0);
        assert_eq!(c.load_warnings.len(), 1);
        assert!(c.load_warnings[0].contains("nonsense"));
    }

    #[test]
    fn effective_weights_add_up_to_100() {
        let c = Config::from_toml("[score_weights]\ndisk-pressure = 50\nhygiene = 0\n").unwrap();
        assert!(c.weights_custom());
        assert_eq!(c.effective_weight(ScoreCategory::Hygiene), 0.0);
        let sum: f32 = ScoreCategory::all()
            .iter()
            .map(|cat| c.effective_weight(*cat))
            .sum();
        assert!((sum - 100.0).abs() < 0.01);
        let d = Config::default();
        assert!(!d.weights_custom());
        assert_eq!(d.effective_weight(ScoreCategory::DiskPressure), 25.0);
    }

    #[test]
    fn example_toml_parses_and_matches_defaults() {
        let c = Config::from_toml(Config::example_toml()).unwrap();
        assert_eq!(c.thresholds.journal_cap_mb, 500);
        assert_eq!(c.thresholds.giant_file_bytes, 1024 * 1024 * 1024);
        assert_eq!(c.weight_for(ScoreCategory::DiskPressure), 25.0);
        assert!(c.trash_dir.is_none());
        assert!(c.load_warnings.is_empty());
    }

    #[test]
    fn expand_home_cases() {
        let home = Path::new("/home/me");
        assert_eq!(
            expand_home_with(Path::new("~"), home),
            PathBuf::from("/home/me")
        );
        assert_eq!(
            expand_home_with(Path::new("~/Trash"), home),
            PathBuf::from("/home/me/Trash")
        );
        assert_eq!(
            expand_home_with(Path::new("/var/trash"), home),
            PathBuf::from("/var/trash")
        );
        assert_eq!(
            expand_home_with(Path::new("relative/trash"), home),
            PathBuf::from("/home/me/relative/trash")
        );
    }
}
