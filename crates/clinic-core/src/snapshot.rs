//! Change tracking: snapshots of each checkup, diffed against the last one.
//!
//! Stored as JSON at ~/.local/share/clinic/snapshots.json (last 20 kept).
//! Local only; nothing leaves the machine.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::check::Report;
use crate::finding::ScoreCategory;
use crate::sys;

/// Snapshots kept per machine. Older checkups fall out of the
/// window; `clinic history` says so instead of pretending the
/// record reaches back forever.
pub const SNAPSHOT_LIMIT: usize = 20;

/// Points deducted in one score category at snapshot time.
/// Recorded so `clinic history` can name the area that
/// improved or slipped, not just the total.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotCategory {
    pub category: ScoreCategory,
    pub deducted: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub taken_at_unix: u64,
    pub score_total: u8,
    pub findings_count: usize,
    /// (name, bytes) for top-level home subdirectories, largest first.
    pub home_subdir_bytes: Vec<(String, u64)>,
    pub enabled_services: Vec<String>,
    pub listening_ports: Vec<u16>,
    /// Per-category deducted points. Snapshots recorded before
    /// this field existed load with an empty list, and history
    /// reports the category trend as unavailable for them.
    #[serde(default)]
    pub categories: Vec<SnapshotCategory>,
}

impl Snapshot {
    /// Capture a snapshot from a report plus live system state.
    pub fn capture(report: &Report, home: &std::path::Path) -> Snapshot {
        let mut subdirs: Vec<(String, u64)> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(home) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    subdirs.push((name, sys::dir_size(&p)));
                }
            }
        }
        subdirs.sort_by_key(|a| std::cmp::Reverse(a.1));
        subdirs.truncate(12);

        Snapshot {
            taken_at_unix: report.generated_at_unix,
            score_total: report.score.total,
            findings_count: report.findings.len(),
            home_subdir_bytes: subdirs,
            enabled_services: enabled_services(),
            listening_ports: listening_ports(),
            categories: report
                .score
                .categories
                .iter()
                .map(|c| SnapshotCategory {
                    category: c.category,
                    deducted: if c.deducted.is_finite() {
                        c.deducted.max(0.0)
                    } else {
                        0.0
                    },
                })
                .collect(),
        }
    }

    /// Human lines describing what changed since `old`.
    pub fn diff(&self, old: &Snapshot) -> Vec<String> {
        let mut lines = Vec::new();

        if self.score_total != old.score_total {
            let delta = self.score_total as i32 - old.score_total as i32;
            lines.push(format!(
                "Health score {} -> {} ({:+}) since {}",
                old.score_total,
                self.score_total,
                delta,
                sys::format_date(old.taken_at_unix)
            ));
        }

        // Directory growth > 100 MB.
        for (name, bytes) in &self.home_subdir_bytes {
            let before = old
                .home_subdir_bytes
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, b)| *b)
                .unwrap_or(0);
            let growth = *bytes as i64 - before as i64;
            if growth > 100 * 1024 * 1024 {
                lines.push(format!(
                    "~{} grew by {} (now {})",
                    name,
                    sys::human_bytes(growth as u64),
                    sys::human_bytes(*bytes)
                ));
            } else if growth < -(100 * 1024 * 1024) {
                lines.push(format!(
                    "~{} shrank by {} (now {})",
                    name,
                    sys::human_bytes((-growth) as u64),
                    sys::human_bytes(*bytes)
                ));
            }
        }

        for svc in &self.enabled_services {
            if !old.enabled_services.contains(svc) {
                lines.push(format!("New enabled service: {}", svc));
            }
        }
        for port in &self.listening_ports {
            if !old.listening_ports.contains(port) {
                lines.push(format!("New listening port: {}", port));
            }
        }

        lines
    }
}

fn enabled_services() -> Vec<String> {
    let out = match sys::run_capture(
        "systemctl",
        &[
            "list-unit-files",
            "--state=enabled",
            "--no-legend",
            "--no-pager",
        ],
    ) {
        Some(o) if o.success => o,
        _ => return Vec::new(),
    };
    out.stdout
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(|s| s.to_string())
        .collect()
}

fn listening_ports() -> Vec<u16> {
    let mut ports: Vec<u16> = Vec::new();
    if let Some(out) = sys::run_capture("ss", &["-tlnH"]) {
        for line in out.stdout.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 4 {
                if let Some(port) = fields[3].rsplit(':').next().and_then(|p| p.parse().ok()) {
                    ports.push(port);
                }
            }
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Record a checkup: capture its snapshot, attach the change
/// lines against the previous snapshot to the report, and
/// append the snapshot to the store. Every surface that runs a
/// recording checkup (text check, fix runs, the interactive
/// interface) goes through here so the record can never drift
/// between them. Returns false when the snapshot could not be
/// written; the change lines are still attached.
pub fn record_checkup(report: &mut Report, home: &std::path::Path, store: &SnapshotStore) -> bool {
    let snapshot = Snapshot::capture(report, home);
    report.changes = match store.last() {
        Some(prev) => snapshot.diff(&prev),
        None => Vec::new(),
    };
    store.save(snapshot).is_ok()
}

/// JSON snapshot store.
pub struct SnapshotStore {
    path: PathBuf,
}

impl SnapshotStore {
    pub fn system() -> Self {
        SnapshotStore {
            path: sys::clinic_data_dir().join("snapshots.json"),
        }
    }

    pub fn at(path: PathBuf) -> Self {
        SnapshotStore { path }
    }

    pub fn load(&self) -> Vec<Snapshot> {
        self.load_detailed().0
    }

    /// Load snapshots, naming why the record is empty when the
    /// file exists but cannot be read or parsed. A missing file
    /// is a fresh start, not a problem, and returns no warning.
    pub fn load_detailed(&self) -> (Vec<Snapshot>, Option<String>) {
        match std::fs::read_to_string(&self.path) {
            Ok(text) => match serde_json::from_str(&text) {
                Ok(all) => (all, None),
                Err(_) => (
                    Vec::new(),
                    Some(format!(
                        "the snapshot file at {} could not be parsed, so history starts fresh; the next checkup rewrites it",
                        self.path.display()
                    )),
                ),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Vec::new(), None),
            Err(_) => (
                Vec::new(),
                Some(format!(
                    "the snapshot file at {} could not be read",
                    self.path.display()
                )),
            ),
        }
    }

    /// Append a snapshot, keeping the most recent ones.
    pub fn save(&self, snapshot: Snapshot) -> std::io::Result<()> {
        let mut all = self.load();
        all.push(snapshot);
        if all.len() > SNAPSHOT_LIMIT {
            let excess = all.len() - SNAPSHOT_LIMIT;
            all.drain(0..excess);
        }
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = serde_json::to_string_pretty(&all).unwrap_or_else(|_| "[]".into());
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, &self.path)
    }

    pub fn last(&self) -> Option<Snapshot> {
        self.load().into_iter().last()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(score: u8, dirs: Vec<(String, u64)>) -> Snapshot {
        Snapshot {
            taken_at_unix: 1_700_000_000,
            score_total: score,
            findings_count: 3,
            home_subdir_bytes: dirs,
            enabled_services: vec!["a.service".into()],
            listening_ports: vec![22],
            categories: vec![SnapshotCategory {
                category: ScoreCategory::Hygiene,
                deducted: 2.0,
            }],
        }
    }

    #[test]
    fn diff_reports_growth_and_score() {
        let old = snap(70, vec![(".cache".into(), 100 * 1024 * 1024)]);
        let mut new = snap(82, vec![(".cache".into(), 400 * 1024 * 1024)]);
        new.enabled_services.push("b.service".into());
        new.listening_ports.push(8080);
        let lines = new.diff(&old);
        assert!(lines.iter().any(|l| l.contains("70 -> 82")));
        assert!(lines.iter().any(|l| l.contains(".cache grew")));
        assert!(lines.iter().any(|l| l.contains("b.service")));
        assert!(lines.iter().any(|l| l.contains("8080")));
    }

    fn report_with_score(total: u8) -> Report {
        let mut score = crate::scoring::ScoreReport::compute(&[]);
        score.total = total;
        Report {
            schema_version: 1,
            generated_at_unix: 1_700_000_000,
            generated_at: String::new(),
            distro: crate::distro::DistroInfo::unknown(),
            score,
            findings: Vec::new(),
            skipped: Vec::new(),
            changes: Vec::new(),
        }
    }

    #[test]
    fn record_checkup_saves_and_attaches_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(home.join(".cache")).unwrap();
        let store = SnapshotStore::at(tmp.path().join("snapshots.json"));

        let mut first = report_with_score(80);
        assert!(record_checkup(&mut first, &home, &store));
        assert!(first.changes.is_empty(), "first checkup has no previous");
        assert_eq!(store.load().len(), 1);
        assert_eq!(store.last().unwrap().score_total, 80);

        let mut second = report_with_score(90);
        assert!(record_checkup(&mut second, &home, &store));
        assert_eq!(store.load().len(), 2);
        assert!(
            second.changes.iter().any(|l| l.contains("80 -> 90")),
            "change lines name the score move: {:?}",
            second.changes
        );
    }

    #[test]
    fn store_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SnapshotStore::at(tmp.path().join("snapshots.json"));
        store.save(snap(50, vec![])).unwrap();
        store.save(snap(60, vec![])).unwrap();
        assert_eq!(store.last().unwrap().score_total, 60);
        assert_eq!(store.load().len(), 2);
    }

    #[test]
    fn old_snapshot_json_without_categories_still_loads() {
        // Snapshots recorded before the categories field
        // existed must keep loading; history treats their
        // category trend as unavailable instead of failing.
        let old = r#"[{
            "taken_at_unix": 1700000000,
            "score_total": 70,
            "findings_count": 4,
            "home_subdir_bytes": [[".cache", 123]],
            "enabled_services": ["a.service"],
            "listening_ports": [22]
        }]"#;
        let all: Vec<Snapshot> = serde_json::from_str(old).expect("old snapshot JSON must load");
        assert_eq!(all.len(), 1);
        assert!(all[0].categories.is_empty());
    }

    #[test]
    fn load_detailed_names_a_corrupt_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("snapshots.json");
        std::fs::write(&path, "not json").unwrap();
        let store = SnapshotStore::at(path);
        let (all, warning) = store.load_detailed();
        assert!(all.is_empty());
        assert!(warning
            .expect("a corrupt file must be named")
            .contains("could not be parsed"));
        // A missing file is a fresh start, not a warning.
        let fresh = SnapshotStore::at(tmp.path().join("absent.json"));
        let (all, warning) = fresh.load_detailed();
        assert!(all.is_empty());
        assert!(warning.is_none());
    }
}
