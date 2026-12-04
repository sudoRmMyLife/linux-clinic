//! Change tracking: snapshots of each checkup, diffed against the last one.
//!
//! Stored as JSON at ~/.local/share/clinic/snapshots.json (last 20 kept).
//! Local only; nothing leaves the machine.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::check::Report;
use crate::sys;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub taken_at_unix: u64,
    pub score_total: u8,
    pub findings_count: usize,
    /// (name, bytes) for top-level home subdirectories, largest first.
    pub home_subdir_bytes: Vec<(String, u64)>,
    pub enabled_services: Vec<String>,
    pub listening_ports: Vec<u16>,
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
        match std::fs::read_to_string(&self.path) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    /// Append a snapshot, keeping the most recent 20.
    pub fn save(&self, snapshot: Snapshot) -> std::io::Result<()> {
        let mut all = self.load();
        all.push(snapshot);
        if all.len() > 20 {
            let excess = all.len() - 20;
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

    #[test]
    fn store_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SnapshotStore::at(tmp.path().join("snapshots.json"));
        store.save(snap(50, vec![])).unwrap();
        store.save(snap(60, vec![])).unwrap();
        assert_eq!(store.last().unwrap().score_total, 60);
        assert_eq!(store.load().len(), 2);
    }
}
