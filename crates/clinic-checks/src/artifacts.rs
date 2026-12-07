//! Dev artifact graveyards: node_modules, target/, .venv and friends in
//! projects nobody has touched for months.

use std::path::{Path, PathBuf};

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Impact,
    Safety, ScoreCategory, Severity,
};

const ARTIFACT_DIRS: [&str; 7] = [
    "node_modules",
    "target",
    ".venv",
    "venv",
    ".tox",
    "__pycache__",
    ".next",
];

const MIN_ARTIFACT_BYTES: u64 = 10 * 1024 * 1024;
const MAX_FINDINGS: usize = 10;
const MAX_DEPTH: usize = 4;

pub struct ArtifactsCheck;

struct Artifact {
    path: PathBuf,
    project: PathBuf,
    bytes: u64,
    idle_days: u64,
}

impl Check for ArtifactsCheck {
    fn id(&self) -> &'static str {
        "dev-artifacts"
    }

    fn family(&self) -> Family {
        Family::Disk
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let mut artifacts = Vec::new();
        scan_dir(&ctx.home, 0, ctx, &mut artifacts);
        artifacts.sort_by_key(|a| std::cmp::Reverse(a.bytes));
        artifacts.truncate(MAX_FINDINGS);

        if artifacts.is_empty() {
            return CheckOutcome::clean();
        }

        let findings = artifacts
            .into_iter()
            .map(|a| {
                let name = a
                    .path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let project_name = a
                    .project
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let gb = a.bytes as f64 / (1024.0 * 1024.0 * 1024.0);
                let points = (gb * 0.7).clamp(0.5, 3.0) as f32;
                Finding::new(
                    format!("artifact-{}", slug(&a.path)),
                    self.id(),
                    Family::Disk,
                    format!(
                        "{} in {} takes {}",
                        name,
                        project_name,
                        sys::human_bytes(a.bytes)
                    ),
                    format!(
                        "The project at {} has not been touched in {} days. Its {} directory \
                         is fully rebuildable (dependencies reinstall on demand), so it is \
                         safe to send to the trash. Restore it any time with `clinic undo`.",
                        a.project.display(),
                        a.idle_days,
                        name
                    ),
                    Severity::Low,
                )
                .with_impact(Impact::bytes(a.bytes))
                .with_deduction(Deduction::new(
                    ScoreCategory::ReclaimableJunk,
                    points,
                    format!(
                        "Idle {} in {} ({})",
                        name,
                        project_name,
                        sys::human_bytes(a.bytes)
                    ),
                ))
                .with_fix(FixPlan::new(
                    format!("Trash {} in {}", name, project_name),
                    Safety::Safe,
                    vec![FixStep::Trash {
                        paths: vec![a.path.clone()],
                        sudo: false,
                        description: format!("Move {} to trash", a.path.display()),
                    }],
                ))
            })
            .collect();
        CheckOutcome::findings(findings)
    }
}

fn scan_dir(dir: &Path, depth: usize, ctx: &CheckContext, out: &mut Vec<Artifact>) {
    if depth > MAX_DEPTH {
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if ARTIFACT_DIRS.contains(&name.as_str()) {
            // Project = parent dir. Activity = newest mtime in the project
            // outside this artifact dir.
            if ctx.config.is_protected(&path) {
                continue;
            }
            let bytes = sys::dir_size(&path);
            if bytes < MIN_ARTIFACT_BYTES {
                continue;
            }
            let idle = project_idle_days(dir, &path, ctx.now_unix);
            if idle >= ctx.config.thresholds.artifact_age_days {
                out.push(Artifact {
                    path: path.clone(),
                    project: dir.to_path_buf(),
                    bytes,
                    idle_days: idle,
                });
            }
            continue; // never descend into artifacts
        }
        if name.starts_with('.') {
            continue; // skip hidden dirs (.cache, .local, .git, ...)
        }
        scan_dir(&path, depth + 1, ctx, out);
    }
}

/// Days since the project was last touched. Activity counts both the
/// project files and the artifact directory itself: a fresh install or
/// build inside node_modules means the project is in use even when the
/// source files have not changed. Without the artifact side, a project
/// that runs daily but is edited rarely looks idle and its live
/// dependencies get flagged as graveyard junk.
fn project_idle_days(project: &Path, artifact: &Path, now: u64) -> u64 {
    let mut newest: u64 = 0;
    if let Ok(entries) = std::fs::read_dir(project) {
        for e in entries.flatten() {
            let p = e.path();
            if p == artifact {
                continue;
            }
            if let Some(m) = sys::newest_mtime(&p, 2) {
                newest = newest.max(m);
            }
        }
    }
    if let Some(m) = sys::newest_mtime(artifact, 2) {
        newest = newest.max(m);
    }
    if newest == 0 {
        return 0;
    }
    now.saturating_sub(newest) / 86_400
}

/// Short stable slug for finding ids, built from the last
/// two path components (project folder and artifact folder)
/// plus a short hash of the full path. The hash keeps ids
/// unique when two projects end with the same directory
/// names, and the two-component limit keeps the home path
/// and the user name out of the id: ids travel into shared
/// reports, where a full path tail would name the user.
fn slug(path: &Path) -> String {
    let s = path.display().to_string();
    let mut tail: Vec<String> = path
        .components()
        .rev()
        .take(2)
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    tail.reverse();
    let joined = if tail.is_empty() {
        "artifact".to_string()
    } else {
        tail.join("-")
    };
    let mut out = String::new();
    for c in joined.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_matches('-').to_string();
    let out = if out.is_empty() {
        "artifact".to_string()
    } else {
        out
    };
    let tail = if out.len() > 40 {
        out[out.len() - 40..].to_string()
    } else {
        out
    };
    format!("{}-{:08x}", tail, fnv1a(s.as_bytes()))
}

fn fnv1a(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for b in bytes {
        hash ^= *b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::{Config, DistroInfo};

    fn ctx(home: PathBuf) -> CheckContext {
        CheckContext {
            home,
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: sys::now_unix(),
        }
    }

    #[test]
    fn finds_idle_node_modules() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let project = home.join("old-project");
        let nm = project.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        std::fs::write(nm.join("big.bin"), vec![0u8; 11 * 1024 * 1024]).unwrap();
        std::fs::write(project.join("index.js"), "x").unwrap();

        // Backdate the project source and the artifact by 200 days:
        // both sides idle is what makes a graveyard.
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(200 * 86_400);
        let f = std::fs::File::open(project.join("index.js")).unwrap();
        f.set_modified(old).unwrap();
        let f = std::fs::File::open(nm.join("big.bin")).unwrap();
        f.set_modified(old).unwrap();
        let f = std::fs::File::open(&nm).unwrap();
        f.set_modified(old).unwrap();

        let outcome = ArtifactsCheck.run(&ctx(home.to_path_buf()));
        assert_eq!(outcome.findings.len(), 1);
        assert!(outcome.findings[0].id.starts_with("artifact-"));
        assert!(outcome.findings[0].fix.is_some());
    }

    #[test]
    fn fresh_artifact_means_active_project() {
        // Source untouched for 200 days, but dependencies were installed
        // yesterday: the project runs, so it is not a graveyard.
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let project = home.join("running-app");
        let nm = project.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        std::fs::write(nm.join("big.bin"), vec![0u8; 11 * 1024 * 1024]).unwrap();
        std::fs::write(project.join("index.js"), "x").unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(200 * 86_400);
        let f = std::fs::File::open(project.join("index.js")).unwrap();
        f.set_modified(old).unwrap();

        let outcome = ArtifactsCheck.run(&ctx(home.to_path_buf()));
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn slugs_are_unique_for_same_tail_paths() {
        let a = slug(Path::new("/home/a/work/app/node_modules"));
        let b = slug(Path::new("/home/b/work/app/node_modules"));
        assert_ne!(a, b);
        assert!(a.len() <= 49);
    }

    #[test]
    fn slugs_keep_the_home_path_out_of_the_id() {
        // Ids travel into shared reports (the bundle, the
        // score card), so the user name and the home path
        // must never be readable in one.
        let id = slug(Path::new("/home/mehdi/app/node_modules"));
        assert!(!id.contains("mehdi"), "{}", id);
        assert!(!id.contains("home"), "{}", id);
        assert!(id.starts_with("app-node-modules-"), "{}", id);
        let deep = slug(Path::new("/var/home/alice/work/site/target"));
        assert!(!deep.contains("alice"), "{}", deep);
        assert!(deep.starts_with("site-target-"), "{}", deep);
    }

    #[test]
    fn active_project_is_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let project = home.join("active");
        let nm = project.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        std::fs::write(nm.join("big.bin"), vec![0u8; 11 * 1024 * 1024]).unwrap();
        std::fs::write(project.join("index.js"), "x").unwrap();

        let outcome = ArtifactsCheck.run(&ctx(home.to_path_buf()));
        assert!(outcome.findings.is_empty());
    }
}
