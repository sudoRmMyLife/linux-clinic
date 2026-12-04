//! Snap and Flatpak leftovers: old snap revisions, unused flatpak
//! runtimes, and app data left behind by uninstalled flatpaks.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Impact,
    Safety, ScoreCategory, Severity,
};

const SNAP_REPORT_BYTES: u64 = 200 * 1024 * 1024;
const FLATPAK_RUNTIME_REPORT_BYTES: u64 = 200 * 1024 * 1024;
const LEFTOVER_DATA_REPORT_BYTES: u64 = 50 * 1024 * 1024;
const MAX_FIX_STEPS: usize = 20;
const SNAP_SNAPS_DIR: &str = "/var/lib/snapd/snaps";

pub struct AppPackagesCheck;

impl Check for AppPackagesCheck {
    fn id(&self) -> &'static str {
        "app-packages"
    }

    fn family(&self) -> Family {
        Family::Packages
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let has_snap = sys::which("snap");
        let has_flatpak = sys::which("flatpak");
        if !has_snap && !has_flatpak {
            return CheckOutcome::skipped("snap and flatpak not installed");
        }
        let mut findings = Vec::new();
        let mut examined = false;
        if has_snap {
            if let Some(f) = snap_finding() {
                findings.push(f);
                examined = true;
            } else if snap_list_ran() {
                examined = true;
            }
        }
        if has_flatpak {
            let (mut flatpak_findings, ran) = flatpak_findings(ctx);
            findings.append(&mut flatpak_findings);
            examined = examined || ran;
        }
        if !examined {
            return CheckOutcome::skipped("snap/flatpak tools did not answer");
        }
        if findings.is_empty() {
            CheckOutcome::clean()
        } else {
            CheckOutcome::findings(findings)
        }
    }
}

fn snap_list_ran() -> bool {
    matches!(sys::run_capture("snap", &["list", "--all"]), Some(o) if o.success)
}

/// One disabled snap revision: (snap name, revision).
fn parse_snap_disabled(stdout: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in stdout.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let notes = cols[5..].join(" ");
        let disabled = notes
            .split(|c: char| c == ',' || c.is_whitespace())
            .any(|t| t == "disabled");
        if disabled {
            out.push((cols[0].to_string(), cols[2].to_string()));
        }
    }
    out
}

/// Size of one snap revision file in a snaps directory, if readable.
fn snap_revision_size(dir: &Path, name: &str, revision: &str) -> Option<u64> {
    let path = dir.join(format!("{}_{}.snap", name, revision));
    std::fs::metadata(&path).ok().map(|m| m.len())
}

fn snap_finding() -> Option<Finding> {
    let out = sys::run_capture("snap", &["list", "--all"])?;
    if !out.success {
        return None;
    }
    let disabled = parse_snap_disabled(&out.stdout);
    if disabled.is_empty() {
        return None;
    }
    let dir = Path::new(SNAP_SNAPS_DIR);
    let mut bytes: u64 = 0;
    let mut sized = 0usize;
    for (name, revision) in &disabled {
        if let Some(size) = snap_revision_size(dir, name, revision) {
            bytes += size;
            sized += 1;
        }
    }
    let sizes_known = sized == disabled.len();
    if sizes_known && bytes < SNAP_REPORT_BYTES {
        return None;
    }
    if !sizes_known && disabled.len() < 2 {
        return None;
    }
    let shown: Vec<String> = disabled
        .iter()
        .take(6)
        .map(|(name, revision)| format!("{} (revision {})", name, revision))
        .collect();
    let size_text = if sizes_known {
        format!(" using {}", sys::human_bytes(bytes))
    } else {
        String::new()
    };
    let steps: Vec<FixStep> = disabled
        .iter()
        .take(MAX_FIX_STEPS)
        .map(|(name, revision)| FixStep::Command {
            program: "snap".into(),
            args: vec![
                "remove".into(),
                name.clone(),
                format!("--revision={}", revision),
            ],
            sudo: true,
            description: format!("Remove old {} revision {}", name, revision),
            undo: None,
        })
        .collect();
    let mut finding = Finding::new(
        "snap-old-revisions",
        "app-packages",
        Family::Packages,
        format!("{} old snap revisions kept{}", disabled.len(), size_text),
        format!(
            "Snap keeps older revisions of each app so you can roll back after a bad \
             update: {}. Once an update has proven itself, the old copies only take \
             space. Removing them keeps every installed app exactly as it is.",
            shown.join(", ")
        ),
        if bytes >= 2 * 1024 * 1024 * 1024 {
            Severity::Medium
        } else {
            Severity::Low
        },
    )
    .with_deduction(Deduction::new(
        ScoreCategory::ReclaimableJunk,
        junk_points(bytes),
        format!("{} old snap revisions{}", disabled.len(), size_text),
    ))
    .with_fix(
        FixPlan::new("Remove old snap revisions", Safety::Confirm, steps).with_warning(
            "Old revisions are removed. Rolling back to them will no longer be possible; \
             the installed apps stay as they are.",
        ),
    );
    if sizes_known {
        finding = finding.with_impact(Impact::bytes(bytes));
    }
    Some(finding)
}

/// Parse `flatpak list --app --columns=application,runtime` rows into
/// (application id, runtime ref) pairs. The runtime ref looks like
/// "org.freedesktop.Platform/x86_64/23.08".
fn parse_flatpak_apps(stdout: &str) -> Vec<(String, String)> {
    stdout
        .lines()
        .filter_map(|line| {
            let mut parts = line.split('\t');
            let app = parts.next()?.trim();
            let runtime = parts.next().unwrap_or("").trim();
            if app.is_empty() {
                None
            } else {
                Some((app.to_string(), runtime.to_string()))
            }
        })
        .collect()
}

struct RuntimeRow {
    reference: String,
    size: Option<u64>,
    extends: String,
}

/// Parse `flatpak list --runtime --columns=application,branch,arch,size,runtime`.
fn parse_flatpak_runtimes(stdout: &str) -> Vec<RuntimeRow> {
    stdout
        .lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 4 {
                return None;
            }
            let app = cols[0].trim();
            let branch = cols[1].trim();
            let arch = cols[2].trim();
            if app.is_empty() || branch.is_empty() || arch.is_empty() {
                return None;
            }
            Some(RuntimeRow {
                reference: format!("{}/{}/{}", app, arch, branch),
                size: sys::parse_size(cols[3].trim()),
                extends: cols
                    .get(4)
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default(),
            })
        })
        .collect()
}

/// Runtimes nothing installed depends on. A runtime counts as used
/// when an app names it as its runtime. Extensions (graphics drivers,
/// codecs) activate automatically alongside the platform they extend,
/// so an extension of a used platform counts as used too, and a
/// platform with a used extension counts as used. The used set is
/// grown to a fixed point so extension chains settle correctly.
fn unused_runtimes<'a>(
    apps: &[(String, String)],
    runtimes: &'a [RuntimeRow],
) -> Vec<&'a RuntimeRow> {
    let mut used: HashSet<&str> = HashSet::new();
    for (_, runtime) in apps {
        if !runtime.is_empty() {
            used.insert(runtime.as_str());
        }
    }
    loop {
        let before = used.len();
        for row in runtimes {
            let extends = row.extends.as_str();
            if extends.is_empty() || extends == "-" {
                continue;
            }
            if used.contains(extends) {
                used.insert(row.reference.as_str());
            }
            if used.contains(row.reference.as_str()) {
                used.insert(extends);
            }
        }
        if used.len() == before {
            break;
        }
    }
    runtimes
        .iter()
        .filter(|row| !used.contains(row.reference.as_str()))
        .collect()
}

fn flatpak_findings(ctx: &CheckContext) -> (Vec<Finding>, bool) {
    let apps_out = sys::run_capture(
        "flatpak",
        &["list", "--app", "--columns=application,runtime"],
    );
    let apps = match apps_out {
        Some(o) if o.success => parse_flatpak_apps(&o.stdout),
        _ => return (Vec::new(), false),
    };
    let mut findings = Vec::new();
    if let Some(f) = flatpak_runtimes_finding(&apps) {
        findings.push(f);
    }
    if let Some(f) = flatpak_leftover_finding(ctx, &apps) {
        findings.push(f);
    }
    (findings, true)
}

fn flatpak_runtimes_finding(apps: &[(String, String)]) -> Option<Finding> {
    let out = sys::run_capture(
        "flatpak",
        &[
            "list",
            "--runtime",
            "--columns=application,branch,arch,size,runtime",
        ],
    )?;
    if !out.success {
        return None;
    }
    let runtimes = parse_flatpak_runtimes(&out.stdout);
    let unused = unused_runtimes(apps, &runtimes);
    if unused.is_empty() {
        return None;
    }
    let bytes: u64 = unused.iter().filter_map(|r| r.size).sum();
    let sizes_known = unused.iter().all(|r| r.size.is_some());
    if sizes_known && bytes < FLATPAK_RUNTIME_REPORT_BYTES {
        return None;
    }
    if !sizes_known && unused.len() < 2 {
        return None;
    }
    let shown: Vec<&str> = unused
        .iter()
        .take(6)
        .map(|r| r.reference.as_str())
        .collect();
    let size_text = if sizes_known {
        format!(" using about {}", sys::human_bytes(bytes))
    } else {
        String::new()
    };
    let mut finding = Finding::new(
        "flatpak-unused-runtimes",
        "app-packages",
        Family::Packages,
        format!(
            "{} unused flatpak runtime{}{}",
            unused.len(),
            if unused.len() == 1 { "" } else { "s" },
            size_text
        ),
        format!(
            "Flatpak apps share runtime platforms, and old platforms stay behind after \
             the last app using them is gone: {}. The clinic leaves this removal to \
             flatpak itself, which double-checks dependencies: run \
             `flatpak uninstall --unused` when ready and it will ask before removing \
             anything.",
            shown.join(", ")
        ),
        if bytes >= 2 * 1024 * 1024 * 1024 {
            Severity::Medium
        } else {
            Severity::Low
        },
    )
    .with_deduction(Deduction::new(
        ScoreCategory::ReclaimableJunk,
        junk_points(bytes),
        format!(
            "{} unused flatpak runtime{}{}",
            unused.len(),
            if unused.len() == 1 { "" } else { "s" },
            size_text
        ),
    ));
    if sizes_known {
        finding = finding.with_impact(Impact::bytes(bytes));
    }
    Some(finding)
}

/// Directories under ~/.var/app whose app id is not installed.
fn leftover_app_dirs(var_app: &Path, installed: &HashSet<String>) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(var_app) {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if !is_dir {
            continue;
        }
        let name = match entry.file_name().into_string() {
            Ok(n) => n,
            Err(_) => continue,
        };
        if installed.contains(&name) {
            continue;
        }
        out.push((path.clone(), sys::dir_size(&path)));
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.1));
    out
}

fn flatpak_leftover_finding(ctx: &CheckContext, apps: &[(String, String)]) -> Option<Finding> {
    let var_app = ctx.home.join(".var/app");
    if !var_app.is_dir() {
        return None;
    }
    let installed: HashSet<String> = apps.iter().map(|(app, _)| app.clone()).collect();
    let leftovers: Vec<(PathBuf, u64)> = leftover_app_dirs(&var_app, &installed)
        .into_iter()
        .filter(|(path, _)| !ctx.config.is_protected(path))
        .collect();
    let bytes: u64 = leftovers.iter().map(|(_, size)| *size).sum();
    if bytes < LEFTOVER_DATA_REPORT_BYTES {
        return None;
    }
    let shown: Vec<String> = leftovers
        .iter()
        .take(6)
        .map(|(path, size)| {
            format!(
                "{} ({})",
                path.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                sys::human_bytes(*size)
            )
        })
        .collect();
    let paths: Vec<PathBuf> = leftovers
        .iter()
        .take(MAX_FIX_STEPS)
        .map(|(path, _)| path.clone())
        .collect();
    Some(
        Finding::new(
            "flatpak-leftover-data",
            "app-packages",
            Family::Packages,
            format!(
                "Leftover data from {} uninstalled flatpak apps ({})",
                leftovers.len(),
                sys::human_bytes(bytes)
            ),
            format!(
                "Uninstalling a flatpak app leaves its personal data folder behind: {}. \
                 If you reinstall the app later it would pick this data up again, so the \
                 fix moves the folders to the trash instead of deleting them. Nothing \
                 is lost until you empty the trash.",
                shown.join(", ")
            ),
            Severity::Low,
        )
        .with_impact(Impact::bytes(bytes))
        .with_deduction(Deduction::new(
            ScoreCategory::ReclaimableJunk,
            junk_points(bytes),
            format!("Leftover flatpak app data {}", sys::human_bytes(bytes)),
        ))
        .with_fix(
            FixPlan::new(
                "Move leftover app data to trash",
                Safety::Confirm,
                vec![FixStep::Trash {
                    paths,
                    sudo: false,
                    description: "Move leftover flatpak app data to trash".into(),
                }],
            )
            .with_warning(
                "App data moves to the trash. Reinstalling an app will not restore it \
                 unless you undo the fix or restore it from the trash.",
            ),
        ),
    )
}

fn junk_points(bytes: u64) -> f32 {
    let gb = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    (gb * 0.5).clamp(1.0, 4.0) as f32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_disabled_snap_revisions() {
        let s = "Name       Version  Rev  Tracking       Publisher  Notes\n\
                 core22     2024     1663 latest/stable  canonical  base\n\
                 firefox    131.0    4955 latest/stable  mozilla    -\n\
                 firefox    130.0    4900 latest/stable  mozilla    disabled\n\
                 snapd      2.66     2323 latest/stable  canonical  snapd,disabled\n";
        assert_eq!(
            parse_snap_disabled(s),
            vec![
                ("firefox".to_string(), "4900".to_string()),
                ("snapd".to_string(), "2323".to_string()),
            ]
        );
    }

    #[test]
    fn snap_revision_size_reads_fixture_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("firefox_4900.snap");
        let f = std::fs::File::create(&file).unwrap();
        f.set_len(300 * 1024 * 1024).unwrap();
        assert_eq!(
            snap_revision_size(dir.path(), "firefox", "4900"),
            Some(300 * 1024 * 1024)
        );
        assert_eq!(snap_revision_size(dir.path(), "firefox", "9999"), None);
    }

    #[test]
    fn unused_runtimes_respect_apps_and_extensions() {
        let apps = parse_flatpak_apps(
            "org.mozilla.firefox\torg.freedesktop.Platform/x86_64/23.08\n\
             org.gimp.GIMP\torg.gnome.Platform/x86_64/46\n",
        );
        let runtimes = parse_flatpak_runtimes(
            "org.freedesktop.Platform\t23.08\tx86_64\t900.0 MB\t-\n\
             org.freedesktop.Platform.GL.default\t23.08\tx86_64\t450.0 MB\torg.freedesktop.Platform/x86_64/23.08\n\
             org.freedesktop.Platform\t22.08\tx86_64\t800.0 MB\t-\n\
             org.gnome.Platform\t46\tx86_64\t1.1 GB\t-\n",
        );
        let unused = unused_runtimes(&apps, &runtimes);
        let refs: Vec<&str> = unused.iter().map(|r| r.reference.as_str()).collect();
        // The 23.08 platform is used by firefox, and its GL extension
        // activates with it, so both count as used. Only the old 22.08
        // platform has nothing depending on it.
        assert_eq!(refs, vec!["org.freedesktop.Platform/x86_64/22.08"]);
    }

    #[test]
    fn leftover_app_dirs_skip_installed_apps() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["org.mozilla.firefox", "org.old.App"] {
            let app_dir = dir.path().join(name);
            std::fs::create_dir_all(app_dir.join("cache")).unwrap();
            let f = std::fs::File::create(app_dir.join("cache/blob")).unwrap();
            f.set_len(60 * 1024 * 1024).unwrap();
        }
        let installed: HashSet<String> = ["org.mozilla.firefox".to_string()].into_iter().collect();
        let leftovers = leftover_app_dirs(dir.path(), &installed);
        assert_eq!(leftovers.len(), 1);
        assert!(leftovers[0].0.ends_with("org.old.App"));
        assert_eq!(leftovers[0].1, 60 * 1024 * 1024);
    }
}
