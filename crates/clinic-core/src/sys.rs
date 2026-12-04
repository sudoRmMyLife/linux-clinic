//! System helpers shared by checks: paths, command running, sizing, dates.
//!
//! Everything here is read-only. Mutations live in `executor` only.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// XDG data dir (~/.local/share) honoring XDG_DATA_HOME.
pub fn data_dir() -> PathBuf {
    if let Some(x) = std::env::var_os("XDG_DATA_HOME") {
        if !x.is_empty() {
            return PathBuf::from(x);
        }
    }
    home_dir().join(".local").join("share")
}

/// XDG config dir (~/.config) honoring XDG_CONFIG_HOME.
pub fn config_dir() -> PathBuf {
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME") {
        if !x.is_empty() {
            return PathBuf::from(x);
        }
    }
    home_dir().join(".config")
}

/// Freedesktop trash directory.
pub fn trash_dir() -> PathBuf {
    data_dir().join("Trash")
}

/// Clinic's own data directory (undo log, snapshots).
pub fn clinic_data_dir() -> PathBuf {
    data_dir().join("clinic")
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Output of a captured command.
#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub stdout: String,
    pub stderr: String,
    pub success: bool,
}

/// Run a command and capture output. Returns None if it cannot be spawned
/// (missing binary etc.) so checks can degrade gracefully.
pub fn run_capture(program: &str, args: &[&str]) -> Option<CmdOutput> {
    let out = Command::new(program).args(args).output().ok()?;
    Some(CmdOutput {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        success: out.status.success(),
    })
}

/// True if `program` exists on PATH.
pub fn which(program: &str) -> bool {
    if program.contains('/') {
        return Path::new(program).exists();
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).any(|dir| dir.join(program).is_file())
}

/// Recursive size of a file or directory. Does not follow symlinks.
/// Unreadable entries are skipped (best effort, never panics).
pub fn dir_size(path: &Path) -> u64 {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return 0,
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(m) = std::fs::symlink_metadata(&p) {
                if m.file_type().is_symlink() {
                    continue;
                }
                if m.is_dir() {
                    stack.push(p);
                } else if m.is_file() {
                    total += m.len();
                }
            }
        }
    }
    total
}

/// Age of a path in whole days (by mtime), relative to `now` unix seconds.
pub fn age_days(path: &Path, now: u64) -> Option<u64> {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    let mtime = modified.duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(now.saturating_sub(mtime) / 86_400)
}

/// Newest mtime (unix secs) anywhere under a directory, bounded depth.
/// Used to decide whether a project is still active.
pub fn newest_mtime(path: &Path, max_depth: usize) -> Option<u64> {
    fn inner(path: &Path, depth: usize, max_depth: usize, best: &mut u64) {
        if let Ok(m) = std::fs::symlink_metadata(path) {
            if let Ok(t) = m.modified() {
                if let Ok(d) = t.duration_since(UNIX_EPOCH) {
                    *best = (*best).max(d.as_secs());
                }
            }
            if m.is_dir() && depth < max_depth {
                if let Ok(entries) = std::fs::read_dir(path) {
                    for e in entries.flatten() {
                        inner(&e.path(), depth + 1, max_depth, best);
                    }
                }
            }
        }
    }
    let mut best = 0u64;
    inner(path, 0, max_depth, &mut best);
    if best == 0 {
        None
    } else {
        Some(best)
    }
}

/// Walk a directory tree to bounded depth, calling `visit` for each entry.
/// Hidden entries (dotfiles) are visited only when `include_hidden` is true,
/// except the root itself. Symlinks are not followed.
pub fn walk_bounded<F: FnMut(&Path, &std::fs::Metadata, usize)>(
    root: &Path,
    max_depth: usize,
    include_hidden: bool,
    visit: &mut F,
) {
    fn inner<F: FnMut(&Path, &std::fs::Metadata, usize)>(
        dir: &Path,
        depth: usize,
        max_depth: usize,
        include_hidden: bool,
        visit: &mut F,
    ) {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => return,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !include_hidden && name.starts_with('.') {
                continue;
            }
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            visit(&path, &meta, depth);
            if meta.is_dir() && depth < max_depth {
                inner(&path, depth + 1, max_depth, include_hidden, visit);
            }
        }
    }
    inner(root, 1, max_depth, include_hidden, visit);
}

/// Human-readable byte size, e.g. "4.2 GB".
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if bytes < 1024 {
        return format!("{} B", bytes);
    }
    let mut v = bytes as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if v >= 100.0 {
        format!("{:.0} {}", v, UNITS[unit])
    } else {
        format!("{:.1} {}", v, UNITS[unit])
    }
}

/// Human-readable seconds, e.g. "6.1s" or "2m 05s".
pub fn human_seconds(s: f64) -> String {
    let s = if s == 0.0 { 0.0 } else { s }; // normalize -0.0
    if s < 60.0 {
        format!("{:.1}s", s)
    } else {
        let m = (s / 60.0).floor() as u64;
        let rem = s - (m as f64) * 60.0;
        format!("{}m {:02.0}s", m, rem)
    }
}

/// Parse a size string like "4.2G", "500M", "1.5GiB", "1234567" into bytes.
/// Handles systemd/docker/journalctl style suffixes.
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let mut num_end = 0;
    for (i, c) in s.char_indices() {
        if c.is_ascii_digit() || c == '.' {
            num_end = i + c.len_utf8();
        } else {
            break;
        }
    }
    if num_end == 0 {
        return None;
    }
    let num: f64 = s[..num_end].parse().ok()?;
    let suffix = s[num_end..].trim().to_uppercase();
    let mult: f64 = match suffix.as_str() {
        "" | "B" => 1.0,
        "K" | "KB" | "KIB" => 1024.0,
        "M" | "MB" | "MIB" => 1024.0 * 1024.0,
        "G" | "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "T" | "TB" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "P" | "PB" | "PIB" => 1024.0f64.powi(5),
        _ => return None,
    };
    Some((num * mult) as u64)
}

/// Format a unix timestamp as YYYY-MM-DD (UTC).
pub fn format_date(unix: u64) -> String {
    let (y, m, d, _, _, _) = civil_from_unix(unix);
    format!("{:04}-{:02}-{:02}", y, m, d)
}

/// Format a unix timestamp as YYYY-MM-DDTHH:MM:SS (UTC), for trashinfo.
pub fn format_datetime(unix: u64) -> String {
    let (y, m, d, hh, mm, ss) = civil_from_unix(unix);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}", y, m, d, hh, mm, ss)
}

/// Civil date conversion (Howard Hinnant's algorithm).
fn civil_from_unix(unix: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    let (hh, mm, ss) = (
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
    );

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d, hh, mm, ss)
}

/// Filesystem usage via `df -P`: (total_bytes, used_bytes, use_percent).
pub fn fs_usage(path: &Path) -> Option<(u64, u64, f64)> {
    let out = run_capture("df", &["-P", "-B1", &path.display().to_string()])?;
    parse_df(&out.stdout)
}

/// Inode usage via `df -i -P`: use_percent.
pub fn inode_usage(path: &Path) -> Option<f64> {
    let out = run_capture("df", &["-i", "-P", &path.display().to_string()])?;
    let (_, _, pct) = parse_df(&out.stdout)?;
    Some(pct)
}

fn parse_df(stdout: &str) -> Option<(u64, u64, f64)> {
    let line = stdout.lines().nth(1)?;
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 5 {
        return None;
    }
    let total: u64 = fields[1].parse().ok()?;
    let used: u64 = fields[2].parse().ok()?;
    let pct: f64 = fields[4].trim_end_matches('%').parse().ok()?;
    Some((total, used, pct))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_bytes_formats() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.5 KB");
        assert_eq!(human_bytes(4_500_000_000), "4.2 GB");
        assert_eq!(human_bytes(500 * 1024 * 1024), "500 MB");
    }

    #[test]
    fn parse_size_handles_suffixes() {
        assert_eq!(
            parse_size("4.2G"),
            Some((4.2 * 1024.0 * 1024.0 * 1024.0) as u64)
        );
        assert_eq!(parse_size("500M"), Some(500 * 1024 * 1024));
        assert_eq!(
            parse_size("1.5GiB"),
            Some((1.5 * 1024.0 * 1024.0 * 1024.0) as u64)
        );
        assert_eq!(parse_size("12345"), Some(12345));
        assert_eq!(parse_size(""), None);
        assert_eq!(parse_size("abc"), None);
    }

    #[test]
    fn dates_format() {
        assert_eq!(format_date(0), "1970-01-01");
        assert_eq!(format_date(1_700_000_000), "2023-11-14");
        assert_eq!(format_datetime(1_700_000_000), "2023-11-14T22:13:20");
    }

    #[test]
    fn df_parses() {
        let s = "Filesystem 1B-blocks Used Available Use% Mounted on\n/dev/sda1 100000 40000 60000 40% /\n";
        assert_eq!(parse_df(s), Some((100000, 40000, 40.0)));
    }

    #[test]
    fn dir_size_counts_files() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("a.txt"), vec![0u8; 100]).unwrap();
        std::fs::create_dir(tmp.path().join("sub")).unwrap();
        std::fs::write(tmp.path().join("sub/b.txt"), vec![0u8; 50]).unwrap();
        assert_eq!(dir_size(tmp.path()), 150);
    }
}
