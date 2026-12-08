//! System helpers shared by checks: paths, command running, sizing, dates.
//!
//! Everything here is read-only. Mutations live in `executor` only.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// A home directory is only safe to scan when it is an absolute path
/// that is not the filesystem root. Relative or root values would send
/// checks wandering the whole system or the current directory.
fn safe_home_candidate(path: &Path) -> bool {
    path.is_absolute() && path != Path::new("/")
}

/// The current user's home when it can be trusted for scanning.
/// Accepts HOME only when it is absolute and not "/"; otherwise falls
/// back to the passwd entry for this uid. None when neither yields a
/// safe home: callers that scan or fix should refuse to run.
pub fn home_dir_checked() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME") {
        let path = PathBuf::from(home);
        if safe_home_candidate(&path) {
            return Some(path);
        }
    }
    passwd_home().filter(|p| safe_home_candidate(p))
}

pub fn home_dir() -> PathBuf {
    home_dir_checked().unwrap_or_else(|| PathBuf::from("/nonexistent"))
}

/// Resolve the current user's home from /etc/passwd when HOME is unset.
/// This keeps checks away from scanning "/" in odd service environments.
fn passwd_home() -> Option<PathBuf> {
    let uid = current_uid()?;
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let mut fields = line.split(':');
        let _name = fields.next()?;
        let _password = fields.next()?;
        let line_uid: u32 = fields.next()?.parse().ok()?;
        if line_uid == uid {
            let _gid = fields.next()?;
            let _gecos = fields.next()?;
            let home = fields.next()?;
            if !home.is_empty() {
                return Some(PathBuf::from(home));
            }
        }
    }
    None
}

fn current_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// Strip control characters from untrusted text headed for a
/// terminal (log lines, unit descriptions), so crafted output cannot
/// inject escape sequences into the report.
pub fn sanitize_display(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// XDG data dir (~/.local/share) honoring XDG_DATA_HOME.
pub fn data_dir() -> PathBuf {
    xdg_dir("XDG_DATA_HOME").unwrap_or_else(|| home_dir().join(".local").join("share"))
}

/// XDG config dir (~/.config) honoring XDG_CONFIG_HOME.
pub fn config_dir() -> PathBuf {
    xdg_dir("XDG_CONFIG_HOME").unwrap_or_else(|| home_dir().join(".config"))
}

fn xdg_dir(name: &str) -> Option<PathBuf> {
    let value = std::env::var_os(name)?;
    if value.is_empty() {
        return None;
    }
    let path = PathBuf::from(value);
    // The XDG spec says relative paths should be ignored.
    path.is_absolute().then_some(path)
}

/// Freedesktop trash directory.
pub fn trash_dir() -> PathBuf {
    data_dir().join("Trash")
}

/// Read at most `max_bytes` from the start of a file, as lossy UTF-8.
/// Returns None when the file cannot be opened. Used for /proc and /sys
/// reads so a surprising file can never make the clinic allocate without
/// bound.
pub fn read_capped(path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Read at most `max_bytes` from the end of a file, as lossy UTF-8. The
/// first partial line is dropped when the file was truncated, so callers
/// only see whole lines. Used for log files, which can be large.
pub fn read_tail_capped(path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let start = len.saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 {
        match text.find('\n') {
            Some(i) => Some(text[i + 1..].to_string()),
            None => Some(String::new()),
        }
    } else {
        Some(text)
    }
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
/// (missing binary etc.) or if it runs past the timeout, so checks can
/// degrade gracefully instead of hanging a checkup.
pub fn run_capture(program: &str, args: &[&str]) -> Option<CmdOutput> {
    run_capture_timeout(program, args, std::time::Duration::from_secs(10))
}

pub fn run_capture_timeout(
    program: &str,
    args: &[&str],
    timeout: std::time::Duration,
) -> Option<CmdOutput> {
    use std::io::Read;
    use std::process::Stdio;

    // Output is forced to the C locale: parsers match English tool
    // output, and a localized apt or journalctl must not change what
    // gets parsed.
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let stdout_thread = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = pipe.read_to_string(&mut text);
            text
        })
    });
    let stderr_thread = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = pipe.read_to_string(&mut text);
            text
        })
    });
    let start = std::time::Instant::now();
    loop {
        match child.try_wait().ok()? {
            Some(status) => {
                let stdout = stdout_thread
                    .and_then(|t| t.join().ok())
                    .unwrap_or_default();
                let stderr = stderr_thread
                    .and_then(|t| t.join().ok())
                    .unwrap_or_default();
                return Some(CmdOutput {
                    stdout,
                    stderr,
                    success: status.success(),
                });
            }
            None => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}

/// True if `program` exists on PATH.
pub fn which(program: &str) -> bool {
    fn executable(p: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    if program.contains('/') {
        return executable(Path::new(program));
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).any(|dir| executable(&dir.join(program)))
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
    let s = if s.is_finite() && s > 0.0 { s } else { 0.0 };
    if s < 60.0 {
        format!("{:.1}s", s)
    } else {
        let m = (s / 60.0).floor() as u64;
        let rem = s - (m as f64) * 60.0;
        format!("{}m {:02.0}s", m, rem)
    }
}

/// Numeric-aware version comparison, so 6.10 sorts after 6.9.
pub fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    version_key(a).cmp(&version_key(b))
}

fn version_key(version: &str) -> Vec<(u8, u64, String)> {
    let mut key = Vec::new();
    let mut num = String::new();
    let mut text = String::new();
    let flush = |num: &mut String, text: &mut String, key: &mut Vec<(u8, u64, String)>| {
        if !num.is_empty() {
            key.push((0, num.parse().unwrap_or(0), String::new()));
            num.clear();
        }
        if !text.is_empty() {
            key.push((1, 0, std::mem::take(text)));
        }
    };
    for c in version.chars() {
        if c.is_ascii_digit() {
            if !text.is_empty() {
                flush(&mut num, &mut text, &mut key);
            }
            num.push(c);
        } else {
            if !num.is_empty() {
                flush(&mut num, &mut text, &mut key);
            }
            text.push(c);
        }
    }
    flush(&mut num, &mut text, &mut key);
    key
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

/// Format a unix timestamp as RFC 3339 UTC (with the Z), for reports.
pub fn format_datetime_z(unix: u64) -> String {
    format!("{}Z", format_datetime(unix))
}

/// Convert a UTC civil date and time to a unix timestamp.
/// Returns None for out-of-range fields or dates before 1970.
/// The inverse of `civil_from_unix` (Howard Hinnant's algorithm).
pub fn unix_from_civil(y: i64, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> Option<u64> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hh as i64 * 3600 + mm as i64 * 60 + ss as i64;
    u64::try_from(secs).ok()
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
    inode_counts(path).map(|(_, _, pct)| pct)
}

/// Inode totals for the filesystem holding `path`: (total, used,
/// percent used). Filesystems with dynamic inodes (btrfs) report a
/// total of 0, which callers treat as "no inode limit to exhaust".
pub fn inode_counts(path: &Path) -> Option<(u64, u64, f64)> {
    let out = run_capture("df", &["-i", "-P", &path.display().to_string()])?;
    parse_df(&out.stdout)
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
    fn home_candidates_must_be_absolute() {
        assert!(safe_home_candidate(Path::new("/home/me")));
        assert!(!safe_home_candidate(Path::new("/")));
        assert!(!safe_home_candidate(Path::new("relative/home")));
        assert!(!safe_home_candidate(Path::new("")));
    }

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

    #[test]
    fn read_capped_limits_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("big.txt");
        std::fs::write(&path, "x".repeat(1000)).unwrap();
        let got = read_capped(&path, 10).unwrap();
        assert_eq!(got.len(), 10);
        assert!(read_capped(&tmp.path().join("missing"), 10).is_none());
    }

    #[test]
    fn read_tail_capped_keeps_whole_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("log.txt");
        std::fs::write(&path, "first line\nsecond line\nthird line\n").unwrap();
        let got = read_tail_capped(&path, 20).unwrap();
        assert_eq!(got, "third line\n");
        let whole = read_tail_capped(&path, 10_000).unwrap();
        assert!(whole.starts_with("first line"));
    }
}
