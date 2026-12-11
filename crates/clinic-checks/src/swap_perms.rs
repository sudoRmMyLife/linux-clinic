//! Swap file permissions: swap holds copies of program memory,
//! so a swap file other accounts can read is memory other
//! accounts can read.
//!
//! Swap is overflow memory on disk. When memory fills up, the
//! kernel writes copies of program memory into the swap file,
//! and that memory can hold passwords, keys and documents that
//! programs have open. The credential-perms check guards files
//! whose purpose is holding secrets; a swap file holds whatever
//! was in memory, secrets included, yet nothing judged whether
//! other local accounts could read or change it. This check
//! judges swap files by mode bits alone; contents are never
//! read.
//!
//! Only provable exposure scores at full weight, mirroring
//! credential-perms. A file counts as exposed to everyone when
//! others hold read or write on it and every folder above it
//! lets others through. Group exposure needs the same traversal
//! for the file's group, and a group that provably has no other
//! members does not count as exposure at all. A loose mode that
//! a private folder currently shields still reports, at Low,
//! because tightening it keeps the memory safe if the folder
//! permissions ever change. Tightening to 600 is safe while
//! the file is in use: the kernel already holds it open, so a
//! permission change does not interrupt swapping.
//!
//! Evidence comes from two read-only lists: /proc/swaps for
//! swap in use now, and /etc/fstab for swap files set up to be
//! used. Partitions and zram devices are never judged; device
//! nodes are managed by udev. A listed file that cannot be
//! examined here is named as not judged rather than counted
//! clean, because a container can show the host machine's swap
//! list.

use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Safety,
    ScoreCategory, Severity,
};

pub struct SwapPermsCheck;

/// At most this many swap files are examined, so a machine
/// with a long fstab stays fast.
const MAX_CANDIDATES: usize = 16;

struct Candidate {
    path: PathBuf,
    active: bool,
    size_kib: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Exposure {
    Everyone,
    Group,
    NotExposed,
}

struct Issue {
    path: PathBuf,
    named_path: PathBuf,
    mode: u32,
    want: u32,
    exposure: Exposure,
    access: String,
    active: bool,
    size_kib: Option<u64>,
    sudo: bool,
    fixable: bool,
    unfixable_reason: Option<&'static str>,
}

impl Check for SwapPermsCheck {
    fn id(&self) -> &'static str {
        "swap-perms"
    }

    fn family(&self) -> Family {
        Family::Hygiene
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let swaps = sys::read_capped(Path::new("/proc/swaps"), 1024 * 1024);
        let fstab = sys::read_capped(Path::new("/etc/fstab"), 4 * 1024 * 1024);
        let passwd = sys::read_capped(Path::new("/etc/passwd"), 4 * 1024 * 1024);
        let group = sys::read_capped(Path::new("/etc/group"), 4 * 1024 * 1024);
        self.run_with(
            ctx,
            swaps.as_deref(),
            fstab.as_deref(),
            passwd.as_deref(),
            group.as_deref(),
        )
    }
}

impl SwapPermsCheck {
    fn run_with(
        &self,
        ctx: &CheckContext,
        swaps_text: Option<&str>,
        fstab_text: Option<&str>,
        passwd: Option<&str>,
        group: Option<&str>,
    ) -> CheckOutcome {
        let Some(swaps_text) = swaps_text else {
            return CheckOutcome::skipped(
                "the list of active swap in /proc/swaps could not be read, \
                 so swap file permissions were not judged",
            );
        };
        let candidates = gather_candidates(swaps_text, fstab_text);
        if candidates.is_empty() {
            return CheckOutcome::clean();
        }

        let home_uid = std::fs::metadata(&ctx.home).map(|m| m.uid()).ok();
        let mut issues: Vec<Issue> = Vec::new();
        let mut unjudged: Vec<PathBuf> = Vec::new();
        let mut judged = 0usize;

        for cand in &candidates {
            let Some((path, meta)) = judged_target(&cand.path) else {
                unjudged.push(cand.path.clone());
                continue;
            };
            judged += 1;
            let mode = meta.permissions().mode();
            let perm = mode & 0o777;
            if perm & 0o077 == 0 {
                continue;
            }
            let gid = meta.gid();
            let group_others = group_has_other_members(gid, meta.uid(), passwd, group);
            let other_effective = perm & 0o006 != 0 && traversable_by_others(&path);
            let group_effective = perm & 0o060 != 0
                && traversable_by_group(&path, gid)
                && group_others != Some(false);
            let exposure = if other_effective {
                Exposure::Everyone
            } else if group_effective {
                Exposure::Group
            } else {
                Exposure::NotExposed
            };
            let access = access_phrase(perm, exposure, gid, group, group_others);
            let want = (mode & 0o7000) | 0o600;
            let (sudo, fixable, unfixable_reason) =
                fix_route(ctx, &path, meta.uid(), home_uid, mode, want);
            issues.push(Issue {
                path,
                named_path: cand.path.clone(),
                mode: perm,
                want,
                exposure,
                access,
                active: cand.active,
                size_kib: cand.size_kib,
                sudo,
                fixable,
                unfixable_reason,
            });
        }

        if issues.is_empty() {
            if unjudged.is_empty() {
                return CheckOutcome::clean();
            }
            let names = unjudged
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            let reason = if judged == 0 {
                format!(
                    "swap files are listed ({}) but none could be examined \
                     here, so their permissions were not judged; in a \
                     container this list can name the host machine's swap files",
                    names
                )
            } else {
                format!(
                    "{} listed swap file(s) could not be examined here ({}), \
                     so their permissions were not judged",
                    unjudged.len(),
                    names
                )
            };
            return CheckOutcome::skipped(reason);
        }

        let effective: Vec<&Issue> = issues
            .iter()
            .filter(|i| i.exposure != Exposure::NotExposed)
            .collect();
        let (severity, points, title, reason) =
            if effective.iter().any(|i| i.exposure == Exposure::Everyone) {
                (
                    Severity::High,
                    (4.0 + 0.5 * (effective.len() - 1) as f32).min(6.0),
                    format!("{} swap file(s) exposed to other accounts", effective.len()),
                    format!(
                        "{} swap file(s) exposed to other local accounts",
                        effective.len()
                    ),
                )
            } else if !effective.is_empty() {
                (
                    Severity::Medium,
                    (2.5 + 0.5 * (effective.len() - 1) as f32).min(5.0),
                    format!("{} swap file(s) exposed to other accounts", effective.len()),
                    format!(
                        "{} swap file(s) exposed to other local accounts",
                        effective.len()
                    ),
                )
            } else {
                (
                    Severity::Low,
                    1.0,
                    format!("{} swap file(s) with loose permissions", issues.len()),
                    format!("{} swap file(s) with loose permissions", issues.len()),
                )
            };

        let listing: Vec<String> = issues
            .iter()
            .map(|i| {
                let name = if i.named_path == i.path {
                    i.path.display().to_string()
                } else {
                    format!(
                        "{} (named through {})",
                        i.path.display(),
                        i.named_path.display()
                    )
                };
                format!(
                    "{} is {:o}, should be 600: {}, and it is {}.",
                    name,
                    i.mode,
                    state_phrase(i.active, i.size_kib),
                    i.access
                )
            })
            .collect();
        let mut explanation = format!(
            "Swap is overflow memory on disk. When memory fills up, the \
             kernel writes copies of program memory into the swap file, and \
             that memory can hold passwords, keys and documents that \
             programs have open. A swap file other accounts can read is \
             memory other accounts can read, and one they can change can \
             corrupt the memory swapped into it. Tightening the permissions \
             to 600 (only the owner can read or change the file) closes \
             that door. It is safe while the file is in use: the kernel \
             already holds the file open, so changing its permissions does \
             not interrupt swapping. Disk encryption protects a powered-off \
             machine, but it does not stop other accounts on the running \
             system from reading a loose swap file. If this machine is \
             shared and a file below was exposed, tightening it cannot \
             uncopy what was already read.\nFound:\n{}",
            listing.join("\n")
        );
        if !unjudged.is_empty() {
            explanation.push_str(&format!(
                "\nNot judged: these listed swap files could not be examined \
                 here, so their permissions were not judged: {}",
                unjudged
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        let steps: Vec<FixStep> = issues
            .iter()
            .filter(|i| i.fixable)
            .map(|i| FixStep::Chmod {
                path: i.path.clone(),
                mode: i.want,
                sudo: i.sudo,
                description: format!(
                    "{}chmod {:o} {}",
                    if i.sudo { "sudo " } else { "" },
                    i.want,
                    i.path.display()
                ),
            })
            .collect();
        let manual: Vec<String> = issues
            .iter()
            .filter(|i| !i.fixable)
            .map(|i| {
                format!(
                    "{}chmod 600 {} ({})",
                    if i.sudo { "sudo " } else { "" },
                    i.path.display(),
                    i.unfixable_reason
                        .unwrap_or("left out of the automatic fix")
                )
            })
            .collect();
        if !manual.is_empty() {
            explanation.push_str(&format!(
                "\nThe automatic fix leaves these out, so run these yourself \
                 when ready:\n{}",
                manual.join("\n")
            ));
        }

        let mut finding = Finding::new(
            "swap-perms",
            self.id(),
            Family::Hygiene,
            title,
            explanation,
            severity,
        )
        .with_deduction(Deduction::new(ScoreCategory::Hygiene, points, reason));
        if !steps.is_empty() {
            finding = finding.with_fix(FixPlan::new(
                "Tighten swap file permissions",
                Safety::Safe,
                steps,
            ));
        }
        CheckOutcome::findings(vec![finding])
    }
}

/// The swap files to judge: active ones from /proc/swaps
/// first, then files /etc/fstab lists for swap that are not
/// already named. Two names for one file (a symlink and its
/// target) count once, with the active entry winning.
fn gather_candidates(swaps_text: &str, fstab_text: Option<&str>) -> Vec<Candidate> {
    let mut out = parse_swaps(swaps_text);
    if let Some(fstab_text) = fstab_text {
        for path in parse_fstab_swap_files(fstab_text) {
            out.push(Candidate {
                path,
                active: false,
                size_kib: None,
            });
        }
    }
    let mut seen: Vec<PathBuf> = Vec::new();
    out.retain(|c| {
        let key = std::fs::canonicalize(&c.path).unwrap_or_else(|_| c.path.clone());
        if seen.contains(&key) {
            false
        } else {
            seen.push(key);
            true
        }
    });
    out.truncate(MAX_CANDIDATES);
    out
}

/// Active swap files from /proc/swaps. Only rows whose type
/// is "file" count: partitions and zram devices are device
/// nodes managed by udev, not files with modes to judge.
fn parse_swaps(text: &str) -> Vec<Candidate> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(name), Some(kind)) = (fields.next(), fields.next()) else {
            continue;
        };
        if name == "Filename" || kind != "file" {
            continue;
        }
        let size_kib = fields.next().and_then(|s| s.parse::<u64>().ok());
        out.push(Candidate {
            path: unescape_octal(name),
            active: true,
            size_kib,
        });
    }
    out
}

/// Swap files named in /etc/fstab: lines whose third field is
/// "swap" and whose first field is an absolute file path.
/// Comments, UUID and LABEL entries, and device paths under
/// /dev are left out.
fn parse_fstab_swap_files(text: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 || fields[2] != "swap" {
            continue;
        }
        let first = fields[0];
        if !first.starts_with('/') || first.starts_with("/dev/") {
            continue;
        }
        out.push(unescape_octal(first));
    }
    out
}

/// Undo the octal escapes /proc/swaps and fstab use for
/// special characters in file names (a space is written as
/// backslash, zero, four, zero).
fn unescape_octal(token: &str) -> PathBuf {
    let bytes = token.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let digits = &bytes[i + 1..i + 4];
            if digits.iter().all(|b| (b'0'..=b'7').contains(b)) {
                let value = (digits[0] - b'0') * 64 + (digits[1] - b'0') * 8 + (digits[2] - b'0');
                out.push(value);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    PathBuf::from(std::ffi::OsString::from_vec(out))
}

/// The regular file to judge for a candidate, with its
/// metadata. A symlink is judged at its canonical target, and
/// any fix aims there too; a candidate that cannot be stat'ed,
/// or whose target is not a regular file, is not judged.
fn judged_target(path: &Path) -> Option<(PathBuf, std::fs::Metadata)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        let target = std::fs::canonicalize(path).ok()?;
        let target_meta = std::fs::metadata(&target).ok()?;
        if target_meta.is_file() {
            Some((target, target_meta))
        } else {
            None
        }
    } else if meta.is_file() {
        Some((path.to_path_buf(), meta))
    } else {
        None
    }
}

/// Plain words for whether the file is swapping now.
fn state_phrase(active: bool, size_kib: Option<u64>) -> String {
    match (active, size_kib) {
        (true, Some(kib)) => format!("in use now ({})", format_size_kib(kib)),
        (true, None) => "in use now".to_string(),
        (false, _) => "listed in /etc/fstab but not in use; it can still hold \
                        old memory pages until overwritten"
            .to_string(),
    }
}

fn format_size_kib(kib: u64) -> String {
    if kib >= 1024 * 1024 {
        format!("{:.1} GiB", kib as f64 / (1024.0 * 1024.0))
    } else if kib >= 1024 {
        format!("{:.1} MiB", kib as f64 / 1024.0)
    } else {
        format!("{} KiB", kib)
    }
}

/// Plain words for how the file is exposed.
fn access_phrase(
    perm: u32,
    exposure: Exposure,
    gid: u32,
    group: Option<&str>,
    group_others: Option<bool>,
) -> String {
    let verbs = |read: bool, write: bool| match (read, write) {
        (true, true) => "readable and changeable",
        (true, false) => "readable",
        (false, true) => "changeable",
        (false, false) => "reachable",
    };
    match exposure {
        Exposure::Everyone => format!(
            "{} by everyone on this machine",
            verbs(perm & 0o004 != 0, perm & 0o002 != 0)
        ),
        Exposure::Group => {
            let who = match group_name(gid, group) {
                Some(name) => format!("the group `{}`", name),
                None => "its group".to_string(),
            };
            format!("{} by {}", verbs(perm & 0o040 != 0, perm & 0o020 != 0), who)
        }
        Exposure::NotExposed => {
            if perm & 0o066 == 0 {
                "loose only in its execute bits, which do not expose the contents".to_string()
            } else if perm & 0o006 == 0 && group_others == Some(false) {
                format!(
                    "{} by its group on paper, but the group has no other \
                     members right now",
                    verbs(perm & 0o040 != 0, perm & 0o020 != 0)
                )
            } else {
                "loose, though a folder above it currently blocks other accounts from reaching it"
                    .to_string()
            }
        }
    }
}

/// Whether every folder above the file lets others through
/// (other-execute on each ancestor). Unreadable ancestors prove
/// nothing, so they block the claim.
fn traversable_by_others(path: &Path) -> bool {
    path.ancestors().skip(1).all(|dir| {
        std::fs::metadata(dir)
            .map(|m| m.permissions().mode() & 0o001 != 0)
            .unwrap_or(false)
    })
}

/// Whether a member of the file's group can reach the file:
/// each ancestor must grant execute to others, or to that same
/// group.
fn traversable_by_group(path: &Path, gid: u32) -> bool {
    path.ancestors().skip(1).all(|dir| {
        std::fs::metadata(dir)
            .map(|m| {
                let mode = m.permissions().mode();
                mode & 0o001 != 0 || (mode & 0o010 != 0 && m.gid() == gid)
            })
            .unwrap_or(false)
    })
}

/// Whether the group provably contains an account besides the
/// file's owner, from the local account files: another account
/// with the group as its primary group, or a listed member.
/// `Some(false)` only when the group is listed locally and no
/// other member appears; anything unprovable is `None`.
fn group_has_other_members(
    gid: u32,
    owner_uid: u32,
    passwd: Option<&str>,
    group: Option<&str>,
) -> Option<bool> {
    let passwd = passwd?;
    let group = group?;
    let mut owner_name: Option<&str> = None;
    let mut others = false;
    for line in passwd.lines() {
        let mut f = line.split(':');
        let (Some(name), Some(_), Some(uid_s), Some(gid_s)) =
            (f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        let (Ok(uid), Ok(pgid)) = (uid_s.parse::<u32>(), gid_s.parse::<u32>()) else {
            continue;
        };
        if uid == owner_uid && owner_name.is_none() {
            owner_name = Some(name);
        }
        if pgid == gid && uid != owner_uid {
            others = true;
        }
    }
    let owner_name = owner_name?;
    let mut group_seen = false;
    for line in group.lines() {
        let mut f = line.split(':');
        let (Some(_name), Some(_), Some(gid_s), Some(members)) =
            (f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        if gid_s.parse::<u32>() != Ok(gid) {
            continue;
        }
        group_seen = true;
        if members.split(',').any(|m| !m.is_empty() && m != owner_name) {
            others = true;
        }
    }
    if others {
        Some(true)
    } else if group_seen {
        Some(false)
    } else {
        None
    }
}

fn group_name(gid: u32, group: Option<&str>) -> Option<String> {
    let group = group?;
    for line in group.lines() {
        let mut f = line.split(':');
        let (Some(name), Some(_), Some(gid_s)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        if gid_s.parse::<u32>() == Ok(gid) && !name.is_empty() {
            return Some(sys::sanitize_display(name));
        }
    }
    None
}

/// How the fix may run on this file: whether it needs sudo,
/// whether the executor will accept it, and why not when it
/// will not. A plain chmod is offered only for a file inside
/// the home directory owned by the home owner, because the
/// executor refuses a plain chmod anywhere else and a chmod
/// by a non-owner fails. Every other file goes through sudo,
/// which the executor accepts only for an absolute regular
/// file when the new mode removes bits and adds none, so a
/// file whose owner bits would have to grow to reach 600 is
/// listed with the manual command instead. Protected paths
/// are manual too, with the same overlap test credential-perms
/// uses.
fn fix_route(
    ctx: &CheckContext,
    path: &Path,
    file_uid: u32,
    home_uid: Option<u32>,
    mode: u32,
    want: u32,
) -> (bool, bool, Option<&'static str>) {
    let resolved = resolved_location(path);
    let in_home = resolved.starts_with(resolved_location(&ctx.home));
    let sudo = !(in_home && home_uid == Some(file_uid));
    let protected = ctx.config.protected_paths.iter().any(|p| {
        let prot = resolved_location(p);
        resolved == prot || resolved.starts_with(&prot) || prot.starts_with(&resolved)
    });
    if protected {
        return (sudo, false, Some("protected by your config"));
    }
    if !path.is_absolute() {
        return (
            sudo,
            false,
            Some("not an absolute path, so the automatic fix leaves it out"),
        );
    }
    if sudo && want & !mode != 0 {
        return (
            sudo,
            false,
            Some(
                "reaching 600 would also add owner permission bits, \
                 which the automatic fix never does",
            ),
        );
    }
    (sudo, true, None)
}

/// The path with symlinks resolved, mirroring the executor: a
/// symlink itself resolves to its parent plus its name, an
/// existing path canonicalizes, and a missing path resolves its
/// nearest existing ancestor plus the remainder.
fn resolved_location(path: &Path) -> PathBuf {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
                let base = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
                return base.join(name);
            }
        }
    }
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    let mut ancestor = path;
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match ancestor.parent() {
            Some(parent) => {
                if let Some(name) = ancestor.file_name() {
                    rest.push(name.to_os_string());
                }
                ancestor = parent;
                if let Ok(base) = std::fs::canonicalize(ancestor) {
                    let mut out = base;
                    for part in rest.iter().rev() {
                        out.push(part);
                    }
                    return out;
                }
            }
            None => return path.to_path_buf(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clinic_core::{Config, DistroInfo};

    fn ctx_for(home: &Path) -> CheckContext {
        CheckContext {
            home: home.to_path_buf(),
            config: Config::default(),
            distro: DistroInfo::unknown(),
            now_unix: clinic_core::sys::now_unix(),
        }
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn write_mode(path: &Path, mode: u32) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
            set_mode(parent, 0o755);
        }
        std::fs::write(path, "swap").unwrap();
        set_mode(path, mode);
    }

    fn ids_of(path: &Path) -> (u32, u32) {
        let meta = std::fs::metadata(path).unwrap();
        (meta.uid(), meta.gid())
    }

    /// Account files where the test user is the only member of
    /// their group.
    fn private_group_files(uid: u32, gid: u32) -> (String, String) {
        (
            format!("me:x:{}:{}::/home/me:/bin/bash\n", uid, gid),
            format!("me:x:{}:\n", gid),
        )
    }

    /// Account files where another account shares the test
    /// user's group.
    fn shared_group_files(uid: u32, gid: u32) -> (String, String) {
        (
            format!(
                "me:x:{}:{}::/home/me:/bin/bash\nother:x:{}:{}::/home/other:/bin/bash\n",
                uid,
                gid,
                uid + 1000,
                gid
            ),
            format!("me:x:{}:\n", gid),
        )
    }

    fn swaps_text(rows: &[String]) -> String {
        let mut text = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n".to_string();
        for row in rows {
            text.push_str(row);
            text.push('\n');
        }
        text
    }

    fn file_row(path: &Path, size_kib: u64) -> String {
        format!("{} file {} 0 -2", path.display(), size_kib)
    }

    fn run_fixture(
        ctx: &CheckContext,
        swaps: Option<&str>,
        fstab: Option<&str>,
        passwd: &str,
        group: &str,
    ) -> CheckOutcome {
        SwapPermsCheck.run_with(ctx, swaps, fstab, Some(passwd), Some(group))
    }

    /// A temp root other accounts can walk through, with a home
    /// folder inside it, so files outside the home folder take
    /// the sudo route and files inside take the plain route.
    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        set_mode(tmp.path(), 0o755);
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        set_mode(&home, 0o755);
        (tmp, home)
    }

    #[test]
    fn parses_proc_swaps_file_rows_only() {
        let text = swaps_text(&[
            "/swapfile file 2097152 0 -2".to_string(),
            "/dev/sda2 partition 1048572 0 -1".to_string(),
            "/dev/zram0 partition 524284 0 100".to_string(),
            "/swap\\040file file 1048576 0 -3".to_string(),
        ]);
        let cands = parse_swaps(&text);
        assert_eq!(cands.len(), 2, "partitions and zram are never judged");
        assert_eq!(cands[0].path, PathBuf::from("/swapfile"));
        assert!(cands[0].active);
        assert_eq!(cands[0].size_kib, Some(2097152));
        assert_eq!(cands[1].path, PathBuf::from("/swap file"));
        assert!(parse_swaps(&swaps_text(&[])).is_empty(), "header only");
    }

    #[test]
    fn fstab_parsing_and_dedupe_with_active() {
        let swaps = swaps_text(&["/swapfile file 2097152 0 -2".to_string()]);
        let fstab = "# a comment\n\
                     /swapfile none swap sw 0 0\n\
                     /var/swap2 none swap sw 0 0\n\
                     UUID=1234-5678 none swap sw 0 0\n\
                     LABEL=swap none swap sw 0 0\n\
                     /dev/sda2 none swap sw 0 0\n\
                     /dev/disk/by-uuid/1234 none swap sw 0 0\n\
                     /dev/sda1 / ext4 defaults 0 1\n\
                     #/oldswap none swap sw 0 0\n";
        let cands = gather_candidates(&swaps, Some(fstab));
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0].path, PathBuf::from("/swapfile"));
        assert!(cands[0].active, "the active entry wins the dedupe");
        assert_eq!(cands[0].size_kib, Some(2097152));
        assert_eq!(cands[1].path, PathBuf::from("/var/swap2"));
        assert!(!cands[1].active);
    }

    #[test]
    fn missing_proc_swaps_skips() {
        let (tmp, home) = fixture();
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = private_group_files(uid, gid);
        let _ = tmp;
        let outcome = run_fixture(&ctx_for(&home), None, None, &passwd, &group);
        assert!(outcome.findings.is_empty());
        let reason = outcome.skipped.expect("skipped");
        assert!(reason.contains("/proc/swaps"), "{}", reason);
    }

    #[test]
    fn no_swap_files_is_clean() {
        let (tmp, home) = fixture();
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = private_group_files(uid, gid);
        let _ = tmp;
        let header_only = swaps_text(&[]);
        let outcome = run_fixture(&ctx_for(&home), Some(&header_only), None, &passwd, &group);
        assert!(outcome.findings.is_empty() && outcome.skipped.is_none());
        let partition_only = swaps_text(&["/dev/sda2 partition 1048572 0 -1".to_string()]);
        let outcome = run_fixture(
            &ctx_for(&home),
            Some(&partition_only),
            None,
            &passwd,
            &group,
        );
        assert!(
            outcome.findings.is_empty() && outcome.skipped.is_none(),
            "a swap partition alone is clean, not skipped"
        );
    }

    #[test]
    fn tight_600_file_is_clean() {
        let (tmp, home) = fixture();
        let swap = tmp.path().join("swapfile");
        write_mode(&swap, 0o600);
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = private_group_files(uid, gid);
        let swaps = swaps_text(&[file_row(&swap, 2097152)]);
        let outcome = run_fixture(&ctx_for(&home), Some(&swaps), None, &passwd, &group);
        assert!(outcome.findings.is_empty() && outcome.skipped.is_none());
    }

    #[test]
    fn everyone_readable_scores_high_with_a_sudo_fix() {
        let (tmp, home) = fixture();
        let swap = tmp.path().join("swapfile");
        write_mode(&swap, 0o644);
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = private_group_files(uid, gid);
        let swaps = swaps_text(&[file_row(&swap, 2097152)]);

        let outcome = run_fixture(&ctx_for(&home), Some(&swaps), None, &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.id, "swap-perms");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.deduction.as_ref().unwrap().points, 4.0);
        assert_eq!(f.title, "1 swap file(s) exposed to other accounts");
        assert!(
            f.explanation
                .contains("readable by everyone on this machine"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("in use now (2.0 GiB)"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("does not interrupt swapping"),
            "{}",
            f.explanation
        );
        let fix = f.fix.as_ref().expect("fix offered");
        assert_eq!(fix.title, "Tighten swap file permissions");
        assert_eq!(fix.safety, Safety::Safe);
        assert_eq!(fix.steps.len(), 1);
        match &fix.steps[0] {
            FixStep::Chmod {
                path,
                mode,
                sudo,
                description,
            } => {
                assert_eq!(path, &swap);
                assert_eq!(*mode, 0o600);
                assert!(*sudo, "outside the home folder takes sudo");
                assert_eq!(description, &format!("sudo chmod 600 {}", swap.display()));
            }
            other => panic!("expected chmod step, got {:?}", other),
        }
    }

    #[test]
    fn group_readable_with_other_members_scores_medium() {
        let (tmp, home) = fixture();
        let swap = tmp.path().join("swapfile");
        write_mode(&swap, 0o640);
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = shared_group_files(uid, gid);
        let swaps = swaps_text(&[file_row(&swap, 1048576)]);

        let outcome = run_fixture(&ctx_for(&home), Some(&swaps), None, &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.deduction.as_ref().unwrap().points, 2.5);
        assert!(
            f.explanation.contains("readable by the group `me`"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn root_group_without_other_members_is_low() {
        let (tmp, home) = fixture();
        let swap = tmp.path().join("swapfile");
        write_mode(&swap, 0o640);
        let (uid, gid) = ids_of(&home);
        // The file's group is listed as root's group with no
        // members besides the owner, so group read exposes the
        // file to nobody right now.
        let passwd = format!(
            "root:x:0:0::/root:/bin/bash\nme:x:{}:{}::/home/me:/bin/bash\n",
            uid, gid
        );
        let group = format!("root:x:{}:\nroot:x:0:\n", gid);
        let swaps = swaps_text(&[file_row(&swap, 1048576)]);

        let outcome = run_fixture(&ctx_for(&home), Some(&swaps), None, &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::Low);
        assert_eq!(f.deduction.as_ref().unwrap().points, 1.0);
        assert_eq!(f.title, "1 swap file(s) with loose permissions");
        assert!(
            f.explanation.contains("no other members"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn shielded_by_a_private_folder_is_low() {
        let (tmp, home) = fixture();
        let swap = tmp.path().join("private/swapfile");
        write_mode(&swap, 0o644);
        set_mode(&tmp.path().join("private"), 0o700);
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = private_group_files(uid, gid);
        let swaps = swaps_text(&[file_row(&swap, 1048576)]);

        let outcome = run_fixture(&ctx_for(&home), Some(&swaps), None, &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::Low);
        assert_eq!(f.deduction.as_ref().unwrap().points, 1.0);
        assert!(
            f.explanation.contains("blocks other accounts"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn execute_only_bits_are_low() {
        let (tmp, home) = fixture();
        let swap = home.join("swapfile");
        write_mode(&swap, 0o601);
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = private_group_files(uid, gid);
        let swaps = swaps_text(&[file_row(&swap, 1048576)]);
        let _ = tmp;

        let outcome = run_fixture(&ctx_for(&home), Some(&swaps), None, &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::Low);
        assert!(f.explanation.contains("execute bits"), "{}", f.explanation);
        let fix = f.fix.as_ref().expect("fix offered");
        match &fix.steps[0] {
            FixStep::Chmod { mode, sudo, .. } => {
                assert_eq!(*mode, 0o600);
                assert!(!sudo, "inside the home folder stays plain");
            }
            other => panic!("expected chmod step, got {:?}", other),
        }
    }

    #[test]
    fn fix_inside_home_is_a_plain_chmod() {
        let (tmp, home) = fixture();
        let swap = home.join("swapfile");
        write_mode(&swap, 0o644);
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = private_group_files(uid, gid);
        let swaps = swaps_text(&[file_row(&swap, 1048576)]);
        let _ = tmp;

        let outcome = run_fixture(&ctx_for(&home), Some(&swaps), None, &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let fix = outcome.findings[0].fix.as_ref().expect("fix offered");
        assert_eq!(fix.steps.len(), 1);
        match &fix.steps[0] {
            FixStep::Chmod {
                path,
                mode,
                sudo,
                description,
            } => {
                assert_eq!(path, &swap);
                assert_eq!(*mode, 0o600);
                assert!(!sudo);
                assert_eq!(description, &format!("chmod 600 {}", swap.display()));
            }
            other => panic!("expected chmod step, got {:?}", other),
        }
    }

    #[test]
    fn several_files_share_one_capped_finding() {
        let (tmp, home) = fixture();
        let mut rows = Vec::new();
        for n in 0..6 {
            let swap = tmp.path().join(format!("swap{}", n));
            write_mode(&swap, 0o644);
            rows.push(file_row(&swap, 1048576));
        }
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = private_group_files(uid, gid);
        let swaps = swaps_text(&rows);

        let outcome = run_fixture(&ctx_for(&home), Some(&swaps), None, &passwd, &group);
        assert_eq!(outcome.findings.len(), 1, "one finding lists every issue");
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.deduction.as_ref().unwrap().points, 6.0, "points cap at 6");
        assert_eq!(f.title, "6 swap file(s) exposed to other accounts");
        let fix = f.fix.as_ref().expect("fix offered");
        assert_eq!(fix.steps.len(), 6);
        for step in &fix.steps {
            match step {
                FixStep::Chmod { mode, sudo, .. } => {
                    assert_eq!(*mode, 0o600);
                    assert!(*sudo);
                }
                other => panic!("expected chmod step, got {:?}", other),
            }
        }
    }

    #[test]
    fn protected_file_is_reported_without_a_fix() {
        let (tmp, home) = fixture();
        let swap = tmp.path().join("swapfile");
        write_mode(&swap, 0o644);
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = private_group_files(uid, gid);
        let swaps = swaps_text(&[file_row(&swap, 1048576)]);
        let mut ctx = ctx_for(&home);
        ctx.config.protected_paths = vec![swap.clone()];

        let outcome = run_fixture(&ctx, Some(&swaps), None, &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert!(f.fix.is_none(), "protected file must not get a fix");
        assert!(
            f.explanation
                .contains(&format!("sudo chmod 600 {}", swap.display()))
                && f.explanation.contains("protected by your config"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn symlink_is_judged_at_its_target() {
        let (tmp, home) = fixture();
        let target = tmp.path().join("real-swap");
        write_mode(&target, 0o644);
        let link = tmp.path().join("swaplink");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = private_group_files(uid, gid);
        let swaps = swaps_text(&[file_row(&link, 1048576)]);

        let outcome = run_fixture(&ctx_for(&home), Some(&swaps), None, &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::High);
        let canonical = std::fs::canonicalize(&target).unwrap();
        assert!(
            f.explanation.contains(&canonical.display().to_string()),
            "{}",
            f.explanation
        );
        let fix = f.fix.as_ref().expect("fix offered");
        match &fix.steps[0] {
            FixStep::Chmod { path, sudo, .. } => {
                assert_eq!(path, &canonical, "the fix aims at the target");
                assert!(*sudo);
            }
            other => panic!("expected chmod step, got {:?}", other),
        }
    }

    #[test]
    fn unjudged_only_skips() {
        let (tmp, home) = fixture();
        let missing = tmp.path().join("missing-swap");
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = private_group_files(uid, gid);
        let swaps = swaps_text(&[file_row(&missing, 1048576)]);

        let outcome = run_fixture(&ctx_for(&home), Some(&swaps), None, &passwd, &group);
        assert!(outcome.findings.is_empty());
        let reason = outcome.skipped.expect("skipped, never clean");
        assert!(reason.contains("none could be examined"), "{}", reason);
        assert!(
            reason.contains(&missing.display().to_string()),
            "{}",
            reason
        );
    }

    #[test]
    fn fstab_only_file_is_named_as_not_in_use() {
        let (tmp, home) = fixture();
        let swap = tmp.path().join("swapfile");
        write_mode(&swap, 0o644);
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = private_group_files(uid, gid);
        let swaps = swaps_text(&[]);
        let fstab = format!("{} none swap sw 0 0\n", swap.display());

        let outcome = run_fixture(&ctx_for(&home), Some(&swaps), Some(&fstab), &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert!(
            f.explanation
                .contains("listed in /etc/fstab but not in use"),
            "{}",
            f.explanation
        );
        assert!(
            f.explanation.contains("old memory pages until overwritten"),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn unjudged_files_are_named_beside_a_finding() {
        let (tmp, home) = fixture();
        let swap = tmp.path().join("swapfile");
        write_mode(&swap, 0o644);
        let missing = tmp.path().join("missing-swap");
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = private_group_files(uid, gid);
        let swaps = swaps_text(&[file_row(&swap, 1048576), file_row(&missing, 1048576)]);

        let outcome = run_fixture(&ctx_for(&home), Some(&swaps), None, &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert!(
            f.explanation.contains("Not judged:")
                && f.explanation.contains(&missing.display().to_string()),
            "{}",
            f.explanation
        );
    }

    #[test]
    fn read_only_file_outside_home_goes_manual() {
        let (tmp, home) = fixture();
        let swap = tmp.path().join("swapfile");
        write_mode(&swap, 0o444);
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = private_group_files(uid, gid);
        let swaps = swaps_text(&[file_row(&swap, 1048576)]);

        let outcome = run_fixture(&ctx_for(&home), Some(&swaps), None, &passwd, &group);
        assert_eq!(outcome.findings.len(), 1);
        let f = &outcome.findings[0];
        assert_eq!(f.severity, Severity::High);
        assert!(
            f.fix.is_none(),
            "a sudo chmod that adds bits would be refused"
        );
        assert!(
            f.explanation
                .contains(&format!("sudo chmod 600 {}", swap.display()))
                && f.explanation.contains("add owner permission bits"),
            "{}",
            f.explanation
        );
    }

    /// A runner that performs chmod for real, so the sudo
    /// chmod route can be proven end to end without root.
    struct ChmodRunner;

    impl clinic_core::CommandRunner for ChmodRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            sudo: bool,
        ) -> Result<clinic_core::sys::CmdOutput, clinic_core::ExecError> {
            assert_eq!(program, "chmod");
            assert!(sudo);
            let mode = u32::from_str_radix(&args[0], 8).unwrap();
            std::fs::set_permissions(&args[1], std::fs::Permissions::from_mode(mode))?;
            Ok(clinic_core::sys::CmdOutput {
                stdout: String::new(),
                stderr: String::new(),
                success: true,
            })
        }
    }

    #[test]
    fn fix_tightens_and_undo_restores_the_old_mode() {
        let (tmp, home) = fixture();
        let swap = tmp.path().join("swapfile");
        write_mode(&swap, 0o644);
        let (uid, gid) = ids_of(&home);
        let (passwd, group) = private_group_files(uid, gid);
        let swaps = swaps_text(&[file_row(&swap, 1048576)]);

        let outcome = run_fixture(&ctx_for(&home), Some(&swaps), None, &passwd, &group);
        let plan = outcome.findings[0].fix.clone().expect("fix offered");
        let executor = clinic_core::Executor::for_home(home.clone(), vec![])
            .with_runner(Box::new(ChmodRunner));
        executor.apply(&plan, "swap-perms", 1_700_000_000).unwrap();
        assert_eq!(
            std::fs::metadata(&swap).unwrap().permissions().mode() & 0o777,
            0o600
        );
        executor.undo_last().unwrap();
        assert_eq!(
            std::fs::metadata(&swap).unwrap().permissions().mode() & 0o777,
            0o644,
            "undo restores the old mode exactly"
        );
    }
}
