//! Trash size and age.

use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan, FixStep, Impact,
    Safety, ScoreCategory, Severity,
};

pub struct TrashCheck;

struct TrashStats {
    total_bytes: u64,
    old_bytes: u64,
    old_count: usize,
    total_count: usize,
}

impl Check for TrashCheck {
    fn id(&self) -> &'static str {
        "trash"
    }

    fn family(&self) -> Family {
        Family::Disk
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        let stats = trash_stats(ctx);
        if stats.total_count == 0 {
            return CheckOutcome::clean();
        }
        let days = ctx.config.thresholds.trash_age_days;

        if stats.old_count > 0 {
            let gb = stats.old_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            let points = (gb * 0.8).clamp(0.5, 3.0) as f32;
            let finding = Finding::new(
                "trash-old",
                self.id(),
                Family::Disk,
                format!(
                    "Trash holds {} in items older than {} days",
                    sys::human_bytes(stats.old_bytes),
                    days
                ),
                format!(
                    "{} item(s) have sat in the trash for over {} days (total trash: {}). \
                     If you have not missed them by now, you will not. Emptying them is \
                     permanent, which is why this fix asks first.",
                    stats.old_count,
                    days,
                    sys::human_bytes(stats.total_bytes)
                ),
                Severity::Low,
            )
            .with_impact(Impact::bytes(stats.old_bytes))
            .with_deduction(Deduction::new(
                ScoreCategory::ReclaimableJunk,
                points,
                format!(
                    "{} of trash older than {} days",
                    sys::human_bytes(stats.old_bytes),
                    days
                ),
            ))
            .with_fix(
                FixPlan::new(
                    format!("Empty trash items older than {} days", days),
                    Safety::Confirm,
                    vec![FixStep::EmptyTrashOld {
                        older_than_days: days as u32,
                        description: "Permanently delete old trash items".into(),
                    }],
                )
                .with_warning("Emptying trash is permanent. Recent items are kept."),
            );
            return CheckOutcome::findings(vec![finding]);
        }

        if stats.total_bytes > 1024 * 1024 * 1024 {
            let finding = Finding::new(
                "trash-size",
                self.id(),
                Family::Disk,
                format!("Trash holds {}", sys::human_bytes(stats.total_bytes)),
                format!(
                    "Your trash contains {} item(s) totaling {}. None are older than {} \
                     days yet, so the clinic leaves them alone. Empty the trash from \
                     your file manager whenever you are sure.",
                    stats.total_count,
                    sys::human_bytes(stats.total_bytes),
                    days
                ),
                Severity::Info,
            )
            .with_impact(Impact::bytes(stats.total_bytes));
            return CheckOutcome::findings(vec![finding]);
        }

        CheckOutcome::clean()
    }
}

fn trash_stats(ctx: &CheckContext) -> TrashStats {
    let trash = ctx.config.trash_dir();
    let files_dir = trash.join("files");
    let info_dir = trash.join("info");
    let cutoff = ctx
        .now_unix
        .saturating_sub(ctx.config.thresholds.trash_age_days * 86_400);
    let mut stats = TrashStats {
        total_bytes: 0,
        old_bytes: 0,
        old_count: 0,
        total_count: 0,
    };
    if !files_dir.is_dir() {
        return stats;
    }
    if let Ok(entries) = std::fs::read_dir(&files_dir) {
        for e in entries.flatten() {
            let path = e.path();
            let bytes = sys::dir_size(&path);
            stats.total_bytes += bytes;
            stats.total_count += 1;
            let name = e.file_name().to_string_lossy().into_owned();
            let info = info_dir.join(format!("{}.trashinfo", name));
            let deleted_at = std::fs::read_to_string(&info)
                .ok()
                .and_then(|c| parse_deletion_date(&c));
            // Age means time in trash, from the trashinfo record only.
            // The executor empties by the same rule, so the finding and
            // the fix always agree. Items without a readable record are
            // counted in the total but never called old.
            let old = deleted_at.map(|ts| ts <= cutoff).unwrap_or(false);
            if old {
                stats.old_bytes += bytes;
                stats.old_count += 1;
            }
        }
    }
    stats
}

fn parse_deletion_date(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(v) = line.strip_prefix("DeletionDate=") {
            return parse_datetime(v.trim());
        }
    }
    None
}

fn parse_datetime(s: &str) -> Option<u64> {
    let (date, time) = s.split_once('T')?;
    let mut dp = date.split('-');
    let y: i64 = dp.next()?.parse().ok()?;
    let m: u32 = dp.next()?.parse().ok()?;
    let d: u32 = dp.next()?.parse().ok()?;
    let mut tp = time.split(':');
    let hh: u64 = tp.next()?.parse().ok()?;
    let mm: u64 = tp.next()?.parse().ok()?;
    let ss: u64 = tp.next().unwrap_or("0").parse().ok()?;
    let days = days_from_civil(y, m, d);
    Some(days as u64 * 86_400 + hh * 3600 + mm * 60 + ss)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_deletion_date() {
        let ts = parse_deletion_date("[Trash Info]\nPath=/x\nDeletionDate=2023-11-14T22:13:20\n");
        assert_eq!(ts, Some(1_700_000_000));
    }
}
