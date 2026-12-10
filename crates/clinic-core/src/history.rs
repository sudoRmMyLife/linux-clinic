//! `clinic history`: how this machine's health has moved
//! across recorded checkups, in plain language.
//!
//! The checkup already diffs each run against the previous
//! one ("score 70 -> 82 since ..."). Nothing showed the
//! longer story: whether the machine is getting healthier
//! month over month, which score area moved, which home
//! folders grew, and what started listening along the way.
//! This tool reads the snapshots the checkup records (the
//! last 20, local only) and answers those questions, with a
//! one-line trend a person can share.
//!
//! The report states its edges instead of hiding them.
//! Snapshots are recorded by text checkups, the interactive
//! interface, and fix runs; `--json`, `--flex`, and card
//! runs do not record one, so scripts stay fast and free of
//! side effects, and the report says so. Only the last 20
//! checkups are kept, so the trend window is named, never
//! stretched. Home sizes cover the tracked top folders at
//! each end; a folder tracked at only one end is listed as
//! entering or leaving the tracked set, never as growing
//! from or shrinking to zero. Category trends need
//! snapshots that recorded the category breakdown; older
//! snapshots did not, and the report names that gap instead
//! of inventing a trend. Everything is read-only and local.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::finding::ScoreCategory;
use crate::scoring::Mood;
use crate::snapshot::{Snapshot, SnapshotStore, SNAPSHOT_LIMIT};
use crate::sys;
use crate::vitals::{Note, NoteLevel};

/// Score movement, first to latest, that counts as a real
/// trend instead of day-to-day wobble.
const TREND_POINTS: i32 = 5;
/// Score range across the window that earns its own note.
const RANGE_POINTS: i32 = 15;
/// Category deduction movement that earns a named note.
const CATEGORY_POINTS: f32 = 2.0;
/// Home folder movement worth listing, matching the
/// change-tracking threshold the checkup already uses.
const MOVER_BYTES: u64 = 100 * 1024 * 1024;
/// Home growth that earns a look note instead of a watch.
const MOVER_LOOK_BYTES: u64 = 1024 * 1024 * 1024;
/// A trend window shorter than this is called short.
const SHORT_SPAN_SECONDS: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, Copy)]
pub struct HistoryOptions {
    /// How many home-folder movers to list.
    pub top: usize,
}

impl Default for HistoryOptions {
    fn default() -> Self {
        HistoryOptions { top: 8 }
    }
}

/// One recorded checkup, as the history report lists it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckupPoint {
    /// When the checkup ran, RFC 3339 UTC.
    pub taken_at: String,
    pub taken_at_unix: u64,
    pub score_total: u8,
    pub mood: Mood,
    pub findings_count: usize,
    /// Score change against the previous listed checkup.
    /// Null for the first listed checkup.
    pub score_delta: Option<i32>,
}

/// The window in numbers. Null in the report when fewer
/// than two checkups are recorded, because one point has
/// no trend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistorySummary {
    pub first_score: u8,
    pub latest_score: u8,
    /// Latest minus first; positive is healthier.
    pub score_change: i32,
    pub best_score: u8,
    pub best_at_unix: u64,
    pub worst_score: u8,
    pub worst_at_unix: u64,
    /// Mean score across the window, one decimal.
    pub average_score: f64,
    /// Latest findings count minus first.
    pub findings_change: i32,
    pub span_seconds: u64,
    /// The span in days, one decimal.
    pub span_days: f64,
}

/// One score category across the window. Deducted points
/// are the points the category lost; a negative change
/// means the category improved.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryTrend {
    pub category: ScoreCategory,
    pub first_deducted: f32,
    pub latest_deducted: f32,
    /// Latest minus first, one decimal.
    pub deducted_change: f32,
}

/// One home folder tracked at both ends of the window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HomeMover {
    /// Folder name under the home directory, as recorded.
    pub name: String,
    pub first_bytes: u64,
    pub latest_bytes: u64,
    /// Latest minus first; positive is growth.
    pub change_bytes: i64,
}

/// One home folder tracked at only one end of the window:
/// it entered or left the tracked top set, so no growth
/// figure is claimed for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HomeTrackedEdge {
    pub name: String,
    /// Size at the end where it was tracked.
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryReport {
    /// JSON schema version for scripts and CI. Bumped only
    /// when a change breaks existing consumers; see
    /// docs/JSON.md.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub generated_at: String,
    /// One-line read: "Improving", "Declining", "Holding
    /// steady", "One checkup recorded", or "No checkup
    /// history yet".
    pub verdict: String,
    pub notes: Vec<Note>,
    /// Recorded checkups in the window, oldest first.
    pub checkups: Vec<CheckupPoint>,
    /// How many checkups the window holds; equals the
    /// length of `checkups`.
    pub checkups_count: usize,
    /// The window in numbers; null with fewer than two
    /// checkups.
    pub summary: Option<HistorySummary>,
    /// One block character per checkup on a fixed 0 to 100
    /// scale, oldest first. Empty with no checkups.
    pub sparkline: String,
    /// Per-category movement, biggest improvement first.
    /// Empty when the trend is unavailable.
    pub categories: Vec<CategoryTrend>,
    /// True when both ends of the window recorded the
    /// category breakdown, so `categories` is real.
    pub category_trend_available: bool,
    /// Home folders tracked at both ends that moved at
    /// least 100 MB, largest movement first.
    pub home_movers: Vec<HomeMover>,
    /// Movers beyond the `--top` cap.
    pub hidden_movers: usize,
    /// Folders tracked at the latest end only, by size.
    pub home_entered: Vec<HomeTrackedEdge>,
    /// Folders tracked at the first end only, by size.
    pub home_left: Vec<HomeTrackedEdge>,
    /// Services enabled at the latest end that were not
    /// enabled at the first end, by name.
    pub services_added: Vec<String>,
    /// Services enabled at the first end that are not
    /// enabled at the latest end, by name.
    pub services_removed: Vec<String>,
    /// Listening ports present at the latest end only.
    pub ports_added: Vec<u16>,
    /// Listening ports present at the first end only.
    pub ports_removed: Vec<u16>,
    /// Snapshots kept per machine; older checkups fall out
    /// of the window.
    pub snapshots_kept: usize,
    /// What could not be read, with the reason.
    pub unavailable: Vec<String>,
}

fn default_schema_version() -> u32 {
    1
}

/// Read the recorded snapshots and build the history
/// report. Read-only: nothing is recorded or changed.
pub fn collect_history(options: &HistoryOptions) -> HistoryReport {
    let store = SnapshotStore::system();
    let (snapshots, warning) = store.load_detailed();
    let unavailable: Vec<String> = warning.into_iter().collect();
    collect_from(snapshots, sys::now_unix(), options, unavailable)
}

/// Build the report from snapshots. Tests pass fixtures so
/// the report is deterministic on any machine. Snapshots
/// are sorted oldest first here, so a store written out of
/// order still reads as a timeline.
pub fn collect_from(
    mut snapshots: Vec<Snapshot>,
    now_unix: u64,
    options: &HistoryOptions,
    unavailable: Vec<String>,
) -> HistoryReport {
    snapshots.sort_by_key(|s| s.taken_at_unix);

    let mut checkups: Vec<CheckupPoint> = Vec::new();
    let mut previous_score: Option<u8> = None;
    for snap in &snapshots {
        let score_delta = previous_score.map(|prev| snap.score_total as i32 - prev as i32);
        checkups.push(CheckupPoint {
            taken_at: sys::format_datetime_z(snap.taken_at_unix),
            taken_at_unix: snap.taken_at_unix,
            score_total: snap.score_total,
            mood: Mood::from_score(snap.score_total),
            findings_count: snap.findings_count,
            score_delta,
        });
        previous_score = Some(snap.score_total);
    }

    let sparkline: String =
        sparkline(&snapshots.iter().map(|s| s.score_total).collect::<Vec<u8>>());

    let (
        summary,
        categories,
        category_trend_available,
        home_movers,
        hidden_movers,
        home_entered,
        home_left,
        services_added,
        services_removed,
        ports_added,
        ports_removed,
    ) = match (snapshots.first(), snapshots.last()) {
        (Some(first), Some(latest)) if snapshots.len() >= 2 => {
            let summary = summarize(&snapshots, first, latest);
            let (categories, available) = category_trends(first, latest);
            let (movers, hidden, entered, left) = home_movements(first, latest, options.top);
            let (services_added, services_removed) =
                name_changes(&first.enabled_services, &latest.enabled_services);
            let (ports_added, ports_removed) =
                port_changes(&first.listening_ports, &latest.listening_ports);
            (
                Some(summary),
                categories,
                available,
                movers,
                hidden,
                entered,
                left,
                services_added,
                services_removed,
                ports_added,
                ports_removed,
            )
        }
        _ => (
            None,
            Vec::new(),
            false,
            Vec::new(),
            0,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ),
    };

    let (verdict, notes) = read_history(
        &snapshots,
        summary.as_ref(),
        &categories,
        category_trend_available,
        &home_movers,
        &services_added,
        &ports_added,
    );

    HistoryReport {
        schema_version: 1,
        generated_at_unix: now_unix,
        generated_at: sys::format_datetime_z(now_unix),
        verdict,
        notes,
        checkups_count: checkups.len(),
        checkups,
        summary,
        sparkline,
        categories,
        category_trend_available,
        home_movers,
        hidden_movers,
        home_entered,
        home_left,
        services_added,
        services_removed,
        ports_added,
        ports_removed,
        snapshots_kept: SNAPSHOT_LIMIT,
        unavailable,
    }
}

/// A one-line sparkline of scores on the fixed 0 to 100
/// scale, oldest first. Shared by the history report and
/// the interface header so both draw the same trend.
pub fn sparkline(scores: &[u8]) -> String {
    scores.iter().map(|s| spark_block(*s)).collect()
}

/// One sparkline block on a fixed 0 to 100 scale, so a
/// flat run of 90s reads flat and high instead of being
/// stretched to fill the chart.
fn spark_block(score: u8) -> char {
    const BLOCKS: [char; 8] = [
        '\u{2581}', '\u{2582}', '\u{2583}', '\u{2584}', '\u{2585}', '\u{2586}', '\u{2587}',
        '\u{2588}',
    ];
    let idx = ((score.min(100) as usize) * 7 + 50) / 100;
    BLOCKS[idx.min(7)]
}

fn summarize(snapshots: &[Snapshot], first: &Snapshot, latest: &Snapshot) -> HistorySummary {
    let mut best = first;
    let mut worst = first;
    let mut total: u64 = 0;
    for snap in snapshots {
        total += snap.score_total as u64;
        if snap.score_total > best.score_total {
            best = snap;
        }
        if snap.score_total < worst.score_total {
            worst = snap;
        }
    }
    let average = total as f64 / snapshots.len() as f64;
    let span_seconds = latest.taken_at_unix.saturating_sub(first.taken_at_unix);
    HistorySummary {
        first_score: first.score_total,
        latest_score: latest.score_total,
        score_change: latest.score_total as i32 - first.score_total as i32,
        best_score: best.score_total,
        best_at_unix: best.taken_at_unix,
        worst_score: worst.score_total,
        worst_at_unix: worst.taken_at_unix,
        average_score: round1(average),
        findings_change: latest.findings_count as i32 - first.findings_count as i32,
        span_seconds,
        span_days: round1(span_seconds as f64 / 86_400.0),
    }
}

fn round1(value: f64) -> f64 {
    if value.is_finite() {
        (value * 10.0).round() / 10.0
    } else {
        0.0
    }
}

fn round1f(value: f32) -> f32 {
    if value.is_finite() {
        (value * 10.0).round() / 10.0
    } else {
        0.0
    }
}

/// Per-category movement between the window ends. The
/// trend is available only when both ends recorded the
/// breakdown and share at least one category.
fn category_trends(first: &Snapshot, latest: &Snapshot) -> (Vec<CategoryTrend>, bool) {
    if first.categories.is_empty() || latest.categories.is_empty() {
        return (Vec::new(), false);
    }
    let mut trends: Vec<CategoryTrend> = Vec::new();
    for category in ScoreCategory::all() {
        let first_deducted = first
            .categories
            .iter()
            .find(|c| c.category == category)
            .map(|c| c.deducted);
        let latest_deducted = latest
            .categories
            .iter()
            .find(|c| c.category == category)
            .map(|c| c.deducted);
        if let (Some(f), Some(l)) = (first_deducted, latest_deducted) {
            let f = round1f(f);
            let l = round1f(l);
            trends.push(CategoryTrend {
                category,
                first_deducted: f,
                latest_deducted: l,
                deducted_change: round1f(l - f),
            });
        }
    }
    if trends.is_empty() {
        return (Vec::new(), false);
    }
    // Biggest improvement first (most negative change),
    // ties in the fixed category order.
    let order = |c: ScoreCategory| {
        ScoreCategory::all()
            .iter()
            .position(|x| *x == c)
            .unwrap_or(usize::MAX)
    };
    trends.sort_by(|a, b| {
        a.deducted_change
            .partial_cmp(&b.deducted_change)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| order(a.category).cmp(&order(b.category)))
    });
    (trends, true)
}

/// Home folder movement between the window ends. Only
/// folders tracked at both ends get a growth figure;
/// folders tracked at one end are listed as entering or
/// leaving the tracked set.
fn home_movements(
    first: &Snapshot,
    latest: &Snapshot,
    top: usize,
) -> (
    Vec<HomeMover>,
    usize,
    Vec<HomeTrackedEdge>,
    Vec<HomeTrackedEdge>,
) {
    let first_map: std::collections::HashMap<&str, u64> = first
        .home_subdir_bytes
        .iter()
        .map(|(name, bytes)| (name.as_str(), *bytes))
        .collect();
    let latest_map: std::collections::HashMap<&str, u64> = latest
        .home_subdir_bytes
        .iter()
        .map(|(name, bytes)| (name.as_str(), *bytes))
        .collect();

    let mut movers: Vec<HomeMover> = Vec::new();
    let mut entered: Vec<HomeTrackedEdge> = Vec::new();
    let mut left: Vec<HomeTrackedEdge> = Vec::new();
    for (name, latest_bytes) in &latest.home_subdir_bytes {
        match first_map.get(name.as_str()) {
            Some(first_bytes) => {
                let change = *latest_bytes as i64 - *first_bytes as i64;
                if change.unsigned_abs() >= MOVER_BYTES {
                    movers.push(HomeMover {
                        name: sys::sanitize_display(name),
                        first_bytes: *first_bytes,
                        latest_bytes: *latest_bytes,
                        change_bytes: change,
                    });
                }
            }
            None => entered.push(HomeTrackedEdge {
                name: sys::sanitize_display(name),
                bytes: *latest_bytes,
            }),
        }
    }
    for (name, first_bytes) in &first.home_subdir_bytes {
        if !latest_map.contains_key(name.as_str()) {
            left.push(HomeTrackedEdge {
                name: sys::sanitize_display(name),
                bytes: *first_bytes,
            });
        }
    }

    movers.sort_by(|a, b| {
        b.change_bytes
            .unsigned_abs()
            .cmp(&a.change_bytes.unsigned_abs())
            .then_with(|| a.name.cmp(&b.name))
    });
    let hidden = movers.len().saturating_sub(top);
    movers.truncate(top);
    let by_size = |a: &HomeTrackedEdge, b: &HomeTrackedEdge| {
        b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name))
    };
    entered.sort_by(by_size);
    left.sort_by(by_size);
    (movers, hidden, entered, left)
}

fn name_changes(first: &[String], latest: &[String]) -> (Vec<String>, Vec<String>) {
    let first_set: HashSet<&str> = first.iter().map(|s| s.as_str()).collect();
    let latest_set: HashSet<&str> = latest.iter().map(|s| s.as_str()).collect();
    let mut added: Vec<String> = latest
        .iter()
        .filter(|s| !first_set.contains(s.as_str()))
        .map(|s| sys::sanitize_display(s))
        .collect();
    let mut removed: Vec<String> = first
        .iter()
        .filter(|s| !latest_set.contains(s.as_str()))
        .map(|s| sys::sanitize_display(s))
        .collect();
    added.sort();
    added.dedup();
    removed.sort();
    removed.dedup();
    (added, removed)
}

fn port_changes(first: &[u16], latest: &[u16]) -> (Vec<u16>, Vec<u16>) {
    let first_set: HashSet<u16> = first.iter().copied().collect();
    let latest_set: HashSet<u16> = latest.iter().copied().collect();
    let mut added: Vec<u16> = latest
        .iter()
        .copied()
        .filter(|p| !first_set.contains(p))
        .collect();
    let mut removed: Vec<u16> = first
        .iter()
        .copied()
        .filter(|p| !latest_set.contains(p))
        .collect();
    added.sort_unstable();
    added.dedup();
    removed.sort_unstable();
    removed.dedup();
    (added, removed)
}

/// The verdict and the plain-language read, in the vitals
/// style: the trend first, then what moved.
#[allow(clippy::too_many_arguments)]
fn read_history(
    snapshots: &[Snapshot],
    summary: Option<&HistorySummary>,
    categories: &[CategoryTrend],
    category_trend_available: bool,
    home_movers: &[HomeMover],
    services_added: &[String],
    ports_added: &[u16],
) -> (String, Vec<Note>) {
    let mut notes: Vec<Note> = Vec::new();
    let note = |level: NoteLevel, text: String| Note { level, text };

    match snapshots.len() {
        0 => {
            notes.push(note(
                NoteLevel::Watch,
                "No checkups are recorded yet. Run `clinic check` and the clinic will start keeping score history.".to_string(),
            ));
            notes.push(note(
                NoteLevel::Good,
                "Text checkups, the interactive interface, and fix runs record a snapshot. `clinic check --json`, `--flex`, and `clinic card` do not, so scripts stay fast and free of side effects.".to_string(),
            ));
            return ("No checkup history yet".to_string(), notes);
        }
        1 => {
            let only = &snapshots[0];
            notes.push(note(
                NoteLevel::Good,
                format!(
                    "One checkup on {}: score {}/100 ({}), {} finding{}.",
                    sys::format_date(only.taken_at_unix),
                    only.score_total,
                    Mood::from_score(only.score_total).label(),
                    only.findings_count,
                    if only.findings_count == 1 { "" } else { "s" }
                ),
            ));
            notes.push(note(
                NoteLevel::Watch,
                "Run `clinic check` again later and this page will show the trend: score movement, the areas that moved, and home growth.".to_string(),
            ));
            return ("One checkup recorded".to_string(), notes);
        }
        _ => {}
    }

    let summary = summary.expect("a summary exists with two or more snapshots");
    let first = &snapshots[0];
    let first_date = sys::format_date(first.taken_at_unix);
    let count = snapshots.len();
    let change = summary.score_change;

    let verdict = if change >= TREND_POINTS {
        "Improving"
    } else if change <= -TREND_POINTS {
        "Declining"
    } else {
        "Holding steady"
    };

    if change >= TREND_POINTS {
        notes.push(note(
            NoteLevel::Good,
            format!(
                "Score is up {} points since {} ({} -> {}) across {} checkups.",
                change, first_date, summary.first_score, summary.latest_score, count
            ),
        ));
    } else if change <= -TREND_POINTS {
        notes.push(note(
            NoteLevel::Look,
            format!(
                "Score is down {} points since {} ({} -> {}) across {} checkups. `clinic check` shows what is costing points now.",
                -change, first_date, summary.first_score, summary.latest_score, count
            ),
        ));
    } else {
        let level = if summary.latest_score >= 70 {
            NoteLevel::Good
        } else {
            NoteLevel::Watch
        };
        notes.push(note(
            level,
            format!(
                "Score has held within {} points since {} ({} -> {}) across {} checkups.",
                change.abs(),
                first_date,
                summary.first_score,
                summary.latest_score,
                count
            ),
        ));
    }

    if summary.latest_score == summary.best_score && summary.latest_score > summary.first_score {
        notes.push(note(
            NoteLevel::Good,
            "The latest checkup is the best recorded so far.".to_string(),
        ));
    }
    if summary.latest_score == summary.worst_score && summary.latest_score < summary.first_score {
        notes.push(note(
            NoteLevel::Look,
            "The latest checkup is the lowest recorded so far.".to_string(),
        ));
    }
    let range = summary.best_score as i32 - summary.worst_score as i32;
    if range >= RANGE_POINTS {
        notes.push(note(
            NoteLevel::Watch,
            format!(
                "Scores ranged from {} ({}) to {} ({}) in this window.",
                summary.worst_score,
                sys::format_date(summary.worst_at_unix),
                summary.best_score,
                sys::format_date(summary.best_at_unix)
            ),
        ));
    }

    if summary.findings_change < 0 {
        notes.push(note(
            NoteLevel::Good,
            format!(
                "Findings down from {} to {}.",
                first.findings_count,
                snapshots.last().expect("snapshots exist").findings_count
            ),
        ));
    } else if summary.findings_change > 0 {
        notes.push(note(
            NoteLevel::Watch,
            format!(
                "Findings up from {} to {}.",
                first.findings_count,
                snapshots.last().expect("snapshots exist").findings_count
            ),
        ));
    }

    if category_trend_available {
        if let Some(best) = categories.first() {
            if best.deducted_change <= -CATEGORY_POINTS {
                notes.push(note(
                    NoteLevel::Good,
                    format!(
                        "{} improved most: {} fewer points deducted than at the first checkup in this window.",
                        best.category.label(),
                        fmt_points(-best.deducted_change)
                    ),
                ));
            }
        }
        if let Some(worst) = categories.last() {
            if worst.deducted_change >= CATEGORY_POINTS {
                notes.push(note(
                    NoteLevel::Look,
                    format!(
                        "{} slipped most: {} more points deducted than at the first checkup in this window.",
                        worst.category.label(),
                        fmt_points(worst.deducted_change)
                    ),
                ));
            }
        }
    } else {
        notes.push(note(
            NoteLevel::Watch,
            "Category trends need snapshots that recorded the category breakdown. Older snapshots did not store it; new checkups do, so the trend fills in from here.".to_string(),
        ));
    }

    if let Some(grower) = home_movers.iter().max_by_key(|m| m.change_bytes) {
        if grower.change_bytes >= MOVER_BYTES as i64 {
            let level = if grower.change_bytes as u64 >= MOVER_LOOK_BYTES {
                NoteLevel::Look
            } else {
                NoteLevel::Watch
            };
            notes.push(note(
                level,
                format!(
                    "~{} grew by {} since {} (now {}). `clinic space` shows where it went.",
                    grower.name,
                    sys::human_bytes(grower.change_bytes as u64),
                    first_date,
                    sys::human_bytes(grower.latest_bytes)
                ),
            ));
        }
    }
    if let Some(shrinker) = home_movers.iter().min_by_key(|m| m.change_bytes) {
        if shrinker.change_bytes <= -(MOVER_BYTES as i64) {
            notes.push(note(
                NoteLevel::Good,
                format!(
                    "~{} shrank by {} since {} (now {}).",
                    shrinker.name,
                    sys::human_bytes(shrinker.change_bytes.unsigned_abs()),
                    first_date,
                    sys::human_bytes(shrinker.latest_bytes)
                ),
            ));
        }
    }

    if !ports_added.is_empty() {
        let list: Vec<String> = ports_added.iter().map(|p| p.to_string()).collect();
        notes.push(note(
            NoteLevel::Watch,
            format!(
                "{} new listening port{} since {}: {}. `clinic net` explains what is listening.",
                ports_added.len(),
                if ports_added.len() == 1 { "" } else { "s" },
                first_date,
                list.join(", ")
            ),
        ));
    }
    if !services_added.is_empty() {
        let shown: Vec<&str> = services_added.iter().take(3).map(|s| s.as_str()).collect();
        let more = if services_added.len() > 3 {
            format!(", and {} more", services_added.len() - 3)
        } else {
            String::new()
        };
        notes.push(note(
            NoteLevel::Watch,
            format!(
                "{} new enabled service{} since {}: {}{}.",
                services_added.len(),
                if services_added.len() == 1 { "" } else { "s" },
                first_date,
                shown.join(", "),
                more
            ),
        ));
    }

    if summary.span_seconds < SHORT_SPAN_SECONDS {
        notes.push(note(
            NoteLevel::Watch,
            "These checkups span less than a day, so the trend is a short one.".to_string(),
        ));
    }

    (verdict.to_string(), notes)
}

fn fmt_points(points: f32) -> String {
    if (points.fract()).abs() < 0.05 {
        format!("{:.0}", points)
    } else {
        format!("{:.1}", points)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::SnapshotCategory;

    const NOW: u64 = 1_796_601_600;
    const DAY: u64 = 86_400;

    fn snap(at: u64, score: u8, findings: usize) -> Snapshot {
        Snapshot {
            taken_at_unix: at,
            score_total: score,
            findings_count: findings,
            home_subdir_bytes: vec![],
            enabled_services: vec![],
            listening_ports: vec![],
            categories: vec![],
        }
    }

    fn with_categories(mut s: Snapshot, hygiene: f32, junk: f32) -> Snapshot {
        s.categories = vec![
            SnapshotCategory {
                category: ScoreCategory::Hygiene,
                deducted: hygiene,
            },
            SnapshotCategory {
                category: ScoreCategory::ReclaimableJunk,
                deducted: junk,
            },
        ];
        s
    }

    fn report(snaps: Vec<Snapshot>) -> HistoryReport {
        collect_from(snaps, NOW, &HistoryOptions::default(), vec![])
    }

    #[test]
    fn empty_history_says_how_recording_starts() {
        let r = report(vec![]);
        assert_eq!(r.verdict, "No checkup history yet");
        assert!(r.summary.is_none());
        assert_eq!(r.checkups_count, 0);
        assert!(r.sparkline.is_empty());
        assert!(r.notes.iter().any(|n| n.text.contains("clinic check")));
        assert!(r.notes.iter().any(|n| n.text.contains("--json")));
    }

    #[test]
    fn single_checkup_has_no_trend() {
        let r = report(vec![snap(NOW - DAY, 84, 3)]);
        assert_eq!(r.verdict, "One checkup recorded");
        assert!(r.summary.is_none());
        assert_eq!(r.checkups.len(), 1);
        assert!(r.checkups[0].score_delta.is_none());
        assert_eq!(r.sparkline.chars().count(), 1);
    }

    #[test]
    fn improving_trend_reads_good() {
        let r = report(vec![
            snap(NOW - 14 * DAY, 62, 9),
            snap(NOW - 7 * DAY, 75, 6),
            snap(NOW - DAY, 91, 2),
        ]);
        assert_eq!(r.verdict, "Improving");
        let s = r.summary.expect("summary");
        assert_eq!(s.score_change, 29);
        assert_eq!(s.best_score, 91);
        assert_eq!(s.worst_score, 62);
        assert_eq!(s.findings_change, -7);
        assert_eq!(s.span_days, 13.0);
        assert!(r
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Good && n.text.contains("up 29 points")));
        assert!(r.notes.iter().any(|n| n.text.contains("best recorded")));
        assert!(r.notes.iter().any(|n| n.text.contains("Findings down")));
        // Delta chain: null, +13, +16.
        assert_eq!(r.checkups[0].score_delta, None);
        assert_eq!(r.checkups[1].score_delta, Some(13));
        assert_eq!(r.checkups[2].score_delta, Some(16));
    }

    #[test]
    fn declining_trend_reads_look() {
        let r = report(vec![snap(NOW - 10 * DAY, 90, 1), snap(NOW - DAY, 70, 5)]);
        assert_eq!(r.verdict, "Declining");
        assert!(r
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Look && n.text.contains("down 20 points")));
        assert!(r.notes.iter().any(|n| n.text.contains("lowest recorded")));
        assert!(r.notes.iter().any(|n| n.text.contains("Findings up")));
    }

    #[test]
    fn small_movement_holds_steady_at_the_boundary() {
        // +4 is inside the trend band; +5 is a trend.
        let steady = report(vec![snap(NOW - 3 * DAY, 80, 2), snap(NOW - DAY, 84, 2)]);
        assert_eq!(steady.verdict, "Holding steady");
        let trend = report(vec![snap(NOW - 3 * DAY, 80, 2), snap(NOW - DAY, 85, 2)]);
        assert_eq!(trend.verdict, "Improving");
        let down = report(vec![snap(NOW - 3 * DAY, 80, 2), snap(NOW - DAY, 75, 2)]);
        assert_eq!(down.verdict, "Declining");
    }

    #[test]
    fn sparkline_uses_a_fixed_zero_to_hundred_scale() {
        assert_eq!(spark_block(0), '\u{2581}');
        assert_eq!(spark_block(100), '\u{2588}');
        assert_eq!(spark_block(50), '\u{2585}');
        // A flat run of 90s stays flat and high.
        let r = report(vec![snap(NOW - 2 * DAY, 90, 1), snap(NOW - DAY, 90, 1)]);
        assert_eq!(r.sparkline.chars().count(), 2);
        assert!(r.sparkline.chars().all(|c| c == spark_block(90)));
    }

    #[test]
    fn out_of_order_snapshots_sort_into_a_timeline() {
        let r = report(vec![
            snap(NOW - DAY, 91, 2),
            snap(NOW - 14 * DAY, 62, 9),
            snap(NOW - 7 * DAY, 75, 6),
        ]);
        assert_eq!(r.checkups[0].score_total, 62);
        assert_eq!(r.checkups[2].score_total, 91);
        assert_eq!(r.summary.expect("summary").score_change, 29);
    }

    #[test]
    fn category_trend_names_the_movers() {
        let first = with_categories(snap(NOW - 7 * DAY, 70, 5), 6.0, 10.0);
        let latest = with_categories(snap(NOW - DAY, 82, 3), 8.5, 2.0);
        let r = report(vec![first, latest]);
        assert!(r.category_trend_available);
        assert_eq!(r.categories.len(), 2);
        // Biggest improvement first: junk lost 8 fewer points.
        assert_eq!(r.categories[0].category, ScoreCategory::ReclaimableJunk);
        assert_eq!(r.categories[0].deducted_change, -8.0);
        assert_eq!(r.categories[1].deducted_change, 2.5);
        assert!(r
            .notes
            .iter()
            .any(|n| n.text.contains("Reclaimable junk improved most")));
        assert!(r
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Look && n.text.contains("Hygiene slipped most")));
    }

    #[test]
    fn old_snapshots_without_categories_name_the_gap() {
        let r = report(vec![snap(NOW - 7 * DAY, 70, 5), snap(NOW - DAY, 82, 3)]);
        assert!(!r.category_trend_available);
        assert!(r.categories.is_empty());
        assert!(r
            .notes
            .iter()
            .any(|n| n.text.contains("Category trends need")));
    }

    #[test]
    fn home_movers_compare_only_folders_tracked_at_both_ends() {
        let mut first = snap(NOW - 7 * DAY, 70, 5);
        first.home_subdir_bytes = vec![
            (".cache".into(), 200 * 1024 * 1024),
            ("old".into(), 500 * 1024 * 1024),
            ("steady".into(), 100 * 1024 * 1024),
        ];
        let mut latest = snap(NOW - DAY, 82, 3);
        latest.home_subdir_bytes = vec![
            (".cache".into(), 200 * 1024 * 1024 + 2 * 1024 * 1024 * 1024),
            ("new".into(), 900 * 1024 * 1024),
            ("steady".into(), 110 * 1024 * 1024),
        ];
        let r = report(vec![first, latest]);
        assert_eq!(r.home_movers.len(), 1);
        assert_eq!(r.home_movers[0].name, ".cache");
        assert_eq!(r.home_movers[0].change_bytes, 2 * 1024 * 1024 * 1024);
        // Entered and left folders claim no growth figure.
        assert_eq!(r.home_entered.len(), 1);
        assert_eq!(r.home_entered[0].name, "new");
        assert_eq!(r.home_left.len(), 1);
        assert_eq!(r.home_left[0].name, "old");
        assert!(r
            .notes
            .iter()
            .any(|n| n.level == NoteLevel::Look && n.text.contains(".cache grew")));
    }

    #[test]
    fn movers_cap_reports_hidden_count() {
        let mut first = snap(NOW - 7 * DAY, 70, 5);
        let mut latest = snap(NOW - DAY, 82, 3);
        for i in 0..5 {
            first.home_subdir_bytes.push((format!("d{i}"), 0));
            latest
                .home_subdir_bytes
                .push((format!("d{i}"), (200 + i as u64 * 10) * 1024 * 1024));
        }
        let r = collect_from(vec![first, latest], NOW, &HistoryOptions { top: 2 }, vec![]);
        assert_eq!(r.home_movers.len(), 2);
        assert_eq!(r.hidden_movers, 3);
        // Largest movement first.
        assert_eq!(r.home_movers[0].name, "d4");
    }

    #[test]
    fn services_and_ports_diff_against_the_first_checkup() {
        let mut first = snap(NOW - 7 * DAY, 70, 5);
        first.enabled_services = vec!["a.service".into(), "b.service".into()];
        first.listening_ports = vec![22];
        let mut latest = snap(NOW - DAY, 82, 3);
        latest.enabled_services = vec!["a.service".into(), "c.service".into()];
        latest.listening_ports = vec![22, 8080];
        let r = report(vec![first, latest]);
        assert_eq!(r.services_added, vec!["c.service"]);
        assert_eq!(r.services_removed, vec!["b.service"]);
        assert_eq!(r.ports_added, vec![8080]);
        assert!(r.ports_removed.is_empty());
        assert!(r
            .notes
            .iter()
            .any(|n| n.text.contains("new listening port")));
        assert!(r
            .notes
            .iter()
            .any(|n| n.text.contains("new enabled service")));
    }

    #[test]
    fn short_windows_are_called_short() {
        let r = report(vec![snap(NOW - 3600, 70, 5), snap(NOW, 75, 4)]);
        assert!(r.notes.iter().any(|n| n.text.contains("less than a day")));
        assert_eq!(r.summary.expect("summary").span_seconds, 3600);
    }

    #[test]
    fn average_and_range_are_exact() {
        let r = report(vec![
            snap(NOW - 3 * DAY, 60, 5),
            snap(NOW - 2 * DAY, 70, 4),
            snap(NOW - DAY, 80, 3),
        ]);
        let s = r.summary.expect("summary");
        assert_eq!(s.average_score, 70.0);
        assert_eq!(s.best_at_unix, NOW - DAY);
        assert_eq!(s.worst_at_unix, NOW - 3 * DAY);
        assert!(r.notes.iter().any(|n| n.text.contains("ranged from 60")));
    }

    #[test]
    fn names_are_sanitized_for_display() {
        let mut first = snap(NOW - 7 * DAY, 70, 5);
        first.home_subdir_bytes = vec![("bad\u{1b}name".into(), 0)];
        let mut latest = snap(NOW - DAY, 82, 3);
        latest.home_subdir_bytes = vec![("bad\u{1b}name".into(), 300 * 1024 * 1024)];
        let r = report(vec![first, latest]);
        assert_eq!(r.home_movers.len(), 1);
        assert!(!r.home_movers[0].name.contains('\u{1b}'));
    }
}
