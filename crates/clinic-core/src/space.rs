//! `clinic space`: where the disk space went, explained in plain
//! language.
//!
//! The checkup reports problems (a full disk, a cache hog) and offers
//! fixes. Space answers the question that comes before that: which
//! folders and files hold the bytes. It walks one folder tree without
//! following links, stays on one filesystem unless told otherwise,
//! counts hard links once, and groups what it finds into plain
//! categories (caches, trash, build output, downloads, media, the
//! rest) so the numbers come with an explanation. It changes nothing
//! and makes no network calls.
//!
//! Sizes are apparent sizes (the byte length of each file), the same
//! basis the checks use. A sparse file can occupy less on disk than
//! its length suggests; the filesystem totals in the report come from
//! `df` and are the authoritative disk figures.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::sys;
use crate::vitals::{Note, NoteLevel};

/// Entries examined before the scan stops and says so. Home folders
/// with a few hundred thousand files scan fully; the cap only bites
/// on very large trees, where a narrower scan gives exact numbers.
const MAX_ENTRIES: u64 = 1_000_000;

#[derive(Debug, Clone, Copy)]
pub struct SpaceOptions {
    /// How many breakdown entries and largest files to list.
    pub top: usize,
    /// Walk into other mounted filesystems inside the scanned area.
    pub cross_filesystems: bool,
}

impl Default for SpaceOptions {
    fn default() -> Self {
        SpaceOptions {
            top: 15,
            cross_filesystems: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EntryKind {
    Directory,
    File,
    Symlink,
    Other,
}

impl EntryKind {
    pub fn label(&self) -> &'static str {
        match self {
            EntryKind::Directory => "folder",
            EntryKind::File => "file",
            EntryKind::Symlink => "link",
            EntryKind::Other => "other",
        }
    }
}

/// Plain-language grouping for scanned bytes. Every counted byte
/// lands in exactly one category, so the category sizes add up to
/// the scanned total. Grouping is by folder name and file type; it
/// explains the numbers, it never offers a fix on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpaceCategory {
    Cache,
    Trash,
    DevArtifacts,
    Downloads,
    Media,
    Other,
}

impl SpaceCategory {
    pub fn label(&self) -> &'static str {
        match self {
            SpaceCategory::Cache => "Caches",
            SpaceCategory::Trash => "Trash",
            SpaceCategory::DevArtifacts => "Build output and dependencies",
            SpaceCategory::Downloads => "Downloads",
            SpaceCategory::Media => "Photos, video, and audio",
            SpaceCategory::Other => "Everything else",
        }
    }

    pub fn explanation(&self) -> &'static str {
        match self {
            SpaceCategory::Cache => {
                "Program caches. Programs rebuild these as needed, so this is usually the safest space to reclaim; clinic check offers the fixes with previews and undo."
            }
            SpaceCategory::Trash => {
                "Deleted files still held in the trash. Emptying the trash is permanent, so the clinic reports old trash instead of clearing it quietly."
            }
            SpaceCategory::DevArtifacts => {
                "Build output and downloaded dependencies (node_modules, Rust target folders, virtual environments). They can be rebuilt or reinstalled from the project files."
            }
            SpaceCategory::Downloads => {
                "Files in Downloads folders. Old installers, archives, and disk images often linger here after they were used."
            }
            SpaceCategory::Media => {
                "Photos, videos, and audio files by type. These are usually personal files; the clinic only shows their size."
            }
            SpaceCategory::Other => {
                "Everything that does not fit the groups above: program data, documents, and files the grouping does not recognize."
            }
        }
    }

    fn order(&self) -> usize {
        match self {
            SpaceCategory::Cache => 0,
            SpaceCategory::Trash => 1,
            SpaceCategory::DevArtifacts => 2,
            SpaceCategory::Downloads => 3,
            SpaceCategory::Media => 4,
            SpaceCategory::Other => 5,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesystemInfo {
    pub source: String,
    pub mount_point: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub use_percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakdownEntry {
    pub name: String,
    pub path: String,
    pub kind: EntryKind,
    pub bytes: u64,
    pub percent_of_scanned: f64,
    /// Files counted under this entry (1 for a file entry).
    pub files: u64,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFile {
    pub path: String,
    pub bytes: u64,
    pub percent_of_scanned: f64,
    pub modified_unix: Option<u64>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryTotal {
    pub category: SpaceCategory,
    pub bytes: u64,
    pub percent_of_scanned: f64,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceReport {
    /// JSON schema version for scripts and CI. Bumped only when a
    /// change breaks existing consumers; see docs/JSON.md.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub generated_at: String,
    /// The folder (or file) that was scanned, as an absolute path.
    pub root: String,
    /// One-line summary: "Room to spare", "Getting full",
    /// "Nearly full", "Worth a look", or "Nothing scanned".
    pub verdict: String,
    pub notes: Vec<Note>,
    pub filesystem: Option<FilesystemInfo>,
    /// Apparent bytes counted under the root.
    pub scanned_bytes: u64,
    pub files: u64,
    pub directories: u64,
    pub symlinks: u64,
    /// Entries that could not be read (permissions) and were left
    /// out, so the scanned total is a floor when this is above 0.
    pub unreadable: u64,
    /// Hard links whose bytes were already counted under another
    /// name, counted once to match the disk.
    pub duplicate_hardlinks: u64,
    /// Mounted filesystems inside the scanned area that were left
    /// out to stay on one disk.
    pub skipped_other_filesystems: u64,
    /// True when the scan stopped at the entry limit.
    pub truncated: bool,
    /// Top-level entries of the root, largest first.
    pub breakdown: Vec<BreakdownEntry>,
    /// Breakdown entries left out by the top limit.
    pub hidden_breakdown_entries: usize,
    /// Largest single files anywhere under the root.
    pub largest_files: Vec<LargeFile>,
    /// Category sizes, largest first. Only categories holding
    /// bytes appear, and they add up to the scanned total.
    pub categories: Vec<CategoryTotal>,
    /// Parts that could not be read on this system, with the reason.
    pub unavailable: Vec<String>,
}

fn default_schema_version() -> u32 {
    1
}

fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 / whole as f64 * 100.0
    }
}

/// Collect a space report for the real system.
pub fn collect_space(root: &Path, options: &SpaceOptions) -> SpaceReport {
    let filesystem = filesystem_for(root);
    collect_from(root, options, filesystem)
}

/// Collect a space report with filesystem totals supplied by the
/// caller. Tests pass fixture totals so the verdict math is
/// deterministic on any machine.
pub fn collect_from(
    root: &Path,
    options: &SpaceOptions,
    filesystem: Option<FilesystemInfo>,
) -> SpaceReport {
    let top = options.top.clamp(1, 100);
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut scan = Scan::new(&root, options.cross_filesystems);
    scan.run(&root);

    let scanned = scan.scanned_bytes;
    let mut breakdown: Vec<BreakdownEntry> = scan
        .slots
        .into_iter()
        .map(|slot| BreakdownEntry {
            percent_of_scanned: percent(slot.bytes, scanned),
            name: slot.name,
            path: slot.path.display().to_string(),
            kind: slot.kind,
            bytes: slot.bytes,
            files: slot.files,
            explanation: slot.explanation,
        })
        .collect();
    breakdown.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    let hidden_breakdown_entries = breakdown.len().saturating_sub(top);
    breakdown.truncate(top);

    let mut largest_files: Vec<LargeFile> = scan
        .largest
        .into_iter()
        .map(|f| LargeFile {
            percent_of_scanned: percent(f.bytes, scanned),
            path: f.path.display().to_string(),
            bytes: f.bytes,
            modified_unix: f.modified_unix,
            note: file_note(&f.path),
        })
        .collect();
    largest_files.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    largest_files.truncate(top);

    let mut categories: Vec<CategoryTotal> = scan
        .categories
        .into_iter()
        .filter(|(_, bytes)| *bytes > 0)
        .map(|(category, bytes)| CategoryTotal {
            category,
            bytes,
            percent_of_scanned: percent(bytes, scanned),
            explanation: category.explanation().to_string(),
        })
        .collect();
    categories.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| a.category.order().cmp(&b.category.order()))
    });

    let covers_mount = filesystem
        .as_ref()
        .map(|fs| fs.mount_point == root.display().to_string())
        .unwrap_or(false);
    let (verdict, notes) = assess(
        filesystem.as_ref(),
        covers_mount,
        scanned,
        &breakdown,
        &largest_files,
        &categories,
        scan.unreadable,
        scan.duplicate_hardlinks,
        scan.skipped_other_filesystems,
        scan.truncated,
    );

    let now = sys::now_unix();
    SpaceReport {
        schema_version: default_schema_version(),
        generated_at_unix: now,
        generated_at: sys::format_datetime_z(now),
        root: root.display().to_string(),
        verdict,
        notes,
        filesystem,
        scanned_bytes: scanned,
        files: scan.files,
        directories: scan.directories,
        symlinks: scan.symlinks,
        unreadable: scan.unreadable,
        duplicate_hardlinks: scan.duplicate_hardlinks,
        skipped_other_filesystems: scan.skipped_other_filesystems,
        truncated: scan.truncated,
        breakdown,
        hidden_breakdown_entries,
        largest_files,
        categories,
        unavailable: scan.unavailable,
    }
}

/// Turn the numbers into a plain-language read. Pure and
/// fixture-tested: the same inputs always produce the same words.
#[allow(clippy::too_many_arguments)]
pub fn assess(
    filesystem: Option<&FilesystemInfo>,
    covers_mount: bool,
    scanned_bytes: u64,
    breakdown: &[BreakdownEntry],
    largest_files: &[LargeFile],
    categories: &[CategoryTotal],
    unreadable: u64,
    duplicate_hardlinks: u64,
    skipped_other_filesystems: u64,
    truncated: bool,
) -> (String, Vec<Note>) {
    let mut notes: Vec<Note> = Vec::new();
    let gib = 1024 * 1024 * 1024u64;

    match filesystem {
        Some(fs) if fs.use_percent >= 90.0 => notes.push(Note {
            level: NoteLevel::Look,
            text: format!(
                "The filesystem holding the scanned folder is {:.0}% full ({} free of {}). Programs can fail in odd ways when a disk is this full. The lists below show where the space went, and `clinic check` offers safe fixes for the reclaimable parts.",
                fs.use_percent,
                sys::human_bytes(fs.available_bytes),
                sys::human_bytes(fs.total_bytes)
            ),
        }),
        Some(fs) if fs.use_percent >= 80.0 => notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "The filesystem holding the scanned folder is {:.0}% full ({} free of {}). Nothing is urgent yet, but this is the point where finding the big folders pays off.",
                fs.use_percent,
                sys::human_bytes(fs.available_bytes),
                sys::human_bytes(fs.total_bytes)
            ),
        }),
        Some(fs) => notes.push(Note {
            level: NoteLevel::Good,
            text: format!(
                "The filesystem holding the scanned folder has room: {} free of {} ({:.0}% used).",
                sys::human_bytes(fs.available_bytes),
                sys::human_bytes(fs.total_bytes),
                fs.use_percent
            ),
        }),
        None => notes.push(Note {
            level: NoteLevel::Watch,
            text: "Filesystem totals could not be read, so this report covers only the scanned folder. The folder numbers below are still exact for what was read.".to_string(),
        }),
    }

    // When the scan covered the whole filesystem and the disk
    // still reports far more used than the walk counted, part of
    // the space sits where no folder walk can see it. The best
    // known resident of that blind spot is a deleted file a
    // running program still holds open. Only a whole-filesystem
    // scan may say this: a scan of one folder always counts less
    // than the filesystem holds, and that gap means nothing.
    if let Some(fs) = filesystem {
        if covers_mount && !truncated && fs.used_bytes > scanned_bytes {
            let unaccounted = fs.used_bytes - scanned_bytes;
            if unaccounted >= gib && percent(unaccounted, fs.used_bytes) >= 10.0 {
                let unreadable_part = if unreadable > 0 {
                    format!(
                        " The {} unreadable entr{} counted below also sit{} outside the walk.",
                        unreadable,
                        if unreadable == 1 { "y" } else { "ies" },
                        if unreadable == 1 { "s" } else { "" }
                    )
                } else {
                    String::new()
                };
                notes.push(Note {
                    level: NoteLevel::Watch,
                    text: format!(
                        "About {} of the space this filesystem reports as used is not in the files counted here. A folder walk cannot see all of it: a file deleted while a program still has it open keeps its space until the program closes it or exits, and filesystem bookkeeping holds a little too.{} The two totals also measure differently (file lengths against disk blocks), so treat the gap as a signpost, not an exact figure. Run `clinic check`: its deleted-open finding names the programs holding deleted files and the exact restart command that frees their space.",
                        sys::human_bytes(unaccounted),
                        unreadable_part
                    ),
                });
            }
        }
    }

    // A scan of one file always shows that file at 100 percent;
    // concentration notes would only state the obvious.
    let single_file = breakdown.len() == 1 && breakdown[0].kind == EntryKind::File;
    if let Some(top_entry) = breakdown.first() {
        if !single_file && scanned_bytes > 0 && top_entry.percent_of_scanned >= 50.0 {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "One place holds most of the scanned space: {} with {} ({:.0}% of what was scanned). Start there; everything else is small next to it.",
                    top_entry.name,
                    sys::human_bytes(top_entry.bytes),
                    top_entry.percent_of_scanned
                ),
            });
        }
    }

    let category_bytes = |wanted: SpaceCategory| -> u64 {
        categories
            .iter()
            .find(|c| c.category == wanted)
            .map(|c| c.bytes)
            .unwrap_or(0)
    };
    let cache = category_bytes(SpaceCategory::Cache);
    let trash = category_bytes(SpaceCategory::Trash);
    let reclaimable = cache + trash;
    if reclaimable >= gib
        || (scanned_bytes > 0 && percent(reclaimable, scanned_bytes) >= 10.0 && reclaimable > 0)
    {
        let parts = match (cache > 0, trash > 0) {
            (true, true) => format!(
                "caches ({}) and trash ({})",
                sys::human_bytes(cache),
                sys::human_bytes(trash)
            ),
            (true, false) => format!("caches ({})", sys::human_bytes(cache)),
            _ => format!("trash ({})", sys::human_bytes(trash)),
        };
        notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "The safest space to reclaim is usually {}: {} in total. Run `clinic check` to see the exact fixes, each previewed first and undoable.",
                parts,
                sys::human_bytes(reclaimable)
            ),
        });
    }
    let dev = category_bytes(SpaceCategory::DevArtifacts);
    if dev >= gib {
        notes.push(Note {
            level: NoteLevel::Good,
            text: format!(
                "Build output and dependencies hold {}. They can be rebuilt or reinstalled from the project files, so they are candidates when space is tight; `clinic check` reports the idle ones.",
                sys::human_bytes(dev)
            ),
        });
    }

    if let Some(big) = largest_files.first() {
        if !single_file
            && big.bytes >= gib
            && scanned_bytes > 0
            && percent(big.bytes, scanned_bytes) >= 25.0
        {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "The single largest file is {} at {} ({:.0}% of the scan). One file rarely needs to be that big without a reason; its note below says what kind of file it is.",
                    big.path,
                    sys::human_bytes(big.bytes),
                    big.percent_of_scanned
                ),
            });
        }
    }

    if unreadable > 0 {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: format!(
                "{} entr{} could not be read (permissions), so the real total is at least the scanned figure. Re-run with sudo only if you need those counted.",
                unreadable,
                if unreadable == 1 { "y" } else { "ies" }
            ),
        });
    }
    if truncated {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: "The scan stopped at the entry limit, so totals are a floor, not the full picture. Scan a narrower folder for exact numbers.".to_string(),
        });
    }
    if skipped_other_filesystems > 0 {
        notes.push(Note {
            level: NoteLevel::Good,
            text: format!(
                "{} mounted filesystem{} inside the scanned area {} left out so the scan stays on one disk. Pass --cross-filesystems to include them.",
                skipped_other_filesystems,
                if skipped_other_filesystems == 1 { "" } else { "s" },
                if skipped_other_filesystems == 1 { "was" } else { "were" }
            ),
        });
    }
    if duplicate_hardlinks > 0 {
        notes.push(Note {
            level: NoteLevel::Good,
            text: format!(
                "{} hard link{} point{} at files already counted, so those bytes are counted once, the way the disk sees them.",
                duplicate_hardlinks,
                if duplicate_hardlinks == 1 { "" } else { "s" },
                if duplicate_hardlinks == 1 { "s" } else { "" }
            ),
        });
    }
    if scanned_bytes == 0 {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: "Nothing with size was found in the scanned area. The folder may be empty, or everything in it is a link to somewhere else (links are not followed).".to_string(),
        });
    }

    let fs_percent = filesystem.map(|f| f.use_percent).unwrap_or(0.0);
    let verdict = if scanned_bytes == 0 && filesystem.is_none() {
        "Nothing scanned"
    } else if notes.iter().any(|n| n.level == NoteLevel::Look) {
        if fs_percent >= 90.0 {
            "Nearly full"
        } else {
            "Worth a look"
        }
    } else if fs_percent >= 80.0 {
        "Getting full"
    } else if notes.iter().any(|n| n.level == NoteLevel::Watch) && scanned_bytes == 0 {
        "Nothing scanned"
    } else {
        "Room to spare"
    };
    (verdict.to_string(), notes)
}

// ---- the walk --------------------------------------------------------------

struct Slot {
    name: String,
    path: PathBuf,
    kind: EntryKind,
    bytes: u64,
    files: u64,
    explanation: String,
}

struct FileCandidate {
    path: PathBuf,
    bytes: u64,
    modified_unix: Option<u64>,
}

struct Scan {
    cross_filesystems: bool,
    root_dev: u64,
    scanned_bytes: u64,
    files: u64,
    directories: u64,
    symlinks: u64,
    unreadable: u64,
    duplicate_hardlinks: u64,
    skipped_other_filesystems: u64,
    truncated: bool,
    slots: Vec<Slot>,
    largest: Vec<FileCandidate>,
    categories: HashMap<SpaceCategory, u64>,
    unavailable: Vec<String>,
}

/// One hard-linked file counted by a worker, kept so the merge can
/// drop the bytes again when another top-level folder counted the
/// same inode first.
struct HardlinkRecord {
    key: (u64, u64),
    bytes: u64,
    path: PathBuf,
    category: SpaceCategory,
}

/// Everything one worker counted under one top-level entry.
struct SlotScan {
    slot: Slot,
    directories: u64,
    symlinks: u64,
    unreadable: u64,
    duplicate_hardlinks: u64,
    skipped_other_filesystems: u64,
    categories: HashMap<SpaceCategory, u64>,
    largest: Vec<FileCandidate>,
    hardlinks: Vec<HardlinkRecord>,
}

impl SlotScan {
    fn new(slot: Slot) -> SlotScan {
        SlotScan {
            slot,
            directories: 0,
            symlinks: 0,
            unreadable: 0,
            duplicate_hardlinks: 0,
            skipped_other_filesystems: 0,
            categories: HashMap::new(),
            largest: Vec::new(),
            hardlinks: Vec::new(),
        }
    }
}

/// Shared walk state: the entry budget is global, so the scan stops
/// at the same limit however the work was split across threads.
struct WalkBudget {
    entries_seen: std::sync::atomic::AtomicU64,
    truncated: std::sync::atomic::AtomicBool,
}

impl WalkBudget {
    fn new() -> WalkBudget {
        WalkBudget {
            entries_seen: std::sync::atomic::AtomicU64::new(0),
            truncated: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Count one entry. Returns false once the budget is spent.
    fn spend(&self) -> bool {
        use std::sync::atomic::Ordering;
        if self.truncated.load(Ordering::Relaxed) {
            return false;
        }
        let seen = self.entries_seen.fetch_add(1, Ordering::Relaxed) + 1;
        if seen > MAX_ENTRIES {
            self.truncated.store(true, Ordering::Relaxed);
            return false;
        }
        true
    }

    fn is_truncated(&self) -> bool {
        self.truncated.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl Scan {
    fn new(root: &Path, cross_filesystems: bool) -> Scan {
        let root_dev = std::fs::symlink_metadata(root)
            .map(|m| m.dev())
            .unwrap_or(0);
        Scan {
            cross_filesystems,
            root_dev,
            scanned_bytes: 0,
            files: 0,
            directories: 0,
            symlinks: 0,
            unreadable: 0,
            duplicate_hardlinks: 0,
            skipped_other_filesystems: 0,
            truncated: false,
            slots: Vec::new(),
            largest: Vec::new(),
            categories: HashMap::new(),
            unavailable: Vec::new(),
        }
    }

    fn run(&mut self, root: &Path) {
        let meta = match std::fs::symlink_metadata(root) {
            Ok(m) => m,
            Err(_) => {
                self.unavailable.push(format!(
                    "The path {} could not be read. Check that it exists and that you can read it.",
                    root.display()
                ));
                return;
            }
        };
        if meta.file_type().is_symlink() {
            self.symlinks += 1;
            self.slots.push(Slot {
                name: display_name(root),
                path: root.to_path_buf(),
                kind: EntryKind::Symlink,
                bytes: 0,
                files: 0,
                explanation: explain_entry(root, EntryKind::Symlink),
            });
            return;
        }
        if meta.is_file() {
            let budget = WalkBudget::new();
            let mut scan = SlotScan::new(Slot {
                name: display_name(root),
                path: root.to_path_buf(),
                kind: EntryKind::File,
                bytes: 0,
                files: 0,
                explanation: explain_entry(root, EntryKind::File),
            });
            let mut seen = HashSet::new();
            count_file(root, &meta, &mut scan, &mut seen);
            let _ = budget;
            self.merge(vec![scan]);
            return;
        }
        if !meta.is_dir() {
            self.slots.push(Slot {
                name: display_name(root),
                path: root.to_path_buf(),
                kind: EntryKind::Other,
                bytes: 0,
                files: 0,
                explanation: explain_entry(root, EntryKind::Other),
            });
            return;
        }

        self.directories += 1;
        let children = match read_children_sorted(root) {
            Some(c) => c,
            None => {
                self.unreadable += 1;
                self.unavailable.push(format!(
                    "The folder {} could not be listed. Check its permissions.",
                    root.display()
                ));
                return;
            }
        };

        // One work item per top-level entry, scanned in parallel
        // scoped threads the way the checks run. Results merge in
        // the sorted child order, so totals and hard-link handling
        // stay deterministic however the threads interleave.
        let mut work: Vec<(PathBuf, std::fs::Metadata)> = Vec::new();
        for child in children {
            match std::fs::symlink_metadata(&child) {
                Ok(meta) => work.push((child, meta)),
                Err(_) => self.unreadable += 1,
            }
        }
        let budget = WalkBudget::new();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 8)
            .min(work.len().max(1));
        let root_dev = self.root_dev;
        let cross = self.cross_filesystems;
        let mut results: Vec<(usize, SlotScan)> = Vec::new();
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..workers {
                let budget = &budget;
                let next = &next;
                let work = &work;
                handles.push(scope.spawn(move || {
                    let mut mine: Vec<(usize, SlotScan)> = Vec::new();
                    loop {
                        let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some((child, meta)) = work.get(index) else {
                            break;
                        };
                        let kind = kind_of(meta);
                        let mut scan = SlotScan::new(Slot {
                            name: display_name(child),
                            path: child.clone(),
                            kind,
                            bytes: 0,
                            files: 0,
                            explanation: explain_entry(child, kind),
                        });
                        let mut seen = HashSet::new();
                        visit(
                            child, meta, &mut scan, &mut seen, budget, root_dev, cross, true,
                        );
                        mine.push((index, scan));
                    }
                    mine
                }));
            }
            for handle in handles {
                if let Ok(mine) = handle.join() {
                    results.extend(mine);
                }
            }
        });
        self.truncated = budget.is_truncated();
        results.sort_by_key(|(index, _)| *index);
        self.merge(results.into_iter().map(|(_, scan)| scan).collect());
    }

    /// Fold per-slot results into the report totals. Hard links
    /// whose inode an earlier slot already counted lose their bytes
    /// here, so the total still counts each inode once.
    fn merge(&mut self, scans: Vec<SlotScan>) {
        let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
        let mut duplicate_paths: HashSet<PathBuf> = HashSet::new();
        for mut scan in scans {
            for record in &scan.hardlinks {
                if !seen_inodes.insert(record.key) {
                    self.duplicate_hardlinks += 1;
                    scan.slot.bytes = scan.slot.bytes.saturating_sub(record.bytes);
                    if let Some(total) = scan.categories.get_mut(&record.category) {
                        *total = total.saturating_sub(record.bytes);
                    }
                    duplicate_paths.insert(record.path.clone());
                }
            }
            self.files += scan.slot.files;
            self.scanned_bytes += scan.slot.bytes;
            self.directories += scan.directories;
            self.symlinks += scan.symlinks;
            self.unreadable += scan.unreadable;
            self.duplicate_hardlinks += scan.duplicate_hardlinks;
            self.skipped_other_filesystems += scan.skipped_other_filesystems;
            for (category, bytes) in scan.categories {
                *self.categories.entry(category).or_insert(0) += bytes;
            }
            self.largest.extend(
                scan.largest
                    .into_iter()
                    .filter(|f| !duplicate_paths.contains(&f.path)),
            );
            self.slots.push(scan.slot);
        }
    }
}

/// Count one entry into its top-level slot, descending into
/// folders. `top_level` marks the root's own children, whose
/// filesystem is always entered (the root itself may be a mount
/// point); deeper mounts are skipped unless crossing is allowed.
#[allow(clippy::too_many_arguments)]
fn visit(
    path: &Path,
    meta: &std::fs::Metadata,
    scan: &mut SlotScan,
    seen_inodes: &mut HashSet<(u64, u64)>,
    budget: &WalkBudget,
    root_dev: u64,
    cross_filesystems: bool,
    top_level: bool,
) {
    if !budget.spend() {
        return;
    }
    if meta.file_type().is_symlink() {
        scan.symlinks += 1;
        return;
    }
    if meta.is_file() {
        count_file(path, meta, scan, seen_inodes);
        return;
    }
    if !meta.is_dir() {
        return;
    }
    scan.directories += 1;
    if !top_level && !cross_filesystems && meta.dev() != root_dev {
        scan.skipped_other_filesystems += 1;
        return;
    }
    let children = match read_children_sorted(path) {
        Some(c) => c,
        None => {
            scan.unreadable += 1;
            return;
        }
    };
    for child in children {
        if budget.is_truncated() {
            return;
        }
        match std::fs::symlink_metadata(&child) {
            Ok(child_meta) => visit(
                &child,
                &child_meta,
                scan,
                seen_inodes,
                budget,
                root_dev,
                cross_filesystems,
                false,
            ),
            Err(_) => scan.unreadable += 1,
        }
    }
}

fn count_file(
    path: &Path,
    meta: &std::fs::Metadata,
    scan: &mut SlotScan,
    seen_inodes: &mut HashSet<(u64, u64)>,
) {
    scan.slot.files += 1;
    let mut bytes = meta.len();
    let category = classify(path);
    if meta.nlink() > 1 {
        let key = (meta.dev(), meta.ino());
        if seen_inodes.insert(key) {
            scan.hardlinks.push(HardlinkRecord {
                key,
                bytes,
                path: path.to_path_buf(),
                category,
            });
        } else {
            scan.duplicate_hardlinks += 1;
            bytes = 0;
        }
    }
    scan.slot.bytes += bytes;
    *scan.categories.entry(category).or_insert(0) += bytes;
    if bytes > 0 {
        let modified_unix = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        scan.largest.push(FileCandidate {
            path: path.to_path_buf(),
            bytes,
            modified_unix,
        });
    }
}

fn kind_of(meta: &std::fs::Metadata) -> EntryKind {
    if meta.file_type().is_symlink() {
        EntryKind::Symlink
    } else if meta.is_dir() {
        EntryKind::Directory
    } else if meta.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other
    }
}

fn read_children_sorted(dir: &Path) -> Option<Vec<PathBuf>> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    Some(paths)
}

fn display_name(path: &Path) -> String {
    path.file_name()
        .map(|n| sys::sanitize_display(&n.to_string_lossy()))
        .unwrap_or_else(|| path.display().to_string())
}

/// Group a file path into a plain-language category. The first
/// matching rule wins, so every byte lands in exactly one group.
pub fn classify(path: &Path) -> SpaceCategory {
    let comps: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();
    let has = |name: &str| comps.iter().any(|c| c == name);

    if comps.iter().any(|c| c.starts_with(".Trash")) || (has("Trash") && has(".local")) {
        return SpaceCategory::Trash;
    }
    if has(".cache")
        || has(".ccache")
        || has("_cacache")
        || (has("registry") && has(".cargo"))
        || (has("caches") && has(".gradle"))
    {
        return SpaceCategory::Cache;
    }
    if has("node_modules")
        || has("target")
        || has(".venv")
        || has("__pycache__")
        || has(".tox")
        || has(".pytest_cache")
        || has("Pods")
        || has("DerivedData")
        || has(".terraform")
    {
        return SpaceCategory::DevArtifacts;
    }
    if has("Downloads") {
        return SpaceCategory::Downloads;
    }
    if is_media(path) {
        return SpaceCategory::Media;
    }
    SpaceCategory::Other
}

fn is_media(path: &Path) -> bool {
    let ext = match path.extension().and_then(|e| e.to_str()) {
        Some(e) => e.to_lowercase(),
        None => return false,
    };
    matches!(
        ext.as_str(),
        "mp4"
            | "mkv"
            | "avi"
            | "mov"
            | "webm"
            | "m4v"
            | "wmv"
            | "mp3"
            | "flac"
            | "wav"
            | "ogg"
            | "m4a"
            | "aac"
            | "opus"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "webp"
            | "heic"
            | "tiff"
            | "raw"
            | "cr2"
            | "nef"
    )
}

/// Plain words for one breakdown entry.
pub fn explain_entry(path: &Path, kind: EntryKind) -> String {
    match kind {
        EntryKind::Symlink => {
            return "A link to somewhere else. Links are not followed, so the target is not counted here.".to_string();
        }
        EntryKind::File => return file_note(path),
        EntryKind::Other => {
            return "Not a regular file or folder (a device, socket, or similar). It holds no counted bytes.".to_string();
        }
        EntryKind::Directory => {}
    }
    let text = path.display().to_string();
    let system_note = match text.as_str() {
        "/var/lib/docker" => Some("Docker images, containers, and volumes. `clinic check` reports the reclaimable parts."),
        "/var/log" => Some("System logs. The journal check in `clinic check` keeps the biggest one in check."),
        "/var/cache" => Some("Package manager and program caches for the whole system."),
        "/usr" => Some("Installed programs and their data. Size here is the price of the software you installed."),
        "/opt" => Some("Extra programs installed outside the package manager."),
        "/etc" => Some("System settings. Small by nature; a huge /etc usually means one program is storing data there."),
        "/home" => Some("User home folders."),
        "/tmp" => Some("Temporary files. They usually clear on reboot."),
        "/boot" => Some("Kernels and boot files. `clinic check` reports old kernels that can go."),
        "/snap" => Some("Snap packages. `clinic check` reports old revisions that can go."),
        _ => None,
    };
    if let Some(note) = system_note {
        return note.to_string();
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let note = match name.as_str() {
        ".cache" => "Program caches. Programs rebuild these as needed; `clinic check` can clear the big ones safely.",
        "Downloads" => "Downloaded files. Old installers, archives, and disk images often linger here after they were used.",
        "Documents" => "Your documents. The clinic never suggests deleting personal files; this line only shows their size.",
        "Pictures" | "Photos" => "Your photos and images. Personal files; the clinic only shows their size.",
        "Videos" | "Movies" => "Your videos. Video files are large by nature and often dominate a home folder.",
        "Music" => "Your music library. Personal files; the clinic only shows their size.",
        "Desktop" => "Files kept on the desktop.",
        ".config" => "Settings for your programs. Usually small; a huge .config usually means one program is storing data there.",
        ".local" => "Local program data: the trash, flatpak apps, and per-user installs live here.",
        ".mozilla" => "Firefox profiles: history, cache, and site data.",
        ".cargo" => "Rust tooling and downloaded crates. The registry part is a cache and can be re-downloaded.",
        ".rustup" => "Rust toolchains. Old toolchains can be removed with rustup when they are no longer needed.",
        ".npm" => "The Node package cache. Packages can be re-downloaded.",
        ".steam" | "Steam" => "Steam games and their data. Games are large by nature; removing one is a choice, not a cleanup.",
        "snap" => "Snap package data for this user.",
        ".var" => "Flatpak app data. `clinic check` reports data left behind by removed apps.",
        ".docker" => "Docker settings for this user. Images and containers live in the system data folder, not here.",
        "node_modules" => "JavaScript dependencies for a project. They can be reinstalled from the package lock file.",
        "target" => "Build output, most often from Rust. It can be rebuilt from the source code.",
        ".venv" => "A Python virtual environment. It can be recreated from the project requirements.",
        ".ssh" => "SSH keys and settings. Size here is not a concern; permissions are, and `clinic check` watches those.",
        ".gnupg" => "GPG keys and settings. Small by nature, and never something to clean up by size.",
        "Trash" => "Deleted files waiting in the trash. Emptying it is permanent.",
        _ if name.starts_with(".Trash") => "Deleted files waiting in the trash on this drive. Emptying it is permanent.",
        _ => "A folder inside the scanned area.",
    };
    note.to_string()
}

/// Plain words for one large file, by type.
pub fn file_note(path: &Path) -> String {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase())
        .unwrap_or_default();
    let note = match ext.as_str() {
        "iso" | "img" | "dmg" => {
            "A disk image. These are large by nature; keep the ones you still install from."
        }
        "mp4" | "mkv" | "avi" | "mov" | "webm" | "m4v" | "wmv" => {
            "A video file. Videos are large by nature; this is a size fact, not a problem."
        }
        "mp3" | "flac" | "wav" | "ogg" | "m4a" | "aac" | "opus" => {
            "An audio file. Lossless formats (flac, wav) take far more room than compressed ones."
        }
        "zip" | "tar" | "gz" | "xz" | "zst" | "7z" | "rar" | "bz2" => {
            "An archive. Archives often linger after their contents were extracted or installed."
        }
        "deb" | "rpm" | "appimage" | "msi" | "exe" | "pkg" => {
            "An installer. Once the program is installed, the installer usually has no further job."
        }
        "log" => "A log file. Logs grow over time; a very large one means something is writing a lot.",
        "bak" | "backup" | "old" => {
            "Looks like a backup copy. Keep the ones you would actually restore from."
        }
        "vmdk" | "vdi" | "qcow2" | "vhd" | "vhdx" => {
            "A virtual machine disk. It holds a whole guest system, so its size is expected."
        }
        "db" | "sqlite" | "sqlite3" => {
            "A database file, most likely program data. Do not delete it by hand; the program that owns it decides what can go."
        }
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "heic" | "tiff" | "raw" | "cr2" | "nef" => {
            "An image file. Camera originals (raw, tiff) are large by nature."
        }
        _ => "A single large file.",
    };
    note.to_string()
}

// ---- filesystem totals ------------------------------------------------------

/// Filesystem totals for the filesystem holding `path`, from `df`.
/// None when df cannot answer (missing tool, odd output).
pub fn filesystem_for(path: &Path) -> Option<FilesystemInfo> {
    let out = sys::run_capture("df", &["-P", "-B1", &path.display().to_string()])?;
    if !out.success {
        return None;
    }
    parse_df(&out.stdout)
}

pub fn parse_df(stdout: &str) -> Option<FilesystemInfo> {
    let line = stdout.lines().nth(1)?;
    // Filesystem, blocks, used, available, percent, mount. The
    // mount point may contain spaces, so take five whitespace
    // separated fields and keep the rest of the line as the mount.
    let mut fields: Vec<&str> = Vec::new();
    let mut rest = line;
    while fields.len() < 5 {
        rest = rest.trim_start();
        if rest.is_empty() {
            return None;
        }
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        fields.push(&rest[..end]);
        rest = &rest[end..];
    }
    let source = fields[0].to_string();
    let total_bytes: u64 = fields[1].parse().ok()?;
    let used_bytes: u64 = fields[2].parse().ok()?;
    let available_bytes: u64 = fields[3].parse().ok()?;
    let use_percent: f64 = fields[4]
        .trim_end_matches('%')
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())?;
    let mount_point = rest.trim().to_string();
    Some(FilesystemInfo {
        source: sys::sanitize_display(&source),
        mount_point: sys::sanitize_display(&mount_point),
        total_bytes,
        used_bytes,
        available_bytes,
        use_percent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fs(percent: f64) -> FilesystemInfo {
        FilesystemInfo {
            source: "/dev/test".into(),
            mount_point: "/".into(),
            total_bytes: 100_000_000_000,
            used_bytes: (percent * 1_000_000_000.0) as u64,
            available_bytes: 100_000_000_000 - (percent * 1_000_000_000.0) as u64,
            use_percent: percent,
        }
    }

    fn write_file(path: &Path, bytes: usize) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, vec![7u8; bytes]).unwrap();
    }

    #[test]
    fn scan_counts_breakdown_categories_and_largest() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(&root.join(".cache/app/blob.bin"), 3000);
        write_file(&root.join("Downloads/movie.mp4"), 2000);
        write_file(&root.join("project/node_modules/pkg/index.js"), 1000);
        write_file(&root.join("notes.txt"), 500);
        write_file(&root.join(".local/share/Trash/files/old.bin"), 400);

        let report = collect_from(root, &SpaceOptions::default(), Some(fs(50.0)));
        assert_eq!(report.scanned_bytes, 6900);
        assert_eq!(report.files, 5);
        assert_eq!(report.verdict, "Room to spare");

        let names: Vec<&str> = report.breakdown.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            [".cache", "Downloads", "project", "notes.txt", ".local"]
        );
        let cache_entry = &report.breakdown[0];
        assert_eq!(cache_entry.bytes, 3000);
        assert_eq!(cache_entry.files, 1);
        assert!(cache_entry.explanation.contains("rebuild"));
        let notes_entry = report
            .breakdown
            .iter()
            .find(|e| e.name == "notes.txt")
            .unwrap();
        assert_eq!(notes_entry.kind, EntryKind::File);

        // Categories add up to the scanned total, one byte one home.
        let category_sum: u64 = report.categories.iter().map(|c| c.bytes).sum();
        assert_eq!(category_sum, report.scanned_bytes);
        let cat = |wanted: SpaceCategory| {
            report
                .categories
                .iter()
                .find(|c| c.category == wanted)
                .map(|c| c.bytes)
                .unwrap_or(0)
        };
        assert_eq!(cat(SpaceCategory::Cache), 3000);
        assert_eq!(cat(SpaceCategory::Downloads), 2000);
        assert_eq!(cat(SpaceCategory::DevArtifacts), 1000);
        assert_eq!(cat(SpaceCategory::Trash), 400);
        assert_eq!(cat(SpaceCategory::Other), 500);

        let largest = &report.largest_files[0];
        assert!(largest.path.ends_with("blob.bin"));
        assert_eq!(largest.bytes, 3000);
        assert!(largest.modified_unix.is_some());
        let movie = report
            .largest_files
            .iter()
            .find(|f| f.path.ends_with("movie.mp4"))
            .unwrap();
        assert!(movie.note.contains("video"));
    }

    #[test]
    fn symlinks_are_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(&root.join("real/big.bin"), 2000);
        std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
        std::os::unix::fs::symlink(root.join("real/big.bin"), root.join("file-link")).unwrap();

        let report = collect_from(root, &SpaceOptions::default(), Some(fs(50.0)));
        assert_eq!(report.scanned_bytes, 2000);
        assert_eq!(report.symlinks, 2);
        assert_eq!(report.files, 1);
        let link = report.breakdown.iter().find(|e| e.name == "link").unwrap();
        assert_eq!(link.kind, EntryKind::Symlink);
        assert_eq!(link.bytes, 0);
        assert!(link.explanation.contains("not followed"));
    }

    #[test]
    fn hard_links_count_once() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(&root.join("a/original.bin"), 1500);
        std::fs::create_dir_all(root.join("b")).unwrap();
        std::fs::hard_link(root.join("a/original.bin"), root.join("b/copy.bin")).unwrap();

        let report = collect_from(root, &SpaceOptions::default(), Some(fs(50.0)));
        assert_eq!(report.scanned_bytes, 1500);
        assert_eq!(report.files, 2);
        assert_eq!(report.duplicate_hardlinks, 1);
        assert!(report.notes.iter().any(|n| n.text.contains("counted once")));
    }

    #[test]
    fn hard_links_across_top_level_folders_count_once() {
        // The two names sit under different top-level folders, so
        // different workers count them; the merge must still count
        // the inode once.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(&root.join("aaa/original.bin"), 1500);
        std::fs::create_dir_all(root.join("zzz")).unwrap();
        std::fs::hard_link(root.join("aaa/original.bin"), root.join("zzz/copy.bin")).unwrap();

        let report = collect_from(root, &SpaceOptions::default(), Some(fs(50.0)));
        assert_eq!(report.scanned_bytes, 1500);
        assert_eq!(report.files, 2);
        assert_eq!(report.duplicate_hardlinks, 1);
        let category_sum: u64 = report.categories.iter().map(|c| c.bytes).sum();
        assert_eq!(category_sum, report.scanned_bytes);
        assert_eq!(report.largest_files.len(), 1);
        let zzz = report.breakdown.iter().find(|e| e.name == "zzz").unwrap();
        assert_eq!(zzz.bytes, 0);
    }

    #[test]
    fn top_limit_hides_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for i in 0..5 {
            write_file(&root.join(format!("dir{}/f.bin", i)), 100 * (i + 1));
        }
        let report = collect_from(
            root,
            &SpaceOptions {
                top: 2,
                cross_filesystems: false,
            },
            Some(fs(50.0)),
        );
        assert_eq!(report.breakdown.len(), 2);
        assert_eq!(report.hidden_breakdown_entries, 3);
        assert_eq!(report.breakdown[0].name, "dir4");
        assert_eq!(report.largest_files.len(), 2);
    }

    #[test]
    fn scanning_a_file_reports_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("disk.iso");
        write_file(&file, 4096);
        let report = collect_from(&file, &SpaceOptions::default(), Some(fs(50.0)));
        assert_eq!(report.scanned_bytes, 4096);
        assert_eq!(report.breakdown.len(), 1);
        assert_eq!(report.breakdown[0].kind, EntryKind::File);
        assert!(report.breakdown[0].explanation.contains("disk image"));
        assert_eq!(report.largest_files.len(), 1);
        assert!(
            !report
                .notes
                .iter()
                .any(|n| n.text.contains("One place holds")),
            "a single-file scan needs no concentration note"
        );
    }

    #[test]
    fn missing_root_is_graceful() {
        let dir = tempfile::tempdir().unwrap();
        let report = collect_from(&dir.path().join("nope"), &SpaceOptions::default(), None);
        assert_eq!(report.scanned_bytes, 0);
        assert_eq!(report.verdict, "Nothing scanned");
        assert!(!report.unavailable.is_empty());
    }

    #[test]
    fn empty_folder_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let report = collect_from(dir.path(), &SpaceOptions::default(), Some(fs(40.0)));
        assert_eq!(report.scanned_bytes, 0);
        assert!(report.breakdown.is_empty());
        assert!(report
            .notes
            .iter()
            .any(|n| n.text.contains("Nothing with size")));
    }

    #[test]
    fn nearly_full_filesystem_says_look() {
        let dir = tempfile::tempdir().unwrap();
        write_file(&dir.path().join("f.bin"), 100);
        let report = collect_from(dir.path(), &SpaceOptions::default(), Some(fs(96.0)));
        assert_eq!(report.verdict, "Nearly full");
        assert!(report.notes.iter().any(|n| n.level == NoteLevel::Look));
    }

    #[test]
    fn reclaimable_note_names_caches_and_trash() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let gib = 1024 * 1024 * 1024usize;
        // Sparse files keep the test light while the sizes are real.
        for rel in [".cache/big.bin", ".local/share/Trash/files/old.bin"] {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let file = std::fs::File::create(&path).unwrap();
            file.set_len(gib as u64).unwrap();
        }
        let report = collect_from(root, &SpaceOptions::default(), Some(fs(85.0)));
        assert_eq!(report.verdict, "Getting full");
        let note = report
            .notes
            .iter()
            .find(|n| n.text.contains("safest space"))
            .expect("reclaimable note");
        assert!(note.text.contains("caches"));
        assert!(note.text.contains("trash"));
        assert!(note.text.contains("clinic check"));
    }

    #[test]
    fn classify_groups_by_name_and_type() {
        assert_eq!(
            classify(Path::new("/home/u/.cache/mozilla/x")),
            SpaceCategory::Cache
        );
        assert_eq!(
            classify(Path::new("/home/u/.cargo/registry/cache/x.crate")),
            SpaceCategory::Cache
        );
        assert_eq!(
            classify(Path::new("/home/u/.local/share/Trash/files/x")),
            SpaceCategory::Trash
        );
        assert_eq!(
            classify(Path::new("/mnt/d/.Trash-1000/files/x")),
            SpaceCategory::Trash
        );
        assert_eq!(
            classify(Path::new("/home/u/proj/node_modules/a/b.js")),
            SpaceCategory::DevArtifacts
        );
        assert_eq!(
            classify(Path::new("/home/u/proj/target/debug/app")),
            SpaceCategory::DevArtifacts
        );
        assert_eq!(
            classify(Path::new("/home/u/Downloads/setup.iso")),
            SpaceCategory::Downloads
        );
        assert_eq!(
            classify(Path::new("/home/u/Videos/clip.MKV")),
            SpaceCategory::Media
        );
        assert_eq!(
            classify(Path::new("/home/u/Documents/report.pdf")),
            SpaceCategory::Other
        );
        // A Downloads video counts as Downloads: first rule wins.
        assert_eq!(
            classify(Path::new("/home/u/Downloads/clip.mp4")),
            SpaceCategory::Downloads
        );
    }

    #[test]
    fn explanations_cover_known_places() {
        assert!(
            explain_entry(Path::new("/home/u/.cache"), EntryKind::Directory).contains("caches")
        );
        assert!(
            explain_entry(Path::new("/home/u/.ssh"), EntryKind::Directory).contains("permissions")
        );
        assert!(explain_entry(Path::new("/var/log"), EntryKind::Directory).contains("logs"));
        assert!(
            explain_entry(Path::new("/home/u/random"), EntryKind::Directory)
                .contains("folder inside")
        );
        assert!(file_note(Path::new("/x/setup.deb")).contains("installer"));
        assert!(file_note(Path::new("/x/data.sqlite")).contains("database"));
        assert!(file_note(Path::new("/x/vm.qcow2")).contains("virtual machine"));
    }

    #[test]
    fn whole_filesystem_gap_points_at_deleted_open_space() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(&root.join("f.bin"), 100);
        // The fixture filesystem mounts at the scanned root and
        // reports 50 GB used, so almost all of it sits outside
        // the walk: the deleted-open signpost must appear.
        let mut info = fs(50.0);
        info.mount_point = std::fs::canonicalize(root).unwrap().display().to_string();
        let report = collect_from(root, &SpaceOptions::default(), Some(info));
        let note = report
            .notes
            .iter()
            .find(|n| n.text.contains("deleted-open"))
            .expect("unaccounted-space note");
        assert!(note.text.contains("clinic check"));
        assert!(note.text.contains("signpost"));
        assert_eq!(note.level, NoteLevel::Watch);
    }

    #[test]
    fn folder_scan_gap_stays_quiet() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(&root.join("f.bin"), 100);
        // Same wide gap, but the mount point is not the scanned
        // root: a folder scan always counts less than the
        // filesystem holds, and that alone means nothing.
        let report = collect_from(root, &SpaceOptions::default(), Some(fs(50.0)));
        assert!(
            !report.notes.iter().any(|n| n.text.contains("deleted-open")),
            "a subfolder scan must not claim missing space"
        );
    }

    #[test]
    fn narrow_whole_filesystem_gap_stays_quiet() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(&root.join("f.bin"), 100);
        let mut info = fs(50.0);
        info.mount_point = std::fs::canonicalize(root).unwrap().display().to_string();
        // Used barely above the scanned bytes: under both the
        // 1 GiB floor and the 10 percent share.
        info.used_bytes = 100 + 500 * 1024 * 1024;
        let report = collect_from(root, &SpaceOptions::default(), Some(info));
        assert!(
            !report.notes.iter().any(|n| n.text.contains("deleted-open")),
            "a narrow gap is bookkeeping noise, not a signpost"
        );
    }

    #[test]
    fn df_parses_with_spaced_mount() {
        let text = "Filesystem     1B-blocks        Used   Available Use% Mounted on\n/dev/sda1      100000000    40000000    60000000  40% /media/My Drive\n";
        let info = parse_df(text).unwrap();
        assert_eq!(info.source, "/dev/sda1");
        assert_eq!(info.total_bytes, 100000000);
        assert_eq!(info.available_bytes, 60000000);
        assert_eq!(info.use_percent, 40.0);
        assert_eq!(info.mount_point, "/media/My Drive");
        assert!(parse_df("garbage").is_none());
        assert!(parse_df(
            "Filesystem 1B-blocks Used Available Use% Mounted on\n/dev/sda1 x y z w% /\n"
        )
        .is_none());
    }

    #[test]
    fn category_spellings_and_labels() {
        let spell = |c: SpaceCategory| {
            serde_json::to_value(c)
                .unwrap()
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(
            [
                SpaceCategory::Cache,
                SpaceCategory::Trash,
                SpaceCategory::DevArtifacts,
                SpaceCategory::Downloads,
                SpaceCategory::Media,
                SpaceCategory::Other,
            ]
            .iter()
            .map(|c| spell(*c))
            .collect::<Vec<_>>(),
            [
                "cache",
                "trash",
                "dev-artifacts",
                "downloads",
                "media",
                "other"
            ]
        );
        assert_eq!(EntryKind::Directory.label(), "folder");
    }
}
