//! Kernel modules requested at boot: do they exist
//! for the running kernel?
//!
//! The modules-load configuration (the `*.conf` files
//! in the modules-load.d folders, plus /etc/modules
//! on the families that read it) lists kernel modules
//! to load at boot: a driver a guide told the owner to
//! force, a filesystem, a virtualization or sensor
//! module. Each line is a request the boot loader
//! hands to the module loader. When a line names a
//! module this kernel does not have (a typo, a guide
//! written for another distro, a driver renamed or
//! dropped in a newer kernel, an out-of-tree build
//! that never landed for this kernel), the request
//! fails at every boot and nothing the owner sees
//! says so: the machine boots, the file looks right,
//! and the device or feature the module was for is
//! simply not there. A file in a modules-load.d
//! folder whose name does not end in `.conf` is never
//! read at all, so its requests never even fail.
//!
//! The judge here is the running kernel's own module
//! index, read the way the module loader reads it,
//! and only proven states score:
//!
//! - The modules-load.d folders are read in
//!   precedence order; a file with the same name in
//!   an earlier folder masks the later ones, and a
//!   link to /dev/null is a deliberate mask that
//!   stays quiet. Files are deduplicated by their
//!   real path, so /etc/modules-load.d/modules.conf
//!   linking to /etc/modules is judged once, and the
//!   merged /usr/lib and /lib folders do not double
//!   count. /etc/modules itself is judged beside
//!   them, once.
//! - A non-`.conf` file in a modules-load.d folder
//!   is a fault only when every line in it is a
//!   single module name, the shape of a request
//!   list, and its name is not a README or a backup
//!   name, because only then is it proven that
//!   requests were written where the loader never
//!   looks. A prose note is not proof: any word
//!   could be a module name.
//! - A requested name exists when the running
//!   kernel's index proves it: a loadable module in
//!   modules.dep, a built-in module in
//!   modules.builtin, an alias in modules.alias
//!   resolving to a module that exists (an alias
//!   switched off resolves quietly, because loading
//!   nothing is what it asks for), a module already
//!   loaded, or a module the kernel lists under
//!   /sys/module. Dashes and underscores are the
//!   same name, as the module loader treats them.
//!   Arguments after the name are never carried.
//!   Names outside the plain module-name set count
//!   as unjudgeable, never as faults. Blacklist and
//!   options lines in modprobe.d are not judged: a
//!   blacklist only stops automatic loading, an
//!   explicit request still loads, and both are
//!   routinely written for modules a machine may
//!   not have.
//! - A name is proven missing only when the index
//!   is complete: modules.dep, modules.builtin, and
//!   modules.alias all readable. With a piece of
//!   the index missing, an unresolved name counts
//!   as unjudgeable instead of a fault, because the
//!   missing piece could be the one that resolves
//!   it. States the evidence cannot prove read as
//!   unknown with the reason named: a container
//!   (the host owns the kernel), the running kernel
//!   release unreadable, no module folder or no
//!   module index for the running kernel while
//!   requests exist (the kernel-modules check owns
//!   that fault), or a config file that could not
//!   be read. No requests written at all is
//!   healthy: nothing requested, nothing broken.
//!   Unknown never claims clean.
//!
//! The modules-load check scores this summary;
//! `clinic boot` carries the same summary beside
//! the boot timing, because boot is when these
//! modules are loaded, so the tool and the checkup
//! never disagree.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::firewall::in_container;
use crate::sys;

/// Detail text of the default summary, used when no
/// collection ran (fixture reports in tests). The boot
/// report treats this exact text as "not collected".
pub const NOT_COLLECTED: &str = "Boot module requests were not collected for this report.";

/// Most faults listed in the summary; the rest are
/// counted in `hidden_faults`.
const MAX_FAULTS: usize = 10;

/// Config entries examined at most across every
/// folder. A real machine has a few dozen; a longer
/// list counts the rest as unjudgeable rather than
/// scanning without bound.
const MAX_ENTRIES: usize = 512;

/// Config files read at most this far. A longer file
/// counts as unreadable instead of being judged on a
/// truncated read, because a fault could sit past
/// the cut.
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// Module index files read at most this far. A large
/// kernel's modules.dep runs to a few megabytes; a
/// longer index counts as incomplete instead of
/// being judged on a truncated read.
const MAX_INDEX_BYTES: u64 = 64 * 1024 * 1024;

/// The modules-load.d folders in precedence order,
/// relative to the root: a file in an earlier folder
/// masks a file with the same name in a later one.
const MODULES_LOAD_D_DIRS: &[&str] = &[
    "etc/modules-load.d",
    "run/modules-load.d",
    "usr/local/lib/modules-load.d",
    "usr/lib/modules-load.d",
    "lib/modules-load.d",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModulesLoadState {
    /// Every judged request names a module the
    /// running kernel has, or no requests are
    /// written at all.
    Healthy,
    /// A written request or file never loads.
    Broken,
    /// The boot module requests could not be
    /// judged.
    #[default]
    Unknown,
}

impl ModulesLoadState {
    pub fn label(&self) -> &'static str {
        match self {
            ModulesLoadState::Healthy => "healthy",
            ModulesLoadState::Broken => "broken",
            ModulesLoadState::Unknown => "could not be verified",
        }
    }
}

/// What kind of fault one entry names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModulesLoadFaultKind {
    /// The line names a module the running kernel
    /// does not have.
    UnknownModule,
    /// The file sits in a modules-load.d folder but
    /// its name does not end in `.conf`, so the
    /// loader never reads it.
    IgnoredFile,
}

/// One proven fault in the modules-load
/// configuration. Arguments written after the module
/// name are never carried: the file, line, and name
/// are enough to find it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModulesLoadFault {
    pub kind: ModulesLoadFaultKind,
    /// The config file the fault is in.
    pub file: String,
    /// The line the fault is on. For an ignored
    /// file, the first request line in it.
    pub line: Option<u64>,
    /// The module the fault is about.
    pub subject: Option<String>,
    /// The fault in plain words.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModulesLoadSummary {
    pub state: ModulesLoadState,
    /// Proven faults, in file and line order, at
    /// most 10.
    pub faults: Vec<ModulesLoadFault>,
    /// Faults beyond the cap.
    pub hidden_faults: usize,
    /// Module requests judged against the running
    /// kernel's index: the module exists or is
    /// proven missing.
    pub modules_checked: usize,
    /// Config files read and judged.
    pub files_checked: usize,
    /// Requests and entries that could not be
    /// judged either way (names outside the plain
    /// set, unresolved names under an incomplete
    /// index, entries past the scan bound). Counted,
    /// never faulted.
    pub unjudgeable: usize,
    /// The running kernel release the requests were
    /// judged against. Null when it could not be
    /// read or no collection ran.
    pub kernel_release: Option<String>,
    pub detail: String,
}

impl Default for ModulesLoadSummary {
    fn default() -> Self {
        ModulesLoadSummary {
            state: ModulesLoadState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            modules_checked: 0,
            files_checked: 0,
            unjudgeable: 0,
            kernel_release: None,
            detail: NOT_COLLECTED.to_string(),
        }
    }
}

impl ModulesLoadSummary {
    /// Total proven faults, listed plus hidden.
    pub fn fault_count(&self) -> usize {
        self.faults.len() + self.hidden_faults
    }

    fn unknown(detail: String, kernel_release: Option<String>) -> Self {
        ModulesLoadSummary {
            detail,
            kernel_release,
            ..ModulesLoadSummary::default()
        }
    }
}

/// Collect the modules-load summary for the real
/// system.
pub fn collect_modules_load() -> ModulesLoadSummary {
    let running = sys::read_capped(Path::new("/proc/sys/kernel/osrelease"), 256)
        .map(|text| text.trim().to_string())
        .unwrap_or_default();
    evaluate(Path::new("/"), in_container(), &running)
}

/// One config file the loader would read, as
/// discovery found it.
struct Candidate {
    /// Path under the root, for reading.
    path: PathBuf,
    /// Display path, root-relative with a leading
    /// slash, sanitized.
    display: String,
}

/// One module request from a config file.
struct Request {
    file: String,
    line: u64,
    name: String,
}

/// The running kernel's module index, as far as it
/// could be read.
struct Index {
    /// Normalized names proven present: loadable
    /// and built-in modules, plus loaded ones.
    present: HashSet<String>,
    /// Alias patterns with their normalized target
    /// names, in file order.
    aliases: Vec<(String, String)>,
    /// True when modules.dep, modules.builtin, and
    /// modules.alias were all readable, so an
    /// unresolved name is proven missing.
    complete: bool,
    /// True when a module folder for the running
    /// kernel exists at all.
    folder_found: bool,
    /// True when at least modules.dep or
    /// modules.builtin could be read, so names can
    /// be judged at all.
    readable: bool,
}

/// Classify the modules-load configuration under
/// `root` against the running kernel `release`.
/// Pure over the filesystem under that root, so
/// tests drive it with fixture folders. `container`
/// says the host owns the kernel.
pub fn evaluate(root: &Path, container: bool, release: &str) -> ModulesLoadSummary {
    let release = release.trim();
    let release_display = if release.is_empty() {
        None
    } else {
        Some(clean(release))
    };
    if container {
        return ModulesLoadSummary::unknown(
            "running in a container; the host owns the kernel and its modules, so the boot module requests are not judged.".to_string(),
            release_display,
        );
    }

    let mut faults: Vec<ModulesLoadFault> = Vec::new();
    let mut unreadable: Vec<String> = Vec::new();
    let mut unjudgeable = 0usize;
    let mut entries_seen = 0usize;
    let mut truncated = false;

    // Discovery: the modules-load.d folders in
    // precedence order, then /etc/modules. Same-name
    // files in later folders are masked; /dev/null
    // links mask on purpose; the same real file
    // reached twice is judged once.
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut seen_names: HashSet<std::ffi::OsString> = HashSet::new();
    let mut seen_real: HashSet<PathBuf> = HashSet::new();

    for dir_rel in MODULES_LOAD_D_DIRS {
        let dir = root.join(dir_rel);
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                unreadable.push(format!("/{} could not be read", dir_rel));
                continue;
            }
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if entries_seen >= MAX_ENTRIES {
                truncated = true;
                break;
            }
            entries_seen += 1;
            let Some(name) = path.file_name().map(|n| n.to_os_string()) else {
                continue;
            };
            if !seen_names.insert(name.clone()) {
                // Masked by the same name in an earlier
                // folder; the loader never reads it.
                continue;
            }
            let name_text = name.to_string_lossy().into_owned();
            let display = format!("/{}/{}", dir_rel, clean(&name_text));
            if is_dev_null_mask(root, &path) {
                // A deliberate mask: this name is
                // blocked on purpose, and it masks the
                // same name in later folders.
                continue;
            }
            let is_conf = name_text.ends_with(".conf");
            match std::fs::metadata(&path) {
                Ok(meta) if meta.is_file() => {}
                Ok(meta) if meta.is_dir() => {
                    if is_conf {
                        // A folder where the loader
                        // expects a file: it cannot be
                        // read as configuration.
                        unreadable.push(format!("{} could not be read", display));
                    }
                    continue;
                }
                Ok(_) => continue,
                Err(_) => {
                    // A dangling link or an entry that
                    // cannot be examined. Only a .conf
                    // name proves the loader would try
                    // to read it.
                    if is_conf {
                        unjudgeable += 1;
                    }
                    continue;
                }
            }
            if is_conf {
                push_candidate(&mut candidates, &mut seen_real, path, display);
            } else if !is_quiet_name(&name_text) {
                // Not read by the loader. It is a fault
                // only when it provably holds requests.
                if let Some((line, module)) = first_request(&path) {
                    faults.push(ModulesLoadFault {
                        kind: ModulesLoadFaultKind::IgnoredFile,
                        file: display.clone(),
                        line: Some(line),
                        subject: Some(clean(&module)),
                        detail: format!(
                            "this file sits in /{} but its name does not end in .conf, so the loader never reads it and the modules it requests, starting with {}, are never loaded at boot.",
                            dir_rel,
                            clean(&module)
                        ),
                    });
                }
            }
        }
        if truncated {
            break;
        }
    }

    // /etc/modules, judged once even when a
    // modules-load.d link already reached the same
    // file.
    let etc_modules = root.join("etc/modules");
    if std::fs::symlink_metadata(&etc_modules).is_ok() && !is_dev_null_mask(root, &etc_modules) {
        match std::fs::metadata(&etc_modules) {
            Ok(meta) if meta.is_file() => {
                push_candidate(
                    &mut candidates,
                    &mut seen_real,
                    etc_modules,
                    "/etc/modules".to_string(),
                );
            }
            Ok(meta) if meta.is_dir() => {
                unreadable.push("/etc/modules could not be read".to_string());
            }
            Ok(_) => {}
            Err(_) => {
                unjudgeable += 1;
            }
        }
    }

    if truncated {
        unjudgeable += 1;
    }

    // Read every candidate file's requests.
    let mut requests: Vec<Request> = Vec::new();
    let mut files_checked = 0usize;
    for candidate in &candidates {
        let text = match read_config(&candidate.path) {
            Some(text) => text,
            None => {
                unreadable.push(format!("{} could not be read", candidate.display));
                continue;
            }
        };
        files_checked += 1;
        for (index, raw) in text.lines().enumerate() {
            let Some(name) = parse_line(raw) else {
                continue;
            };
            requests.push(Request {
                file: candidate.display.clone(),
                line: index as u64 + 1,
                name,
            });
        }
    }

    // Judge the requests against the running
    // kernel's index. Without requests there is
    // nothing to judge, so a missing index alone
    // never faults.
    let mut modules_checked = 0usize;
    let mut index_gap: Option<String> = None;
    if !requests.is_empty() {
        if release.is_empty() || !release_judgeable(release) {
            index_gap = Some(
                "the running kernel release could not be read, so the boot module requests are not judged."
                    .to_string(),
            );
        } else {
            let index = load_index(root, release);
            if !index.folder_found {
                index_gap = Some(format!(
                    "there is no module folder for the running kernel {}, so the boot module requests are not judged.",
                    clean(release)
                ));
            } else if !index.readable {
                index_gap = Some(format!(
                    "the running kernel {} has no readable module index, so the boot module requests are not judged.",
                    clean(release)
                ));
            } else {
                for request in &requests {
                    if !name_judgeable(&request.name) {
                        unjudgeable += 1;
                        continue;
                    }
                    if module_exists(root, &index, &request.name) {
                        modules_checked += 1;
                    } else if index.complete {
                        modules_checked += 1;
                        faults.push(ModulesLoadFault {
                            kind: ModulesLoadFaultKind::UnknownModule,
                            file: request.file.clone(),
                            line: Some(request.line),
                            subject: Some(clean(&request.name)),
                            detail: format!(
                                "requests the kernel module {}, but the running kernel {} has no such module, so the request fails at every boot and whatever the module was for stays missing.",
                                clean(&request.name),
                                clean(release)
                            ),
                        });
                    } else {
                        // A piece of the index is missing,
                        // and it could be the piece that
                        // resolves this name.
                        unjudgeable += 1;
                    }
                }
            }
        }
    }

    faults.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then(a.line.unwrap_or(u64::MAX).cmp(&b.line.unwrap_or(u64::MAX)))
            .then(a.subject.cmp(&b.subject))
    });
    faults.dedup_by(|a, b| {
        a.kind == b.kind && a.file == b.file && a.line == b.line && a.subject == b.subject
    });

    if !faults.is_empty() {
        let count = faults.len();
        let hidden_faults = count.saturating_sub(MAX_FAULTS);
        faults.truncate(MAX_FAULTS);
        let mut detail = if count == 1 {
            "the boot module requests have 1 fault, so a module requested at boot never loads."
                .to_string()
        } else {
            format!(
                "the boot module requests have {} faults, so modules requested at boot never load.",
                count
            )
        };
        if let Some(gap) = &index_gap {
            detail.push_str(&format!(" Also, {}", gap));
        } else if !unreadable.is_empty() {
            detail.push_str(&format!(
                " {} also could not be read, so the list may not be complete.",
                unreadable[0]
            ));
        }
        return ModulesLoadSummary {
            state: ModulesLoadState::Broken,
            faults,
            hidden_faults,
            modules_checked,
            files_checked,
            unjudgeable,
            kernel_release: release_display,
            detail,
        };
    }

    if let Some(gap) = index_gap {
        return ModulesLoadSummary {
            state: ModulesLoadState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            modules_checked,
            files_checked,
            unjudgeable,
            kernel_release: release_display,
            detail: gap,
        };
    }

    if !unreadable.is_empty() {
        return ModulesLoadSummary {
            state: ModulesLoadState::Unknown,
            faults: Vec::new(),
            hidden_faults: 0,
            modules_checked,
            files_checked,
            unjudgeable,
            kernel_release: release_display,
            detail: format!(
                "{}, so the boot module requests are not fully judged.",
                unreadable[0]
            ),
        };
    }

    let detail = if modules_checked == 0 && unjudgeable == 0 {
        "no boot module requests were found in the modules-load.d folders or /etc/modules; nothing is requested, so nothing is broken.".to_string()
    } else if modules_checked == 0 {
        format!(
            "no judgeable boot module requests were found; {} {} could not be judged either way, and nothing provably broken was requested.",
            unjudgeable,
            if unjudgeable == 1 {
                "request"
            } else {
                "requests"
            }
        )
    } else {
        let mut detail = format!(
            "checked {} module {} in {} {} for the running kernel {}: every requested module exists for this kernel.",
            modules_checked,
            if modules_checked == 1 {
                "request"
            } else {
                "requests"
            },
            files_checked,
            if files_checked == 1 { "file" } else { "files" },
            release_display.as_deref().unwrap_or("unknown")
        );
        if unjudgeable > 0 {
            detail.push_str(&format!(
                " {} {} could not be judged either way and {} not counted as broken.",
                unjudgeable,
                if unjudgeable == 1 {
                    "request"
                } else {
                    "requests"
                },
                if unjudgeable == 1 { "is" } else { "are" }
            ));
        }
        detail
    };
    ModulesLoadSummary {
        state: ModulesLoadState::Healthy,
        faults: Vec::new(),
        hidden_faults: 0,
        modules_checked,
        files_checked,
        unjudgeable,
        kernel_release: release_display,
        detail,
    }
}

/// Add a candidate unless the same real file was
/// already reached under another name.
fn push_candidate(
    candidates: &mut Vec<Candidate>,
    seen_real: &mut HashSet<PathBuf>,
    path: PathBuf,
    display: String,
) {
    let real = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    if seen_real.insert(real) {
        candidates.push(Candidate { path, display });
    }
}

/// True when `path` is a link to /dev/null: the
/// deliberate mask that blocks a config name.
fn is_dev_null_mask(root: &Path, path: &Path) -> bool {
    let Ok(target) = std::fs::read_link(path) else {
        return false;
    };
    if target == Path::new("/dev/null") {
        return true;
    }
    // A relative link to the root's own dev/null.
    let joined = if target.is_absolute() {
        target
    } else {
        path.parent()
            .map(|parent| parent.join(&target))
            .unwrap_or(target)
    };
    match (
        std::fs::canonicalize(&joined),
        std::fs::canonicalize(root.join("dev/null")),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Names in a modules-load.d folder that stay quiet
/// even when the file holds requests: READMEs and
/// the backup names editors and package managers
/// leave behind, which nobody expects the loader to
/// read.
fn is_quiet_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("readme")
        || name.ends_with('~')
        || lower.ends_with(".bak")
        || lower.ends_with(".orig")
        || lower.ends_with(".rpmnew")
        || lower.ends_with(".rpmsave")
        || lower.contains(".dpkg-")
}

/// Read a config file whole, or None when it cannot
/// be read or is longer than the cap.
fn read_config(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > MAX_FILE_BYTES {
        return None;
    }
    sys::read_capped(path, MAX_FILE_BYTES)
}

/// The first request in a file the loader never
/// reads, when the file provably holds requests:
/// every line that is not blank or a comment is a
/// single module name, the shape of a request list.
/// A prose note fails that test, because any word
/// could be a module name and a stray text file is
/// not proof requests were written there. Returns
/// the first request's line number and name.
fn first_request(path: &Path) -> Option<(u64, String)> {
    let text = read_config(path)?;
    let mut first: Option<(u64, String)> = None;
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut words = line.split_whitespace();
        let name = words.next()?;
        if words.next().is_some() || !name_judgeable(name) {
            return None;
        }
        if first.is_none() {
            first = Some((index as u64 + 1, name.to_string()));
        }
    }
    first
}

/// Parse one line: the module name, which is the
/// first word. Blank lines and lines starting with
/// `#` or `;` return None. Arguments after the name
/// are dropped here and never carried.
fn parse_line(raw: &str) -> Option<String> {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
        return None;
    }
    line.split_whitespace().next().map(|name| name.to_string())
}

/// Whether a name can be judged against the index:
/// only the plain module-name characters. A name
/// with a slash, a dot, or glob characters cannot
/// be proven either way here.
fn name_judgeable(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// Whether a kernel release can name a folder under
/// the module roots: plain characters, no path
/// walking.
fn release_judgeable(release: &str) -> bool {
    !release.is_empty()
        && release.len() <= 128
        && release != "."
        && release != ".."
        && release
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

/// The module loader treats dashes and underscores
/// as the same name.
fn normalize(name: &str) -> String {
    name.replace('-', "_")
}

/// Load the running kernel's module index from the
/// first module root that holds its folder.
fn load_index(root: &Path, release: &str) -> Index {
    let mut index = Index {
        present: HashSet::new(),
        aliases: Vec::new(),
        complete: false,
        folder_found: false,
        readable: false,
    };
    let folder = ["lib/modules", "usr/lib/modules"]
        .iter()
        .map(|base| root.join(base).join(release))
        .find(|path| path.is_dir());
    let Some(folder) = folder else {
        return index;
    };
    index.folder_found = true;

    let dep = read_index_file(&folder.join("modules.dep"));
    let builtin = read_index_file(&folder.join("modules.builtin"));
    let alias = read_index_file(&folder.join("modules.alias"));
    index.complete = dep.is_some() && builtin.is_some() && alias.is_some();
    index.readable = dep.is_some() || builtin.is_some();

    if let Some(text) = dep {
        for line in text.lines() {
            // Each line is "path/to/name.ko.zst: deps".
            let Some((path, _)) = line.split_once(':') else {
                continue;
            };
            if let Some(name) = module_name_from_path(path.trim()) {
                index.present.insert(normalize(&name));
            }
        }
    }
    if let Some(text) = builtin {
        for line in text.lines() {
            if let Some(name) = module_name_from_path(line.trim()) {
                index.present.insert(normalize(&name));
            }
        }
    }
    if let Some(text) = alias {
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            if parts.next() != Some("alias") {
                continue;
            }
            if let (Some(pattern), Some(target)) = (parts.next(), parts.next()) {
                index.aliases.push((pattern.to_string(), normalize(target)));
            }
        }
    }

    // Modules already loaded exist, whatever the
    // index says: the kernel is running them.
    if let Some(text) = sys::read_capped(&root.join("proc/modules"), MAX_INDEX_BYTES) {
        for line in text.lines() {
            if let Some(name) = line.split_whitespace().next() {
                index.present.insert(normalize(name));
            }
        }
    }

    index
}

/// Read one index file whole, or None when it
/// cannot be read or is longer than the cap.
fn read_index_file(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_INDEX_BYTES {
        return None;
    }
    sys::read_capped(path, MAX_INDEX_BYTES)
}

/// The module name a module file path carries:
/// "kernel/net/wireguard/wireguard.ko.zst" names
/// "wireguard".
fn module_name_from_path(path: &str) -> Option<String> {
    let base = path.rsplit('/').next()?;
    let stem = base.strip_suffix(".ko").or_else(|| {
        base.rsplit_once(".ko.").and_then(|(stem, ext)| {
            if ext.is_empty() || ext.contains('.') {
                None
            } else {
                Some(stem)
            }
        })
    })?;
    if stem.is_empty() {
        None
    } else {
        Some(stem.to_string())
    }
}

/// Whether the running kernel has the requested
/// module: present in the index, listed by the
/// kernel under /sys/module, or resolved through
/// an alias to a module that exists. An alias
/// switched off resolves quietly.
fn module_exists(root: &Path, index: &Index, name: &str) -> bool {
    let normalized = normalize(name);
    if index.present.contains(&normalized) {
        return true;
    }
    if root.join("sys/module").join(&normalized).is_dir() {
        return true;
    }
    // Follow alias chains a few steps: an alias can
    // name another alias.
    let mut current = name.to_string();
    for _ in 0..4 {
        let Some((_, target)) = index
            .aliases
            .iter()
            .find(|(pattern, _)| glob_match(pattern, &current))
        else {
            return false;
        };
        if target == "off" {
            return true;
        }
        if index.present.contains(target) {
            return true;
        }
        if root.join("sys/module").join(target).is_dir() {
            return true;
        }
        current = target.clone();
    }
    false
}

/// Small glob matcher for alias patterns: `*` and
/// `?` wildcards and `[...]` character classes,
/// the shape the module index uses.
fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    glob_match_at(&pattern, &text)
}

fn glob_match_at(pattern: &[char], text: &[char]) -> bool {
    if pattern.is_empty() {
        return text.is_empty();
    }
    match pattern[0] {
        '*' => {
            // Collapse a run of stars, then try every
            // split. Patterns and names here are
            // short, so the plain recursion is fine.
            let rest = &pattern[pattern.iter().take_while(|c| **c == '*').count()..];
            (0..=text.len()).any(|skip| glob_match_at(rest, &text[skip..]))
        }
        '?' => !text.is_empty() && glob_match_at(&pattern[1..], &text[1..]),
        '[' => {
            if text.is_empty() {
                return false;
            }
            let mut i = 1;
            let negated = i < pattern.len() && (pattern[i] == '!' || pattern[i] == '^');
            if negated {
                i += 1;
            }
            let mut matched = false;
            let mut first = true;
            while i < pattern.len() && (pattern[i] != ']' || first) {
                first = false;
                if i + 2 < pattern.len() && pattern[i + 1] == '-' && pattern[i + 2] != ']' {
                    if pattern[i] <= text[0] && text[0] <= pattern[i + 2] {
                        matched = true;
                    }
                    i += 3;
                } else {
                    if pattern[i] == text[0] {
                        matched = true;
                    }
                    i += 1;
                }
            }
            if i >= pattern.len() {
                // No closing bracket: the bracket is a
                // literal character.
                return text[0] == '[' && glob_match_at(&pattern[1..], &text[1..]);
            }
            matched != negated && glob_match_at(&pattern[i + 1..], &text[1..])
        }
        '\\' if pattern.len() > 1 => {
            !text.is_empty() && text[0] == pattern[1] && glob_match_at(&pattern[2..], &text[1..])
        }
        c => !text.is_empty() && text[0] == c && glob_match_at(&pattern[1..], &text[1..]),
    }
}

/// Display-safe text from a config file: control
/// characters stripped by the shared sanitizer,
/// length capped so a hostile name cannot flood
/// the report.
fn clean(text: &str) -> String {
    let cleaned = sys::sanitize_display(text);
    cleaned.chars().take(200).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELEASE: &str = "6.12.1-test";

    /// A fixture root with a complete module index
    /// for the test kernel holding the given loadable
    /// modules, plus the given builtin and alias
    /// lines.
    fn fixture(modules: &[&str], builtin: &[&str], aliases: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("lib/modules").join(RELEASE);
        std::fs::create_dir_all(&folder).unwrap();
        let dep: String = modules
            .iter()
            .map(|name| format!("kernel/drivers/{}.ko.zst:\n", name))
            .collect();
        std::fs::write(folder.join("modules.dep"), dep).unwrap();
        let builtin_text: String = builtin
            .iter()
            .map(|name| format!("kernel/{}.ko\n", name))
            .collect();
        std::fs::write(folder.join("modules.builtin"), builtin_text).unwrap();
        let alias_text: String = aliases
            .iter()
            .map(|line| format!("alias {}\n", line))
            .collect();
        std::fs::write(folder.join("modules.alias"), alias_text).unwrap();
        dir
    }

    fn write(root: &Path, rel: &str, body: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
    }

    fn run(dir: &tempfile::TempDir) -> ModulesLoadSummary {
        evaluate(dir.path(), false, RELEASE)
    }

    #[test]
    fn healthy_existing_module_passes() {
        let dir = fixture(&["wireguard", "vfat"], &["ext4"], &[]);
        write(
            dir.path(),
            "etc/modules-load.d/10-net.conf",
            "# networking\nwireguard\nvfat\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Healthy);
        assert_eq!(s.modules_checked, 2);
        assert_eq!(s.files_checked, 1);
        assert_eq!(s.kernel_release.as_deref(), Some(RELEASE));
        assert!(
            s.detail.contains("checked 2 module requests"),
            "{}",
            s.detail
        );
    }

    #[test]
    fn unknown_module_is_a_fault_with_file_line_and_name() {
        let dir = fixture(&["wireguard"], &[], &[]);
        write(
            dir.path(),
            "etc/modules-load.d/10-net.conf",
            "# networking\nwiregaurd\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Broken);
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.faults[0].kind, ModulesLoadFaultKind::UnknownModule);
        assert_eq!(s.faults[0].file, "/etc/modules-load.d/10-net.conf");
        assert_eq!(s.faults[0].line, Some(2));
        assert_eq!(s.faults[0].subject.as_deref(), Some("wiregaurd"));
        assert!(
            s.faults[0].detail.contains(RELEASE),
            "{}",
            s.faults[0].detail
        );
    }

    #[test]
    fn builtin_and_dash_underscore_names_resolve() {
        let dir = fixture(&["snd-hda-intel"], &["ext4"], &[]);
        write(
            dir.path(),
            "etc/modules-load.d/10-all.conf",
            "ext4\nsnd_hda_intel\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Healthy);
        assert_eq!(s.modules_checked, 2);
    }

    #[test]
    fn arguments_after_the_name_are_never_carried() {
        let dir = fixture(&["wireguard"], &[], &[]);
        write(
            dir.path(),
            "etc/modules-load.d/10-net.conf",
            "wiregaurd secret_option=1\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Broken);
        assert!(
            !s.faults[0].detail.contains("secret_option"),
            "no arguments carried"
        );
        assert_eq!(s.faults[0].subject.as_deref(), Some("wiregaurd"));
    }

    #[test]
    fn alias_to_an_existing_module_resolves() {
        let dir = fixture(
            &["nf_conntrack"],
            &[],
            &["ip_conntrack nf_conntrack", "net-pf-10 ipv6"],
        );
        write(
            dir.path(),
            "etc/modules-load.d/10-fw.conf",
            "ip_conntrack\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Healthy);
        assert_eq!(s.modules_checked, 1);
    }

    #[test]
    fn alias_to_a_missing_module_is_a_fault() {
        let dir = fixture(&["wireguard"], &[], &["old_name gone_module"]);
        write(dir.path(), "etc/modules-load.d/10-old.conf", "old_name\n");
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Broken);
        assert_eq!(s.faults[0].subject.as_deref(), Some("old_name"));
    }

    #[test]
    fn alias_switched_off_and_glob_aliases_resolve() {
        let dir = fixture(
            &["usb_storage"],
            &[],
            &["net-pf-3 off", "usb:v*p*d* usb_storage"],
        );
        write(
            dir.path(),
            "etc/modules-load.d/10-usb.conf",
            "net-pf-3\nusb:v0781p5567\n",
        );
        let s = run(&dir);
        // The usb modalias carries a colon, so it is
        // outside the plain name set and counts as
        // unjudgeable; the switched-off alias is
        // judged and quiet.
        assert_eq!(s.state, ModulesLoadState::Healthy);
        assert_eq!(s.modules_checked, 1);
        assert_eq!(s.unjudgeable, 1);
    }

    #[test]
    fn loaded_module_and_sys_module_listing_resolve() {
        let dir = fixture(&["wireguard"], &[], &[]);
        write(
            dir.path(),
            "proc/modules",
            "nvidia 1234567 0 - Live 0x0000000000000000\n",
        );
        std::fs::create_dir_all(dir.path().join("sys/module/overlay")).unwrap();
        write(
            dir.path(),
            "etc/modules-load.d/10-gpu.conf",
            "nvidia\noverlay\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Healthy);
        assert_eq!(s.modules_checked, 2);
    }

    #[test]
    fn ignored_non_conf_file_with_requests_is_a_fault() {
        let dir = fixture(&["wireguard"], &[], &[]);
        write(dir.path(), "etc/modules-load.d/10-net", "wireguard\n");
        write(
            dir.path(),
            "etc/modules-load.d/notes.txt",
            "remember this\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Broken);
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.faults[0].kind, ModulesLoadFaultKind::IgnoredFile);
        assert_eq!(s.faults[0].file, "/etc/modules-load.d/10-net");
        assert_eq!(s.faults[0].line, Some(1));
        assert_eq!(s.faults[0].subject.as_deref(), Some("wireguard"));
    }

    #[test]
    fn readme_and_backup_names_stay_quiet() {
        let dir = fixture(&["wireguard"], &[], &[]);
        for name in [
            "README.modules",
            "10-net.conf.bak",
            "10-net.conf.orig",
            "10-net.conf.dpkg-old",
            "10-net.conf.rpmnew",
            "10-net.conf.rpmsave",
            "10-net.conf~",
        ] {
            write(
                dir.path(),
                &format!("etc/modules-load.d/{}", name),
                "gone_module\n",
            );
        }
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Healthy);
        assert_eq!(s.files_checked, 0);
    }

    #[test]
    fn earlier_folder_masks_the_same_name_later() {
        let dir = fixture(&["wireguard"], &[], &[]);
        write(dir.path(), "etc/modules-load.d/10-net.conf", "wireguard\n");
        write(
            dir.path(),
            "usr/lib/modules-load.d/10-net.conf",
            "gone_module\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Healthy);
        assert_eq!(s.files_checked, 1);
    }

    #[test]
    fn dev_null_mask_is_quiet_and_masks_later_folders() {
        let dir = fixture(&["wireguard"], &[], &[]);
        std::fs::create_dir_all(dir.path().join("etc/modules-load.d")).unwrap();
        std::os::unix::fs::symlink(
            "/dev/null",
            dir.path().join("etc/modules-load.d/10-net.conf"),
        )
        .unwrap();
        write(
            dir.path(),
            "usr/lib/modules-load.d/10-net.conf",
            "gone_module\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Healthy);
        assert_eq!(s.files_checked, 0);
        assert_eq!(s.modules_checked, 0);
    }

    #[test]
    fn etc_modules_reached_twice_is_judged_once() {
        let dir = fixture(&["wireguard"], &[], &[]);
        write(dir.path(), "etc/modules", "gone_module\n");
        std::fs::create_dir_all(dir.path().join("etc/modules-load.d")).unwrap();
        std::os::unix::fs::symlink(
            "../modules",
            dir.path().join("etc/modules-load.d/modules.conf"),
        )
        .unwrap();
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Broken);
        assert_eq!(s.faults.len(), 1);
        assert_eq!(s.files_checked, 1);
    }

    #[test]
    fn etc_modules_alone_is_judged() {
        let dir = fixture(&["wireguard"], &[], &[]);
        write(dir.path(), "etc/modules", "# load at boot\ngone_module\n");
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Broken);
        assert_eq!(s.faults[0].file, "/etc/modules");
        assert_eq!(s.faults[0].line, Some(2));
    }

    #[test]
    fn odd_names_are_unjudgeable_never_faults() {
        let dir = fixture(&["wireguard"], &[], &[]);
        write(
            dir.path(),
            "etc/modules-load.d/10-odd.conf",
            "wireguard.ko\n/lib/modules/wireguard\nmod*ule\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Healthy);
        assert_eq!(s.unjudgeable, 3);
        assert_eq!(s.modules_checked, 0);
    }

    #[test]
    fn incomplete_index_makes_unresolved_names_unjudgeable() {
        let dir = fixture(&["wireguard"], &[], &[]);
        std::fs::remove_file(
            dir.path()
                .join("lib/modules")
                .join(RELEASE)
                .join("modules.alias"),
        )
        .unwrap();
        write(
            dir.path(),
            "etc/modules-load.d/10-net.conf",
            "wireguard\ngone_module\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Healthy);
        assert_eq!(s.modules_checked, 1);
        assert_eq!(s.unjudgeable, 1);
    }

    #[test]
    fn no_module_folder_for_the_running_kernel_is_unknown() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "etc/modules-load.d/10-net.conf", "wireguard\n");
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Unknown);
        assert!(s.detail.contains("no module folder"), "{}", s.detail);
    }

    #[test]
    fn no_index_in_the_folder_is_unknown() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("lib/modules").join(RELEASE)).unwrap();
        write(dir.path(), "etc/modules-load.d/10-net.conf", "wireguard\n");
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Unknown);
        assert!(
            s.detail.contains("no readable module index"),
            "{}",
            s.detail
        );
    }

    #[test]
    fn unreadable_release_is_unknown() {
        let dir = fixture(&["wireguard"], &[], &[]);
        write(dir.path(), "etc/modules-load.d/10-net.conf", "wireguard\n");
        let s = evaluate(dir.path(), false, "");
        assert_eq!(s.state, ModulesLoadState::Unknown);
        assert!(s.detail.contains("release"), "{}", s.detail);
        assert_eq!(s.kernel_release, None);
    }

    #[test]
    fn unreadable_config_file_is_unknown_not_clean() {
        let dir = fixture(&["wireguard"], &[], &[]);
        // A folder with a .conf name cannot be read as
        // configuration, on any account.
        std::fs::create_dir_all(dir.path().join("etc/modules-load.d/10-net.conf")).unwrap();
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Unknown);
        assert!(s.detail.contains("could not be read"), "{}", s.detail);
    }

    #[test]
    fn faults_elsewhere_still_score_beside_an_unreadable_file() {
        let dir = fixture(&["wireguard"], &[], &[]);
        std::fs::create_dir_all(dir.path().join("etc/modules-load.d/10-net.conf")).unwrap();
        write(dir.path(), "etc/modules", "gone_module\n");
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Broken);
        assert_eq!(s.fault_count(), 1);
        assert!(s.detail.contains("could not be read"), "{}", s.detail);
    }

    #[test]
    fn container_is_unknown_with_the_host_named() {
        let dir = fixture(&["wireguard"], &[], &[]);
        write(dir.path(), "etc/modules", "gone_module\n");
        let s = evaluate(dir.path(), true, RELEASE);
        assert_eq!(s.state, ModulesLoadState::Unknown);
        assert!(s.detail.contains("host owns"), "{}", s.detail);
    }

    #[test]
    fn no_requests_at_all_is_healthy() {
        let dir = fixture(&["wireguard"], &[], &[]);
        write(
            dir.path(),
            "etc/modules-load.d/10-net.conf",
            "# nothing requested\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Healthy);
        assert_eq!(s.modules_checked, 0);
        assert!(
            s.detail.contains("no boot module requests were found"),
            "{}",
            s.detail
        );

        // No requests and no index at all is still
        // healthy: nothing requested, nothing broken.
        let dir = tempfile::tempdir().unwrap();
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Healthy);
        assert_eq!(s.files_checked, 0);
    }

    #[test]
    fn usr_lib_module_root_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("usr/lib/modules").join(RELEASE);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("modules.dep"), "kernel/drivers/wireguard.ko:\n").unwrap();
        std::fs::write(folder.join("modules.builtin"), "").unwrap();
        std::fs::write(folder.join("modules.alias"), "").unwrap();
        write(
            dir.path(),
            "etc/modules-load.d/10-net.conf",
            "wireguard\ngone_module\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Broken);
        assert_eq!(s.modules_checked, 2);
        assert_eq!(s.fault_count(), 1);
    }

    #[test]
    fn faults_cap_with_a_hidden_count() {
        let dir = fixture(&["wireguard"], &[], &[]);
        let mut body = String::new();
        for n in 1..=13 {
            body.push_str(&format!("gone_module_{}\n", n));
        }
        write(dir.path(), "etc/modules", &body);
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Broken);
        assert_eq!(s.faults.len(), MAX_FAULTS);
        assert_eq!(s.hidden_faults, 3);
        assert_eq!(s.fault_count(), 13);
    }

    #[test]
    fn hostile_names_are_sanitized_and_capped() {
        let dir = fixture(&["wireguard"], &[], &[]);
        let long_name = format!("10-{}.conf", "a".repeat(240));
        write(
            dir.path(),
            &format!("etc/modules-load.d/{}", long_name),
            "gone_module\n",
        );
        write(
            dir.path(),
            "etc/modules-load.d/20-bell\u{7}.conf",
            "gone_module\n",
        );
        let s = run(&dir);
        assert_eq!(s.state, ModulesLoadState::Broken);
        assert_eq!(s.faults.len(), 2);
        for fault in &s.faults {
            assert!(fault.file.chars().count() <= 220, "{}", fault.file);
            assert!(!fault.file.contains('\u{7}'));
        }
    }

    #[test]
    fn glob_matcher_covers_the_alias_shapes() {
        assert!(glob_match("net-pf-*", "net-pf-10"));
        assert!(glob_match("pci:v00008086d*", "pci:v00008086d00001234"));
        assert!(glob_match("char-major-1[0-9]", "char-major-13"));
        assert!(!glob_match("char-major-1[0-9]", "char-major-1x"));
        assert!(glob_match("snd-?", "snd-1"));
        assert!(!glob_match("snd-?", "snd-12"));
        assert!(!glob_match("wireguard", "wiregaurd"));
    }
}
