//! Kernel modules: whether the drivers the machine needs can
//! still load for the kernels it can boot.
//!
//! The kernel checks judge which kernels are installed and
//! whether a reboot is waiting, but nothing judged the modules
//! those kernels load. A kernel keeps its loadable modules
//! under /lib/modules/<release>, with an index (modules.dep)
//! that the module loader searches. When that folder is gone
//! for the running kernel, or holds no modules, or holds
//! modules with no index, hardware that needs a module (a USB
//! drive, a filesystem, a network card) silently stops working
//! while everything already loaded keeps running.
//!
//! Out-of-tree drivers (graphics, Wi-Fi, virtualization) are
//! rebuilt per kernel by DKMS, which keeps its builds under
//! /var/lib/dkms. The classic failure is a kernel upgrade that
//! installs a new kernel while the DKMS build for it fails or
//! never runs, usually because the new kernel's headers are
//! missing. The machine looks fine until the reboot, and then
//! the driver is gone. This check compares the DKMS builds on
//! disk against the running kernel and the newest installed
//! kernel, so the breakage is named before the reboot instead
//! of after it.
//!
//! Only provable states score. A machine with no module
//! directory at all, or an empty one, reads the same as a
//! kernel with everything built in, so it skips instead of
//! claiming a fault. A module built for an older kernel but
//! not for the running one, or not for the newest installed
//! one, is a fault because the older build proves the driver
//! is meant to work here. Report only: building a module runs
//! a compiler over driver source and can fail in ways that
//! need the owner's eyes, and reinstalling a kernel's modules
//! is a package decision, so the findings print the exact
//! commands and the clinic changes nothing. Containers skip
//! because the kernel and its modules belong to the host.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::path::Path;

use clinic_core::firewall::in_container;
use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, ScoreCategory, Severity,
};

pub struct KernelModulesCheck;

/// At most this many kernel folders under /lib/modules are
/// examined, so a machine with years of kernels stays fast.
const MAX_KERNELS: usize = 64;

/// At most this many DKMS modules are examined; modules past
/// the cap are named as not judged.
const MAX_DKMS_MODULES: usize = 32;

/// At most this many faults get their own finding; further
/// faults share one summary finding.
const MAX_FINDINGS: usize = 5;

/// Bounded walk for loadable module files inside one kernel
/// folder: enough to prove modules exist, never a full scan.
const MAX_KO_ENTRIES: usize = 4000;

#[derive(Clone)]
struct KernelDir {
    release: String,
    has_index: bool,
    has_modules: bool,
}

enum ModulesRoot {
    Missing,
    Unreadable,
    Present(Vec<KernelDir>),
}

#[derive(Clone)]
struct DkmsModule {
    name: String,
    versions: Vec<String>,
    built_for: Vec<String>,
}

enum DkmsRoot {
    Missing,
    Unreadable,
    Present(Vec<DkmsModule>),
}

enum Fault {
    RunningMissing {
        running: String,
        newest: String,
        others: Vec<String>,
    },
    RunningNoModules {
        release: String,
    },
    RunningNoIndex {
        release: String,
    },
    DkmsMissingRunning {
        module: DkmsModule,
        running: String,
    },
    DkmsMissingNewest {
        module: DkmsModule,
        newest: String,
    },
    DkmsNeverBuilt {
        module: DkmsModule,
    },
}

impl Fault {
    fn severity_rank(&self) -> u8 {
        match self {
            Fault::RunningMissing { .. } | Fault::DkmsMissingRunning { .. } => 3,
            Fault::RunningNoModules { .. } => 3,
            Fault::RunningNoIndex { .. }
            | Fault::DkmsMissingNewest { .. }
            | Fault::DkmsNeverBuilt { .. } => 2,
        }
    }

    fn sort_key(&self) -> String {
        match self {
            Fault::RunningMissing { .. } => "0-running".to_string(),
            Fault::RunningNoModules { .. } => "1-running".to_string(),
            Fault::RunningNoIndex { .. } => "2-running".to_string(),
            Fault::DkmsMissingRunning { module, .. }
            | Fault::DkmsMissingNewest { module, .. }
            | Fault::DkmsNeverBuilt { module } => format!("3-{}", module.name),
        }
    }

    fn subject(&self) -> String {
        match self {
            Fault::RunningMissing { running, .. } => {
                format!("the running kernel {}", display_name(running))
            }
            Fault::RunningNoModules { release } | Fault::RunningNoIndex { release } => {
                format!("kernel {}", display_name(release))
            }
            Fault::DkmsMissingRunning { module, .. }
            | Fault::DkmsMissingNewest { module, .. }
            | Fault::DkmsNeverBuilt { module } => {
                format!("the {} driver module", display_name(&module.name))
            }
        }
    }
}

impl Check for KernelModulesCheck {
    fn id(&self) -> &'static str {
        "kernel-modules"
    }

    fn family(&self) -> Family {
        Family::Boot
    }

    fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
        let running = sys::read_capped(Path::new("/proc/sys/kernel/osrelease"), 256)
            .map(|text| text.trim().to_string())
            .unwrap_or_default();
        self.run_with(
            &running,
            &read_modules_root(),
            &read_dkms_root(),
            in_container(),
        )
    }
}

impl KernelModulesCheck {
    fn run_with(
        &self,
        running: &str,
        modules: &ModulesRoot,
        dkms: &DkmsRoot,
        container: bool,
    ) -> CheckOutcome {
        if container {
            return CheckOutcome::skipped(
                "running in a container; the kernel and its modules belong \
                 to the host machine, so kernel modules were not judged",
            );
        }
        if running.is_empty() {
            return CheckOutcome::skipped(
                "the running kernel release could not be read, so kernel \
                 modules were not judged",
            );
        }
        let dirs = match modules {
            ModulesRoot::Missing => {
                return CheckOutcome::skipped(
                    "no kernel module directory (/lib/modules) on this \
                     machine, so kernel modules were not judged",
                );
            }
            ModulesRoot::Unreadable => {
                return CheckOutcome::skipped(
                    "the kernel module directory (/lib/modules) could not \
                     be read, so kernel modules were not judged",
                );
            }
            ModulesRoot::Present(dirs) => dirs,
        };
        if dirs.is_empty() {
            return CheckOutcome::skipped(
                "the kernel module directory (/lib/modules) holds no \
                 kernel folders; a kernel with everything built in looks \
                 the same, so kernel modules were not judged",
            );
        }

        let mut faults: Vec<Fault> = Vec::new();
        let mut unjudged: Vec<String> = Vec::new();
        let mut judged = 0usize;

        let newest = dirs
            .iter()
            .max_by(|a, b| compare_kernel_release(&a.release, &b.release))
            .map(|d| d.release.clone())
            .unwrap_or_default();
        let running_dir = dirs.iter().find(|d| d.release == running);

        match running_dir {
            None => {
                judged += 1;
                let mut others: Vec<String> = dirs.iter().map(|d| d.release.clone()).collect();
                others.sort_by(|a, b| compare_kernel_release(b, a));
                others.truncate(3);
                faults.push(Fault::RunningMissing {
                    running: running.to_string(),
                    newest: newest.clone(),
                    others,
                });
            }
            Some(dir) => {
                judged += 1;
                if !dir.has_index && !dir.has_modules {
                    faults.push(Fault::RunningNoModules {
                        release: dir.release.clone(),
                    });
                } else if !dir.has_index {
                    faults.push(Fault::RunningNoIndex {
                        release: dir.release.clone(),
                    });
                }
            }
        }

        match dkms {
            DkmsRoot::Missing => {}
            DkmsRoot::Unreadable => {
                unjudged.push("the DKMS module folder (/var/lib/dkms)".to_string());
            }
            DkmsRoot::Present(modules_list) => {
                for module in modules_list.iter().take(MAX_DKMS_MODULES) {
                    judged += 1;
                    if module.built_for.is_empty() {
                        faults.push(Fault::DkmsNeverBuilt {
                            module: module.clone(),
                        });
                        continue;
                    }
                    let built = |kernel: &str| module.built_for.iter().any(|k| k == kernel);
                    if running_dir.is_some() && !built(running) {
                        faults.push(Fault::DkmsMissingRunning {
                            module: module.clone(),
                            running: running.to_string(),
                        });
                    } else if newest != running && !built(&newest) {
                        faults.push(Fault::DkmsMissingNewest {
                            module: module.clone(),
                            newest: newest.clone(),
                        });
                    }
                }
                for module in modules_list.iter().skip(MAX_DKMS_MODULES) {
                    unjudged.push(format!("the {} driver module", display_name(&module.name)));
                }
            }
        }

        if faults.is_empty() {
            if unjudged.is_empty() {
                return CheckOutcome::clean();
            }
            let names = unjudged.join(", ");
            let reason = if judged == 0 {
                format!(
                    "{} could not be read, so kernel modules were not judged",
                    names
                )
            } else {
                format!(
                    "{} could not be judged, so kernel modules were not fully judged",
                    names
                )
            };
            return CheckOutcome::skipped(reason);
        }

        faults.sort_by(|a, b| {
            b.severity_rank()
                .cmp(&a.severity_rank())
                .then_with(|| a.sort_key().cmp(&b.sort_key()))
        });

        let mut used_ids: HashSet<String> = HashSet::new();
        let mut findings: Vec<Finding> = faults
            .iter()
            .take(MAX_FINDINGS)
            .map(|fault| fault_finding(fault, &mut used_ids))
            .collect();
        if faults.len() > MAX_FINDINGS {
            findings.push(overflow_finding(&faults[MAX_FINDINGS..]));
        }
        if !unjudged.is_empty() {
            if let Some(first) = findings.first_mut() {
                first.explanation.push_str(&format!(
                    "\nNot judged: {} could not be read here, so those \
                     modules were not judged.",
                    unjudged.join(", ")
                ));
            }
        }
        CheckOutcome::findings(findings)
    }
}

fn fault_finding(fault: &Fault, used_ids: &mut HashSet<String>) -> Finding {
    match fault {
        Fault::RunningMissing {
            running,
            newest,
            others,
        } => running_missing_finding(running, newest, others, used_ids),
        Fault::RunningNoModules { release } => running_no_modules_finding(release, used_ids),
        Fault::RunningNoIndex { release } => running_no_index_finding(release, used_ids),
        Fault::DkmsMissingRunning { module, running } => {
            dkms_missing_running_finding(module, running, used_ids)
        }
        Fault::DkmsMissingNewest { module, newest } => {
            dkms_missing_newest_finding(module, newest, used_ids)
        }
        Fault::DkmsNeverBuilt { module } => dkms_never_built_finding(module, used_ids),
    }
}

fn running_missing_finding(
    running: &str,
    newest: &str,
    others: &[String],
    used_ids: &mut HashSet<String>,
) -> Finding {
    let id = unique_id("kernel-modules-running-missing", used_ids);
    let running_name = display_name(running);
    let newest_name = display_name(newest);
    let others_phrase = if others.is_empty() {
        String::new()
    } else {
        format!(
            " The module folders on disk belong to {}.",
            others
                .iter()
                .map(|o| display_name(o))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let route = if release_safe(newest) {
        format!(
            "reboot into {newest_name}, the newest kernel with modules on \
             disk, or reinstall the running kernel's package so its \
             modules return. Compare `uname -r` with `ls /lib/modules` \
             to see the mismatch"
        )
    } else {
        "reboot into the newest kernel that has a folder under \
         /lib/modules, or reinstall the running kernel's package so \
         its modules return. Compare `uname -r` with \
         `ls /lib/modules` to see the mismatch"
            .to_string()
    };
    let explanation = format!(
        "The running kernel is {running_name}, but /lib/modules holds no \
         folder for it, while folders for other kernels exist. A kernel \
         loads its drivers from its own folder, so anything that needs \
         a module loaded now (a USB drive, a filesystem, a network \
         card) fails silently, even though everything loaded at boot \
         keeps working. A kernel with everything built in would have \
         no folders for other kernels either, so this is a missing \
         modules folder, not a built-in setup.{others_phrase} To fix \
         it, {route}. The clinic does not reinstall kernel packages \
         itself, because choosing which kernel to boot is the owner's \
         call."
    );
    Finding::new(
        id,
        "kernel-modules",
        Family::Boot,
        format!("The running kernel {running_name} has no modules on disk"),
        explanation,
        Severity::High,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Boot,
        5.0,
        format!("running kernel {running_name} has no module folder"),
    ))
}

fn running_no_modules_finding(release: &str, used_ids: &mut HashSet<String>) -> Finding {
    let id = unique_id("kernel-modules-running-empty", used_ids);
    let name = display_name(release);
    let route = if release_safe(release) {
        format!(
            "reinstall the modules package for this kernel \
             (`linux-modules-{name}` on Debian and Ubuntu, \
             `kernel-modules` on Fedora), or reboot into another \
             installed kernel. `ls /lib/modules/{name}` shows the empty \
             folder"
        )
    } else {
        "reinstall the modules package for this kernel (the \
         linux-modules package on Debian and Ubuntu, kernel-modules on \
         Fedora), or reboot into another installed kernel"
            .to_string()
    };
    let explanation = format!(
        "The folder /lib/modules/{name} exists for the running kernel, \
         but it holds no loadable modules and no module index. The \
         kernel can only load drivers from that folder, so hardware \
         that needs a module loaded now (a USB drive, a filesystem, a \
         network card) fails silently, while everything loaded at \
         boot keeps working. This usually means the modules package \
         was removed or never finished installing. To fix it, \
         {route}. The clinic does not reinstall kernel packages \
         itself, because choosing which kernel to boot is the owner's \
         call."
    );
    Finding::new(
        id,
        "kernel-modules",
        Family::Boot,
        format!("Kernel {name} has a module folder with no modules in it"),
        explanation,
        Severity::High,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Boot,
        4.0,
        format!("running kernel {name} module folder holds no modules"),
    ))
}

fn running_no_index_finding(release: &str, used_ids: &mut HashSet<String>) -> Finding {
    let id = unique_id("kernel-modules-running-no-index", used_ids);
    let name = display_name(release);
    let route = if release_safe(release) {
        format!(
            "rebuild the index with `sudo depmod -a {name}`, then try \
             loading the module again with `sudo modprobe <module>`"
        )
    } else {
        "rebuild the index with `sudo depmod -a` for this kernel, \
         then try loading the module again with `sudo modprobe`"
            .to_string()
    };
    let explanation = format!(
        "The running kernel {name} has module files under \
         /lib/modules/{name}, but no module index (modules.dep). The \
         module loader searches that index, so without it `modprobe` \
         cannot find modules that are sitting on disk, and hardware \
         that needs one loaded now fails silently. The index is \
         normally written when the kernel package installs; its \
         absence means that step never ran or its output was removed. \
         To fix it, {route}. The clinic does not run depmod itself, \
         because it writes into the system module folders and the \
         owner should see the result."
    );
    Finding::new(
        id,
        "kernel-modules",
        Family::Boot,
        format!("Kernel {name} modules have no index, so they cannot load"),
        explanation,
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Boot,
        3.0,
        format!("running kernel {name} modules have no index"),
    ))
}

fn dkms_missing_running_finding(
    module: &DkmsModule,
    running: &str,
    used_ids: &mut HashSet<String>,
) -> Finding {
    let id = unique_id(
        &format!("kernel-modules-dkms-{}", slug(&module.name)),
        used_ids,
    );
    let name = display_name(&module.name);
    let running_name = display_name(running);
    let built_phrase = newest_built_phrase(module);
    let route = dkms_route(module, Some(running));
    let explanation = format!(
        "The {name} driver module is built for {built_phrase}, but not \
         for the running kernel {running_name}. Out-of-tree drivers \
         like this one are rebuilt for each kernel by DKMS; a build \
         for an older kernel proves the driver is meant to work on \
         this machine, and without a build for the running kernel the \
         device it drives (graphics, Wi-Fi, or similar hardware) \
         silently does not work, or falls back to a slower built-in \
         driver. This usually happens when a kernel upgrade installs \
         a new kernel before its headers are in place, so the rebuild \
         never runs. To fix it, {route}. The clinic does not build \
         modules itself, because a build runs a compiler over driver \
         source and can fail in ways that need the owner's eyes."
    );
    Finding::new(
        id,
        "kernel-modules",
        Family::Boot,
        format!("The {name} driver has no build for the running kernel"),
        explanation,
        Severity::High,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Boot,
        4.0,
        format!("{name} driver module has no build for kernel {running_name}"),
    ))
}

fn dkms_missing_newest_finding(
    module: &DkmsModule,
    newest: &str,
    used_ids: &mut HashSet<String>,
) -> Finding {
    let id = unique_id(
        &format!("kernel-modules-dkms-{}", slug(&module.name)),
        used_ids,
    );
    let name = display_name(&module.name);
    let newest_name = display_name(newest);
    let built_phrase = newest_built_phrase(module);
    let route = dkms_route(module, Some(newest));
    let explanation = format!(
        "The {name} driver module is built for {built_phrase}, but not \
         for {newest_name}, the newest installed kernel. The driver \
         works today because the machine still runs an older kernel, \
         but the next reboot into {newest_name} leaves the device it \
         drives (graphics, Wi-Fi, or similar hardware) without its \
         driver, which usually looks like the hardware vanished. This \
         is the classic kernel-upgrade trap: the new kernel installs, \
         the DKMS rebuild for it fails or never runs (often because \
         the new kernel's headers are missing), and nothing says so \
         until the reboot. To fix it before rebooting, {route}. The \
         clinic does not build modules itself, because a build runs \
         a compiler over driver source and can fail in ways that need \
         the owner's eyes."
    );
    Finding::new(
        id,
        "kernel-modules",
        Family::Boot,
        format!("The {name} driver will break on the next kernel reboot"),
        explanation,
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Boot,
        3.0,
        format!("{name} driver module has no build for kernel {newest_name}"),
    ))
}

fn dkms_never_built_finding(module: &DkmsModule, used_ids: &mut HashSet<String>) -> Finding {
    let id = unique_id(
        &format!("kernel-modules-dkms-{}", slug(&module.name)),
        used_ids,
    );
    let name = display_name(&module.name);
    let version_phrase = if module.versions.is_empty() {
        String::new()
    } else {
        format!(
            " (version {})",
            module
                .versions
                .iter()
                .map(|v| display_name(v))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let route = dkms_route(module, None);
    let explanation = format!(
        "The {name} driver module{version_phrase} is registered with \
         DKMS, but no built module exists for any kernel. Registration \
         alone loads nothing: without a successful build the device \
         this driver serves (graphics, Wi-Fi, or similar hardware) \
         runs without it, or on a slower built-in fallback, and \
         nothing at boot says why. A build that never succeeded \
         usually means the kernel headers were missing when the \
         driver installed, or the build failed against a kernel it \
         does not support yet. To fix it, {route}. The clinic does \
         not build modules itself, because a build runs a compiler \
         over driver source and can fail in ways that need the \
         owner's eyes."
    );
    Finding::new(
        id,
        "kernel-modules",
        Family::Boot,
        format!("The {name} driver is registered but was never built"),
        explanation,
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Boot,
        3.0,
        format!("{name} driver module registered with DKMS but never built"),
    ))
}

fn overflow_finding(faults: &[Fault]) -> Finding {
    let subjects: Vec<String> = faults.iter().map(|f| f.subject()).collect();
    let explanation = format!(
        "{} more kernel module problems were found beyond the ones \
         listed above: {}. Each one follows the same pattern: a \
         driver module with no build for a kernel this machine can \
         boot, so the hardware it drives loses its driver on that \
         kernel. Run `sudo dkms status` to see every module and the \
         kernels it is built for, install the header package for any \
         kernel missing from that list, and rebuild with \
         `sudo dkms autoinstall`. The clinic does not build modules \
         itself, because a build runs a compiler over driver source \
         and can fail in ways that need the owner's eyes.",
        faults.len(),
        subjects.join(", ")
    );
    Finding::new(
        "kernel-modules-more",
        "kernel-modules",
        Family::Boot,
        format!("{} more kernel module problems", faults.len()),
        explanation,
        Severity::Medium,
    )
    .with_deduction(Deduction::new(
        ScoreCategory::Boot,
        2.0,
        format!("{} more kernel module problems", faults.len()),
    ))
}

fn newest_built_phrase(module: &DkmsModule) -> String {
    match module
        .built_for
        .iter()
        .max_by(|a, b| compare_kernel_release(a, b))
    {
        Some(kernel) => format!("kernel {}", display_name(kernel)),
        None => "no kernel".to_string(),
    }
}

fn dkms_route(module: &DkmsModule, kernel: Option<&str>) -> String {
    let build = match kernel {
        Some(k) if release_safe(k) => {
            format!("`sudo dkms autoinstall -k {}`", display_name(k))
        }
        _ => "`sudo dkms autoinstall`".to_string(),
    };
    let headers = match kernel {
        Some(k) if release_safe(k) => format!(
            "install the header package for that kernel first \
             (`linux-headers-{}` on Debian and Ubuntu, `kernel-devel` \
             on Fedora, `linux-headers` on Arch), because DKMS cannot \
             build without it, then run {}",
            display_name(k),
            build
        ),
        _ => format!(
            "install the header package for the running kernel first \
             (linux-headers on Debian and Ubuntu, kernel-devel on \
             Fedora, linux-headers on Arch), because DKMS cannot build \
             without it, then run {}",
            build
        ),
    };
    let _ = module;
    format!(
        "look at the current state with `sudo dkms status`, {}, and \
         confirm the module appears as installed for the kernel in \
         `sudo dkms status` afterwards. If the build fails, the log \
         DKMS names under /var/lib/dkms says why; a driver too old \
         for the kernel needs a newer driver version",
        headers
    )
}

/// Kernel release ordering across families: numeric runs compare
/// by value, letter runs compare as text, and a longer release
/// with an equal prefix counts as newer. Flavor words never
/// outweigh a numeric difference, because numbers come first in
/// every family's release shape.
fn compare_kernel_release(a: &str, b: &str) -> Ordering {
    let ta = release_tokens(a);
    let tb = release_tokens(b);
    for (x, y) in ta.iter().zip(tb.iter()) {
        let ord = match (x, y) {
            (Token::Num(n), Token::Num(m)) => n.cmp(m),
            (Token::Word(w), Token::Word(v)) => w.cmp(v),
            (Token::Num(_), Token::Word(_)) => Ordering::Less,
            (Token::Word(_), Token::Num(_)) => Ordering::Greater,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    ta.len().cmp(&tb.len())
}

#[derive(PartialEq, Eq)]
enum Token {
    Num(u64),
    Word(String),
}

fn release_tokens(release: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut current_numeric: Option<bool> = None;
    for c in release.chars() {
        if c.is_ascii_digit() {
            if current_numeric == Some(false) {
                tokens.push(Token::Word(std::mem::take(&mut current)));
            }
            current_numeric = Some(true);
            current.push(c);
        } else if c.is_ascii_alphabetic() {
            if current_numeric == Some(true) {
                tokens.push(Token::Num(current.parse().unwrap_or(0)));
                current.clear();
            }
            current_numeric = Some(false);
            current.push(c);
        } else {
            match current_numeric {
                Some(true) => tokens.push(Token::Num(current.parse().unwrap_or(0))),
                Some(false) => tokens.push(Token::Word(std::mem::take(&mut current))),
                None => {}
            }
            current.clear();
            current_numeric = None;
        }
    }
    match current_numeric {
        Some(true) => tokens.push(Token::Num(current.parse().unwrap_or(0))),
        Some(false) => tokens.push(Token::Word(current)),
        None => {}
    }
    tokens
}

fn read_modules_root() -> ModulesRoot {
    let root = Path::new("/lib/modules");
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ModulesRoot::Missing,
        Err(_) => return ModulesRoot::Unreadable,
    };
    let mut dirs: Vec<KernelDir> = Vec::new();
    for entry in entries.flatten() {
        if dirs.len() >= MAX_KERNELS {
            break;
        }
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let release = entry.file_name().to_string_lossy().to_string();
        if release.is_empty() || release.starts_with('.') {
            continue;
        }
        let has_index =
            path.join("modules.dep").is_file() || path.join("modules.dep.bin").is_file();
        let has_modules = has_index || has_module_files(&path);
        dirs.push(KernelDir {
            release,
            has_index,
            has_modules,
        });
    }
    dirs.sort_by(|a, b| a.release.cmp(&b.release));
    ModulesRoot::Present(dirs)
}

/// Whether a kernel folder holds loadable module files, or a
/// built-in module list with entries. Bounded walk: the first
/// module file found settles it.
fn has_module_files(kernel_dir: &Path) -> bool {
    let builtin = kernel_dir.join("modules.builtin");
    if let Ok(meta) = std::fs::metadata(&builtin) {
        if meta.is_file() && meta.len() > 0 {
            return true;
        }
    }
    let mut stack: Vec<std::path::PathBuf> = vec![kernel_dir.join("kernel")];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > MAX_KO_ENTRIES {
                return false;
            }
            let path = entry.path();
            let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if is_dir {
                stack.push(path);
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if is_module_file_name(&name) {
                return true;
            }
        }
    }
    false
}

fn is_module_file_name(name: &str) -> bool {
    name.ends_with(".ko")
        || name.ends_with(".ko.gz")
        || name.ends_with(".ko.xz")
        || name.ends_with(".ko.zst")
}

fn read_dkms_root() -> DkmsRoot {
    let root = Path::new("/var/lib/dkms");
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return DkmsRoot::Missing,
        Err(_) => return DkmsRoot::Unreadable,
    };
    let mut modules: Vec<DkmsModule> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.is_empty() || name.starts_with('.') {
            continue;
        }
        let mut versions: Vec<String> = Vec::new();
        let mut built_for: Vec<String> = Vec::new();
        if let Ok(version_entries) = std::fs::read_dir(&path) {
            for version_entry in version_entries.flatten() {
                let version_path = version_entry.path();
                if !version_path.is_dir() {
                    continue;
                }
                let version = version_entry.file_name().to_string_lossy().to_string();
                if version.is_empty() || version.starts_with('.') {
                    continue;
                }
                versions.push(version);
                if let Ok(kernel_entries) = std::fs::read_dir(&version_path) {
                    for kernel_entry in kernel_entries.flatten() {
                        let kernel_path = kernel_entry.path();
                        if !kernel_path.is_dir() {
                            continue;
                        }
                        let kernel = kernel_entry.file_name().to_string_lossy().to_string();
                        if !kernel.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                            continue;
                        }
                        if dkms_build_present(&kernel_path) && !built_for.contains(&kernel) {
                            built_for.push(kernel);
                        }
                    }
                }
            }
        }
        versions.sort();
        built_for.sort();
        modules.push(DkmsModule {
            name,
            versions,
            built_for,
        });
    }
    modules.sort_by(|a, b| a.name.cmp(&b.name));
    DkmsRoot::Present(modules)
}

/// Whether a DKMS kernel folder holds a built module: any
/// architecture subfolder with a module file under module/.
fn dkms_build_present(kernel_dir: &Path) -> bool {
    let entries = match std::fs::read_dir(kernel_dir) {
        Ok(entries) => entries,
        Err(_) => return false,
    };
    for entry in entries.flatten() {
        let module_dir = entry.path().join("module");
        if let Ok(files) = std::fs::read_dir(&module_dir) {
            for file in files.flatten() {
                let name = file.file_name().to_string_lossy().to_string();
                if is_module_file_name(&name) {
                    return true;
                }
            }
        }
    }
    false
}

fn release_safe(release: &str) -> bool {
    !release.is_empty()
        && release.len() <= 128
        && release
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && release
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}

/// Names reach findings from the filesystem and /proc, which are
/// parsed text, not a trusted source. Only the characters a real
/// kernel release or module name carries survive into display;
/// anything else becomes a dash, so a hostile or misparsed name
/// can never read as a command or break the sentence around it.
fn display_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .take(128)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let cleaned = cleaned.trim_matches('-').to_string();
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

fn slug(name: &str) -> String {
    let slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        "module".to_string()
    } else {
        slug
    }
}

fn unique_id(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut n = 2;
    loop {
        let candidate = format!("{}-{}", base, n);
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kdir(release: &str, has_index: bool, has_modules: bool) -> KernelDir {
        KernelDir {
            release: release.to_string(),
            has_index,
            has_modules,
        }
    }

    fn module(name: &str, built_for: &[&str]) -> DkmsModule {
        DkmsModule {
            name: name.to_string(),
            versions: vec!["1.0".to_string()],
            built_for: built_for.iter().map(|k| k.to_string()).collect(),
        }
    }

    fn run(running: &str, dirs: Vec<KernelDir>, dkms: DkmsRoot) -> CheckOutcome {
        KernelModulesCheck.run_with(running, &ModulesRoot::Present(dirs), &dkms, false)
    }

    fn findings(outcome: &CheckOutcome) -> &[Finding] {
        assert!(
            outcome.skipped.is_none(),
            "expected findings, got skip: {:?}",
            outcome.skipped
        );
        assert!(!outcome.findings.is_empty(), "expected findings, got clean");
        &outcome.findings
    }

    fn assert_clean(outcome: &CheckOutcome) {
        assert!(
            outcome.skipped.is_none(),
            "expected clean, got skip: {:?}",
            outcome.skipped
        );
        assert!(outcome.findings.is_empty(), "expected clean, got findings");
    }

    fn assert_skipped(outcome: &CheckOutcome) -> &str {
        assert!(outcome.findings.is_empty());
        outcome.skipped.as_deref().expect("expected skip")
    }

    #[test]
    fn release_ordering_across_families() {
        assert_eq!(
            compare_kernel_release("6.8.0-45-generic", "6.8.0-46-generic"),
            Ordering::Less
        );
        assert_eq!(
            compare_kernel_release("6.10.9-201.fc40.x86_64", "6.10.9-200.fc40.x86_64"),
            Ordering::Greater
        );
        assert_eq!(
            compare_kernel_release("6.12.1-arch1-2", "6.12.1-arch1-1"),
            Ordering::Greater
        );
        assert_eq!(
            compare_kernel_release("6.4.0-150600.23.8-default", "6.4.0-150600.23.7-default"),
            Ordering::Greater
        );
        assert_eq!(
            compare_kernel_release("6.12.9-0-lts", "6.12.9-0-lts"),
            Ordering::Equal
        );
        assert_eq!(
            compare_kernel_release("6.9.0-1", "6.10.0-1"),
            Ordering::Less
        );
    }

    #[test]
    fn running_kernel_with_modules_is_clean() {
        let outcome = run(
            "6.8.0-45-generic",
            vec![kdir("6.8.0-45-generic", true, true)],
            DkmsRoot::Missing,
        );
        assert_clean(&outcome);
    }

    #[test]
    fn running_kernel_missing_folder_scores_high() {
        let outcome = run(
            "6.8.0-45-generic",
            vec![
                kdir("6.8.0-44-generic", true, true),
                kdir("6.8.0-46-generic", true, true),
            ],
            DkmsRoot::Missing,
        );
        let found = findings(&outcome);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "kernel-modules-running-missing");
        assert_eq!(found[0].severity, Severity::High);
        assert!(found[0].explanation.contains("6.8.0-46-generic"));
        assert!(found[0].explanation.contains("uname -r"));
        assert_eq!(found[0].deduction.as_ref().unwrap().points, 5.0);
    }

    #[test]
    fn running_kernel_empty_folder_scores_high() {
        let outcome = run(
            "6.8.0-45-generic",
            vec![kdir("6.8.0-45-generic", false, false)],
            DkmsRoot::Missing,
        );
        let found = findings(&outcome);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "kernel-modules-running-empty");
        assert_eq!(found[0].severity, Severity::High);
        assert!(found[0]
            .explanation
            .contains("linux-modules-6.8.0-45-generic"));
    }

    #[test]
    fn modules_without_index_score_medium_with_depmod_route() {
        let outcome = run(
            "6.8.0-45-generic",
            vec![kdir("6.8.0-45-generic", false, true)],
            DkmsRoot::Missing,
        );
        let found = findings(&outcome);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "kernel-modules-running-no-index");
        assert_eq!(found[0].severity, Severity::Medium);
        assert!(found[0].explanation.contains("depmod -a 6.8.0-45-generic"));
    }

    #[test]
    fn index_without_scanned_modules_is_clean() {
        // modules.dep present means depmod ran; the bounded scan
        // not finding a .ko never overrides that.
        let outcome = run(
            "6.8.0-45-generic",
            vec![kdir("6.8.0-45-generic", true, false)],
            DkmsRoot::Missing,
        );
        assert_clean(&outcome);
    }

    #[test]
    fn dkms_built_for_running_and_newest_is_clean() {
        let outcome = run(
            "6.8.0-45-generic",
            vec![
                kdir("6.8.0-45-generic", true, true),
                kdir("6.8.0-46-generic", true, true),
            ],
            DkmsRoot::Present(vec![module(
                "nvidia",
                &["6.8.0-45-generic", "6.8.0-46-generic"],
            )]),
        );
        assert_clean(&outcome);
    }

    #[test]
    fn dkms_missing_running_build_scores_high() {
        let outcome = run(
            "6.8.0-46-generic",
            vec![
                kdir("6.8.0-45-generic", true, true),
                kdir("6.8.0-46-generic", true, true),
            ],
            DkmsRoot::Present(vec![module("nvidia", &["6.8.0-45-generic"])]),
        );
        let found = findings(&outcome);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::High);
        assert!(found[0].title.contains("running kernel"));
        assert!(found[0]
            .explanation
            .contains("dkms autoinstall -k 6.8.0-46-generic"));
        assert!(found[0]
            .explanation
            .contains("linux-headers-6.8.0-46-generic"));
    }

    #[test]
    fn dkms_missing_newest_build_scores_medium_before_reboot() {
        let outcome = run(
            "6.8.0-45-generic",
            vec![
                kdir("6.8.0-45-generic", true, true),
                kdir("6.8.0-46-generic", true, true),
            ],
            DkmsRoot::Present(vec![module("nvidia", &["6.8.0-45-generic"])]),
        );
        let found = findings(&outcome);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::Medium);
        assert!(found[0].title.contains("next kernel reboot"));
        assert!(found[0].explanation.contains("6.8.0-46-generic"));
    }

    #[test]
    fn dkms_never_built_scores_medium() {
        let outcome = run(
            "6.8.0-45-generic",
            vec![kdir("6.8.0-45-generic", true, true)],
            DkmsRoot::Present(vec![module("broadcom-sta", &[])]),
        );
        let found = findings(&outcome);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::Medium);
        assert!(found[0].title.contains("never built"));
        assert!(found[0].explanation.contains("dkms status"));
    }

    #[test]
    fn dkms_builds_across_versions_count_together() {
        let mut m = module("nvidia", &["6.8.0-45-generic"]);
        m.versions = vec!["535.1".to_string(), "535.2".to_string()];
        m.built_for.push("6.8.0-46-generic".to_string());
        let outcome = run(
            "6.8.0-46-generic",
            vec![
                kdir("6.8.0-45-generic", true, true),
                kdir("6.8.0-46-generic", true, true),
            ],
            DkmsRoot::Present(vec![m]),
        );
        assert_clean(&outcome);
    }

    #[test]
    fn dkms_not_judged_against_missing_running_kernel_twice() {
        // The running kernel has no folder at all: one finding
        // names that, and DKMS is judged against the newest
        // installed kernel only.
        let outcome = run(
            "6.8.0-45-generic",
            vec![kdir("6.8.0-46-generic", true, true)],
            DkmsRoot::Present(vec![module("nvidia", &["6.8.0-46-generic"])]),
        );
        let found = findings(&outcome);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "kernel-modules-running-missing");
    }

    #[test]
    fn container_skips() {
        let outcome = KernelModulesCheck.run_with(
            "6.8.0-45-generic",
            &ModulesRoot::Missing,
            &DkmsRoot::Missing,
            true,
        );
        assert!(assert_skipped(&outcome).contains("container"));
    }

    #[test]
    fn missing_and_empty_module_roots_skip() {
        let missing = KernelModulesCheck.run_with(
            "6.8.0-45-generic",
            &ModulesRoot::Missing,
            &DkmsRoot::Missing,
            false,
        );
        assert_skipped(&missing);
        let empty = run("6.8.0-45-generic", vec![], DkmsRoot::Missing);
        assert!(assert_skipped(&empty).contains("built in"));
        let unreadable = KernelModulesCheck.run_with(
            "6.8.0-45-generic",
            &ModulesRoot::Unreadable,
            &DkmsRoot::Missing,
            false,
        );
        assert_skipped(&unreadable);
        let no_running = run(
            "",
            vec![kdir("6.8.0-45-generic", true, true)],
            DkmsRoot::Missing,
        );
        assert_skipped(&no_running);
    }

    #[test]
    fn unreadable_dkms_root_skips_instead_of_clean() {
        let outcome = run(
            "6.8.0-45-generic",
            vec![kdir("6.8.0-45-generic", true, true)],
            DkmsRoot::Unreadable,
        );
        assert!(assert_skipped(&outcome).contains("DKMS"));
    }

    #[test]
    fn many_dkms_faults_cap_with_summary() {
        let modules: Vec<DkmsModule> = (0..7)
            .map(|i| module(&format!("driver{i}"), &["6.8.0-44-generic"]))
            .collect();
        let outcome = run(
            "6.8.0-45-generic",
            vec![
                kdir("6.8.0-44-generic", true, true),
                kdir("6.8.0-45-generic", true, true),
            ],
            DkmsRoot::Present(modules),
        );
        let found = findings(&outcome);
        assert_eq!(found.len(), MAX_FINDINGS + 1);
        assert_eq!(found[MAX_FINDINGS].id, "kernel-modules-more");
        assert!(found[MAX_FINDINGS].explanation.contains("2 more"));
    }

    #[test]
    fn unsafe_kernel_release_never_reaches_a_command() {
        let outcome = run(
            "6.8.0-45-generic; rm -rf /",
            vec![kdir("6.8.0-46-generic", true, true)],
            DkmsRoot::Present(vec![module("nvidia", &["6.8.0-46-generic"])]),
        );
        let found = findings(&outcome);
        assert_eq!(found.len(), 1);
        assert!(!found[0].explanation.contains("rm -rf"));
        assert!(!found[0].explanation.contains(';'));
        assert!(!found[0].title.contains(';'));
        assert!(found[0].explanation.contains("ls /lib/modules"));
    }

    #[test]
    fn module_file_names() {
        assert!(is_module_file_name("nvidia.ko"));
        assert!(is_module_file_name("snd.ko.zst"));
        assert!(is_module_file_name("ext4.ko.xz"));
        assert!(!is_module_file_name("modules.dep"));
        assert!(!is_module_file_name("nvidia.ko.txt"));
    }
}
