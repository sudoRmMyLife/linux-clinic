//! `clinic vitals`: a plain-language look at how the machine is doing
//! right now.
//!
//! Vitals reads only local system state: procfs (`/proc/stat`,
//! `/proc/meminfo`, `/proc/loadavg`, `/proc/uptime`, `/proc/pressure/*`,
//! per-process entries) and sysfs temperature sensors. It makes no network
//! calls and changes nothing. Every read is bounded in size and count, and
//! anything that cannot be read (containers, restricted procfs, missing
//! sensors) is reported as unavailable instead of failing.
//!
//! CPU percentages come from two snapshots taken a short interval apart,
//! the same way `top` computes them. Process CPU is shown both as a
//! percentage of one core (a multithreaded program can pass 100) and as a
//! share of the whole machine.

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::sys;

/// Clock ticks per second used to convert process CPU time. 100 is the
/// value on effectively all Linux architectures; percentages are ratios,
/// so a different tick rate would only scale process figures slightly.
const TICKS_PER_SECOND: f64 = 100.0;
/// Page size assumed when converting resident pages to bytes. The status
/// file's VmRSS figure is preferred whenever it can be read.
const PAGE_BYTES: u64 = 4096;
const MAX_PROCESSES: usize = 4096;
const MAX_TEMPERATURES: usize = 64;

#[derive(Debug, Clone, Copy)]
pub struct VitalsOptions {
    /// How many processes to list in each top list.
    pub top: usize,
    /// Milliseconds between the two CPU snapshots.
    pub sample_ms: u64,
}

impl Default for VitalsOptions {
    fn default() -> Self {
        VitalsOptions {
            top: 8,
            sample_ms: 250,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NoteLevel {
    /// Things look fine; said out loud so silence is not ambiguous.
    Good,
    /// Worth knowing about; usually fine on its own.
    Watch,
    /// The first place to look if the machine feels off.
    Look,
}

impl NoteLevel {
    pub fn label(&self) -> &'static str {
        match self {
            NoteLevel::Good => "good",
            NoteLevel::Watch => "watch",
            NoteLevel::Look => "look",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Note {
    pub level: NoteLevel,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuInfo {
    pub model: Option<String>,
    pub cores: usize,
    /// Share of total CPU time that was busy during the sample, 0 to 100.
    pub busy_percent: f64,
    pub user_percent: f64,
    pub system_percent: f64,
    /// Time spent waiting on storage, 0 to 100.
    pub iowait_percent: f64,
    pub sample_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryInfo {
    pub total_bytes: u64,
    /// Memory available for new programs without swapping. This is the
    /// number that matters; "free" alone understates it because Linux
    /// uses spare memory for cache.
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub cached_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
}

impl MemoryInfo {
    pub fn available_percent(&self) -> f64 {
        percent(self.available_bytes, self.total_bytes)
    }

    pub fn swap_used_percent(&self) -> f64 {
        percent(self.swap_used_bytes, self.swap_total_bytes)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct LoadInfo {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
    /// Tasks currently running, from the loadavg running/total field.
    pub running: u64,
    pub total_tasks: u64,
}

/// Pressure stall information (PSI): the share of recent time at least one
/// task waited on CPU, memory, or storage. `None` on kernels without PSI.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct Pressure {
    pub cpu_some_avg10: Option<f64>,
    pub memory_some_avg10: Option<f64>,
    pub io_some_avg10: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TempReading {
    pub label: String,
    pub celsius: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    /// Command line, shortened for display. Kernel threads show as
    /// `[name]`, matching `ps`.
    pub command: String,
    /// CPU use as a percentage of one core. Can pass 100 for
    /// multithreaded programs.
    pub cpu_percent: f64,
    /// CPU use as a share of the whole machine (all cores), 0 to 100.
    pub cpu_share_percent: f64,
    pub rss_bytes: u64,
    pub threads: u64,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VitalsReport {
    /// JSON schema version for scripts and CI. Bumped only when a
    /// change breaks existing consumers; see docs/JSON.md.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub generated_at: String,
    /// One-line summary: "Comfortable", "Busy but coping", or
    /// "Worth a look".
    pub verdict: String,
    pub notes: Vec<Note>,
    pub cpu: Option<CpuInfo>,
    pub memory: Option<MemoryInfo>,
    pub load: Option<LoadInfo>,
    pub uptime_seconds: Option<u64>,
    pub pressure: Option<Pressure>,
    pub temperatures: Vec<TempReading>,
    pub top_cpu: Vec<ProcessInfo>,
    pub top_memory: Vec<ProcessInfo>,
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

/// Collect vitals from the real system.
pub fn collect_vitals(options: &VitalsOptions) -> VitalsReport {
    collect_from(Path::new("/proc"), Path::new("/sys"), options)
}

/// Collect vitals from explicit procfs and sysfs roots. Tests point these
/// at fixture directories.
pub fn collect_from(proc_root: &Path, sys_root: &Path, options: &VitalsOptions) -> VitalsReport {
    let mut unavailable: Vec<String> = Vec::new();
    let top = options.top.clamp(1, 50);

    // Two snapshots for CPU deltas.
    let stat1 = read_stat(proc_root);
    let procs1 = snapshot_processes(proc_root);
    let started = Instant::now();
    if options.sample_ms > 0 {
        std::thread::sleep(Duration::from_millis(options.sample_ms.min(5000)));
    }
    let elapsed = started.elapsed().as_secs_f64();
    let stat2 = read_stat(proc_root);
    let procs2 = snapshot_processes(proc_root);

    let (model, cpuinfo_cores) = parse_cpuinfo(
        &sys::read_capped(&proc_root.join("cpuinfo"), 256 * 1024).unwrap_or_default(),
    );
    let cores = cpuinfo_cores
        .filter(|c| *c > 0)
        .or_else(|| stat2.as_ref().map(|s| s.cores))
        .unwrap_or(1)
        .max(1);

    let cpu = match (&stat1, &stat2) {
        (Some(a), Some(b)) => Some(cpu_info(a, b, model, cores, options.sample_ms)),
        _ => {
            unavailable.push(
                "CPU usage is unavailable: /proc/stat could not be read on this system."
                    .to_string(),
            );
            None
        }
    };

    let memory = match sys::read_capped(&proc_root.join("meminfo"), 64 * 1024)
        .and_then(|text| parse_meminfo(&text))
    {
        Some(m) => Some(m),
        None => {
            unavailable.push(
                "Memory figures are unavailable: /proc/meminfo could not be read.".to_string(),
            );
            None
        }
    };

    let load =
        sys::read_capped(&proc_root.join("loadavg"), 4096).and_then(|text| parse_loadavg(&text));
    if load.is_none() {
        unavailable
            .push("Load averages are unavailable: /proc/loadavg could not be read.".to_string());
    }

    let uptime_seconds =
        sys::read_capped(&proc_root.join("uptime"), 4096).and_then(|text| parse_uptime(&text));

    let pressure = read_pressure(proc_root);

    let temperatures = read_temperatures(sys_root);
    if temperatures.is_empty() {
        unavailable.push(
            "No temperature sensors were readable. That is common in containers and virtual machines, and it does not mean anything is wrong."
                .to_string(),
        );
    }

    let processes = build_processes(&procs1, &procs2, elapsed, cores);
    let mut top_cpu = processes.clone();
    top_cpu.sort_by(|a, b| {
        b.cpu_percent
            .partial_cmp(&a.cpu_percent)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.rss_bytes.cmp(&a.rss_bytes))
    });
    top_cpu.truncate(top);
    let mut top_memory = processes;
    top_memory.sort_by_key(|p| std::cmp::Reverse(p.rss_bytes));
    top_memory.truncate(top);
    if top_cpu.is_empty() {
        unavailable.push(
            "The process list is unavailable: per-process entries under /proc could not be read."
                .to_string(),
        );
    }

    let (verdict, notes) = assess(
        cpu.as_ref(),
        memory.as_ref(),
        load.as_ref(),
        pressure.as_ref(),
        &temperatures,
        uptime_seconds,
        cores,
    );

    let now = sys::now_unix();
    VitalsReport {
        schema_version: default_schema_version(),
        generated_at_unix: now,
        generated_at: sys::format_datetime_z(now),
        verdict,
        notes,
        cpu,
        memory,
        load,
        uptime_seconds,
        pressure,
        temperatures,
        top_cpu,
        top_memory,
        unavailable,
    }
}

/// Turn the numbers into a plain-language read. Pure and fixture-tested:
/// the same inputs always produce the same words.
pub fn assess(
    cpu: Option<&CpuInfo>,
    memory: Option<&MemoryInfo>,
    load: Option<&LoadInfo>,
    pressure: Option<&Pressure>,
    temperatures: &[TempReading],
    uptime_seconds: Option<u64>,
    cores: usize,
) -> (String, Vec<Note>) {
    let mut notes: Vec<Note> = Vec::new();
    let cores = cores.max(1) as f64;

    if let Some(cpu) = cpu {
        let busy = cpu.busy_percent;
        if busy < 40.0 {
            notes.push(Note {
                level: NoteLevel::Good,
                text: format!(
                    "The processor is mostly idle at {:.0}% busy, so there is headroom for more work.",
                    busy
                ),
            });
        } else if busy < 75.0 {
            notes.push(Note {
                level: NoteLevel::Good,
                text: format!(
                    "The processor is {:.0}% busy, which is normal while programs are working.",
                    busy
                ),
            });
        } else if busy < 90.0 {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "The processor is {:.0}% busy right now. That is fine for a burst; the top processes below show who is using it.",
                    busy
                ),
            });
        } else {
            notes.push(Note {
                level: NoteLevel::Look,
                text: format!(
                    "The processor is {:.0}% busy, close to full. If the machine feels slow, the top process below is the place to start.",
                    busy
                ),
            });
        }
        if cpu.iowait_percent >= 20.0 {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "{:.0}% of processor time is spent waiting on storage. Programs can feel slow even when the processor itself is not the bottleneck.",
                    cpu.iowait_percent
                ),
            });
        }
    }

    if let Some(load) = load {
        let ratio = load.one / cores;
        if ratio < 0.7 {
            notes.push(Note {
                level: NoteLevel::Good,
                text: format!(
                    "Load is {:.2} on {:.0} cores, so work is not queuing up.",
                    load.one, cores
                ),
            });
        } else if ratio <= 1.0 {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "Load is {:.2} on {:.0} cores: busy, but roughly in balance.",
                    load.one, cores
                ),
            });
        } else if load.five > cores {
            notes.push(Note {
                level: NoteLevel::Look,
                text: format!(
                    "Load has stayed above the core count ({:.2} on {:.0} cores over five minutes), so some work is waiting its turn. This usually clears when the busy program finishes.",
                    load.five, cores
                ),
            });
        } else {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "Load spiked to {:.2} on {:.0} cores in the last minute, but the five-minute average is lower, so it looks like a passing burst.",
                    load.one, cores
                ),
            });
        }
    }

    if let Some(mem) = memory {
        let avail_pct = mem.available_percent();
        if avail_pct >= 30.0 {
            notes.push(Note {
                level: NoteLevel::Good,
                text: format!(
                    "Memory has room to spare: {} available of {}.",
                    sys::human_bytes(mem.available_bytes),
                    sys::human_bytes(mem.total_bytes)
                ),
            });
        } else if avail_pct >= 15.0 {
            notes.push(Note {
                level: NoteLevel::Good,
                text: format!(
                    "Memory is in normal use: {} available of {}. Linux keeps spare memory as cache, so high \"used\" numbers on their own are not a problem.",
                    sys::human_bytes(mem.available_bytes),
                    sys::human_bytes(mem.total_bytes)
                ),
            });
        } else if avail_pct >= 8.0 {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "Memory is getting tight: {} available of {}. Programs should still run, but starting something heavy may push the machine into swap.",
                    sys::human_bytes(mem.available_bytes),
                    sys::human_bytes(mem.total_bytes)
                ),
            });
        } else {
            notes.push(Note {
                level: NoteLevel::Look,
                text: format!(
                    "Memory is tight: only {} available of {}. Linux reclaims cache first, but if the machine feels sluggish, the memory list below shows the largest programs.",
                    sys::human_bytes(mem.available_bytes),
                    sys::human_bytes(mem.total_bytes)
                ),
            });
        }
        if mem.swap_total_bytes == 0 {
            if avail_pct < 15.0 {
                notes.push(Note {
                    level: NoteLevel::Watch,
                    text: "No swap is configured. With memory this tight, a program that suddenly asks for a lot of memory could be closed by the kernel. A small swap file gives it somewhere to spill.".to_string(),
                });
            }
        } else if mem.swap_used_percent() >= 60.0 && avail_pct < 15.0 {
            notes.push(Note {
                level: NoteLevel::Look,
                text: format!(
                    "Swap is {:.0}% used ({} of {}) while memory is tight. That combination can make the machine feel sluggish; closing a heavy program usually helps more than anything else.",
                    mem.swap_used_percent(),
                    sys::human_bytes(mem.swap_used_bytes),
                    sys::human_bytes(mem.swap_total_bytes)
                ),
            });
        } else if mem.swap_used_bytes > 0 {
            notes.push(Note {
                level: NoteLevel::Good,
                text: format!(
                    "Swap is {:.0}% used ({} of {}), which is unremarkable on its own. What matters is whether memory is also tight, and it is not.",
                    mem.swap_used_percent(),
                    sys::human_bytes(mem.swap_used_bytes),
                    sys::human_bytes(mem.swap_total_bytes)
                ),
            });
        }
    }

    if let Some(p) = pressure {
        if let Some(v) = p.memory_some_avg10 {
            if v >= 5.0 {
                notes.push(Note {
                    level: NoteLevel::Watch,
                    text: format!(
                        "Programs have spent {:.1}% of the last ten seconds waiting for memory. That matches a machine that is short on RAM for its current workload.",
                        v
                    ),
                });
            }
        }
        if let Some(v) = p.io_some_avg10 {
            if v >= 20.0 {
                notes.push(Note {
                    level: NoteLevel::Watch,
                    text: format!(
                        "Programs have spent {:.1}% of the last ten seconds waiting on storage. A slow or very busy disk is a likely reason if things feel laggy.",
                        v
                    ),
                });
            }
        }
    }

    if let Some(hottest) = temperatures.iter().max_by(|a, b| {
        a.celsius
            .partial_cmp(&b.celsius)
            .unwrap_or(std::cmp::Ordering::Equal)
    }) {
        if hottest.celsius < 70.0 {
            notes.push(Note {
                level: NoteLevel::Good,
                text: format!(
                    "Temperatures look comfortable. The hottest sensor ({}) reads {:.0} C.",
                    hottest.label, hottest.celsius
                ),
            });
        } else if hottest.celsius <= 85.0 {
            notes.push(Note {
                level: NoteLevel::Watch,
                text: format!(
                    "The hottest sensor ({}) reads {:.0} C. Warm, but within the normal range for sustained work.",
                    hottest.label, hottest.celsius
                ),
            });
        } else {
            notes.push(Note {
                level: NoteLevel::Look,
                text: format!(
                    "The hottest sensor ({}) reads {:.0} C, which is hot. Check airflow and dust, and see whether the busy process below needs to run that hard. The machine will slow itself down to stay safe, which can feel like lag.",
                    hottest.label, hottest.celsius
                ),
            });
        }
    }

    if let Some(uptime) = uptime_seconds {
        if uptime >= 30 * 86_400 {
            notes.push(Note {
                level: NoteLevel::Good,
                text: format!(
                    "Up {}. Long uptimes are normal; a restart is only needed after kernel updates, and `clinic check` reports that case.",
                    human_uptime(uptime)
                ),
            });
        }
    }

    if notes.is_empty() {
        notes.push(Note {
            level: NoteLevel::Watch,
            text: "Not enough could be read on this system to form a read. The sections below show what was available.".to_string(),
        });
    }

    let verdict = if notes.iter().any(|n| n.level == NoteLevel::Look) {
        "Worth a look"
    } else if notes.iter().any(|n| n.level == NoteLevel::Watch) {
        "Busy but coping"
    } else {
        "Comfortable"
    };
    (verdict.to_string(), notes)
}

/// "3 days 4h 12m", "5h 03m", "12m 40s".
pub fn human_uptime(seconds: u64) -> String {
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    if days > 0 {
        format!("{} days {}h {:02}m", days, hours, minutes)
    } else if hours > 0 {
        format!("{}h {:02}m", hours, minutes)
    } else if minutes > 0 {
        format!("{}m {:02}s", minutes, secs)
    } else {
        format!("{}s", secs)
    }
}

// ---- parsers --------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
struct CpuTimes {
    user: u64,
    nice: u64,
    system: u64,
    idle: u64,
    iowait: u64,
    irq: u64,
    softirq: u64,
    steal: u64,
}

impl CpuTimes {
    fn total(&self) -> u64 {
        self.user
            + self.nice
            + self.system
            + self.idle
            + self.iowait
            + self.irq
            + self.softirq
            + self.steal
    }

    fn busy(&self) -> u64 {
        self.total().saturating_sub(self.idle + self.iowait)
    }
}

#[derive(Debug, Clone)]
struct StatSnapshot {
    total: CpuTimes,
    cores: usize,
}

fn read_stat(proc_root: &Path) -> Option<StatSnapshot> {
    let text = sys::read_capped(&proc_root.join("stat"), 256 * 1024)?;
    parse_stat(&text)
}

fn parse_stat(text: &str) -> Option<StatSnapshot> {
    let mut total = None;
    let mut cores = 0usize;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let label = match fields.next() {
            Some(l) => l,
            None => continue,
        };
        if label == "cpu" {
            total = Some(parse_cpu_times(fields));
        } else if label.starts_with("cpu") && label[3..].chars().all(|c| c.is_ascii_digit()) {
            cores += 1;
        }
    }
    total.map(|t| StatSnapshot {
        total: t,
        cores: cores.max(1),
    })
}

fn parse_cpu_times<'a>(fields: impl Iterator<Item = &'a str>) -> CpuTimes {
    let nums: Vec<u64> = fields.filter_map(|f| f.parse().ok()).collect();
    let get = |i: usize| nums.get(i).copied().unwrap_or(0);
    CpuTimes {
        user: get(0),
        nice: get(1),
        system: get(2),
        idle: get(3),
        iowait: get(4),
        irq: get(5),
        softirq: get(6),
        steal: get(7),
    }
}

fn cpu_info(
    before: &StatSnapshot,
    after: &StatSnapshot,
    model: Option<String>,
    cores: usize,
    sample_ms: u64,
) -> CpuInfo {
    let total_delta = after.total.total().saturating_sub(before.total.total()) as f64;
    let pct = |delta: u64| -> f64 {
        if total_delta <= 0.0 {
            0.0
        } else {
            delta as f64 / total_delta * 100.0
        }
    };
    let busy_delta = after.total.busy().saturating_sub(before.total.busy());
    let user_delta =
        (after.total.user + after.total.nice).saturating_sub(before.total.user + before.total.nice);
    let system_delta = (after.total.system + after.total.irq + after.total.softirq)
        .saturating_sub(before.total.system + before.total.irq + before.total.softirq);
    let iowait_delta = after.total.iowait.saturating_sub(before.total.iowait);
    CpuInfo {
        model,
        cores,
        busy_percent: pct(busy_delta),
        user_percent: pct(user_delta),
        system_percent: pct(system_delta),
        iowait_percent: pct(iowait_delta),
        sample_ms,
    }
}

fn parse_cpuinfo(text: &str) -> (Option<String>, Option<usize>) {
    let mut model = None;
    let mut processors = 0usize;
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim();
            let value = value.trim();
            if key == "processor" {
                processors += 1;
            }
            if model.is_none()
                && (key == "model name" || key == "Model" || key == "Hardware")
                && !value.is_empty()
            {
                model = Some(value.to_string());
            }
        }
    }
    (
        model,
        if processors > 0 {
            Some(processors)
        } else {
            None
        },
    )
}

fn parse_meminfo(text: &str) -> Option<MemoryInfo> {
    let mut fields: HashMap<&str, u64> = HashMap::new();
    for line in text.lines() {
        if let Some((key, rest)) = line.split_once(':') {
            let mut parts = rest.split_whitespace();
            if let Some(num) = parts.next().and_then(|n| n.parse::<u64>().ok()) {
                let unit = parts.next().unwrap_or("kB");
                let bytes = if unit == "kB" { num * 1024 } else { num };
                fields.insert(key.trim(), bytes);
            }
        }
    }
    let total = *fields.get("MemTotal")?;
    if total == 0 {
        return None;
    }
    let available = fields
        .get("MemAvailable")
        .copied()
        .unwrap_or_else(|| fields.get("MemFree").copied().unwrap_or(0));
    let cached =
        fields.get("Cached").copied().unwrap_or(0) + fields.get("Buffers").copied().unwrap_or(0);
    let swap_total = fields.get("SwapTotal").copied().unwrap_or(0);
    let swap_free = fields.get("SwapFree").copied().unwrap_or(0);
    Some(MemoryInfo {
        total_bytes: total,
        available_bytes: available,
        used_bytes: total.saturating_sub(available),
        cached_bytes: cached,
        swap_total_bytes: swap_total,
        swap_used_bytes: swap_total.saturating_sub(swap_free),
    })
}

fn parse_loadavg(text: &str) -> Option<LoadInfo> {
    let fields: Vec<&str> = text.split_whitespace().collect();
    if fields.len() < 4 {
        return None;
    }
    // Non-finite values are rejected: JSON has no NaN or infinity,
    // and a parser that let one through would emit null where
    // consumers expect a number.
    let one: f64 = fields[0].parse::<f64>().ok().filter(|v| v.is_finite())?;
    let five: f64 = fields[1].parse::<f64>().ok().filter(|v| v.is_finite())?;
    let fifteen: f64 = fields[2].parse::<f64>().ok().filter(|v| v.is_finite())?;
    let (running, total_tasks) = match fields[3].split_once('/') {
        Some((r, t)) => (r.parse().unwrap_or(0), t.parse().unwrap_or(0)),
        None => (0, 0),
    };
    Some(LoadInfo {
        one,
        five,
        fifteen,
        running,
        total_tasks,
    })
}

fn parse_uptime(text: &str) -> Option<u64> {
    let first = text.split_whitespace().next()?;
    let secs: f64 = first.parse().ok()?;
    if !secs.is_finite() || secs < 0.0 {
        return None;
    }
    Some(secs as u64)
}

fn read_pressure(proc_root: &Path) -> Option<Pressure> {
    let read = |name: &str| -> Option<f64> {
        let text = sys::read_capped(&proc_root.join("pressure").join(name), 4096)?;
        parse_pressure_some_avg10(&text)
    };
    let cpu = read("cpu");
    let memory = read("memory");
    let io = read("io");
    if cpu.is_none() && memory.is_none() && io.is_none() {
        return None;
    }
    Some(Pressure {
        cpu_some_avg10: cpu,
        memory_some_avg10: memory,
        io_some_avg10: io,
    })
}

fn parse_pressure_some_avg10(text: &str) -> Option<f64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("some ") {
            for field in rest.split_whitespace() {
                if let Some(v) = field.strip_prefix("avg10=") {
                    return v.parse::<f64>().ok().filter(|n| n.is_finite());
                }
            }
        }
    }
    None
}

fn read_temperatures(sys_root: &Path) -> Vec<TempReading> {
    let mut out: Vec<TempReading> = Vec::new();

    // Thermal zones: /sys/class/thermal/thermal_zoneN/{type,temp}
    let thermal = sys_root.join("class").join("thermal");
    if let Ok(entries) = std::fs::read_dir(&thermal) {
        let mut zones: Vec<_> = entries.flatten().collect();
        zones.sort_by_key(|e| e.file_name());
        for entry in zones {
            if out.len() >= MAX_TEMPERATURES {
                break;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("thermal_zone") {
                continue;
            }
            let dir = entry.path();
            if let Some(celsius) = read_millidegrees(&dir.join("temp")) {
                let label = sys::read_capped(&dir.join("type"), 256)
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| name.clone());
                out.push(TempReading { label, celsius });
            }
        }
    }

    // hwmon sensors: /sys/class/hwmon/hwmonN/{name,tempI_input,tempI_label}
    let hwmon = sys_root.join("class").join("hwmon");
    if let Ok(entries) = std::fs::read_dir(&hwmon) {
        let mut devices: Vec<_> = entries.flatten().collect();
        devices.sort_by_key(|e| e.file_name());
        for entry in devices {
            if out.len() >= MAX_TEMPERATURES {
                break;
            }
            let dir = entry.path();
            let device = sys::read_capped(&dir.join("name"), 256)
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| entry.file_name().to_string_lossy().into_owned());
            for i in 1..=16 {
                if out.len() >= MAX_TEMPERATURES {
                    break;
                }
                if let Some(celsius) = read_millidegrees(&dir.join(format!("temp{}_input", i))) {
                    let label = sys::read_capped(&dir.join(format!("temp{}_label", i)), 256)
                        .map(|t| t.trim().to_string())
                        .filter(|t| !t.is_empty())
                        .unwrap_or_else(|| format!("{} temp{}", device, i));
                    out.push(TempReading { label, celsius });
                }
            }
        }
    }

    out
}

fn read_millidegrees(path: &Path) -> Option<f64> {
    let text = sys::read_capped(path, 256)?;
    let milli: i64 = text.trim().parse().ok()?;
    let celsius = milli as f64 / 1000.0;
    // Sensors sometimes report nonsense when absent; keep plausible values.
    if (-40.0..=150.0).contains(&celsius) {
        Some(celsius)
    } else {
        None
    }
}

// ---- processes ------------------------------------------------------------

#[derive(Debug, Clone)]
struct ProcStat {
    pid: u32,
    comm: String,
    state: String,
    utime: u64,
    stime: u64,
    threads: u64,
    rss_pages: u64,
}

#[derive(Debug, Clone)]
struct ProcSnapshot {
    stat: ProcStat,
    rss_bytes: u64,
    command: String,
}

fn snapshot_processes(proc_root: &Path) -> HashMap<u32, ProcSnapshot> {
    let mut out: HashMap<u32, ProcSnapshot> = HashMap::new();
    let entries = match std::fs::read_dir(proc_root) {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_PROCESSES {
            break;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let pid: u32 = match name.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let dir = entry.path();
        let stat_text = match sys::read_capped(&dir.join("stat"), 8192) {
            Some(t) => t,
            None => continue,
        };
        let stat = match parse_proc_stat(&stat_text) {
            Some(s) if s.pid == pid => s,
            _ => continue,
        };
        let rss_bytes = sys::read_capped(&dir.join("status"), 16 * 1024)
            .and_then(|t| parse_status_rss(&t))
            .unwrap_or_else(|| stat.rss_pages.saturating_mul(PAGE_BYTES));
        let command = read_command(&dir, &stat.comm);
        out.insert(
            pid,
            ProcSnapshot {
                stat,
                rss_bytes,
                command,
            },
        );
    }
    out
}

fn read_command(dir: &Path, comm: &str) -> String {
    if let Some(raw) = sys::read_capped(&dir.join("cmdline"), 1024) {
        // cmdline separates arguments with NUL bytes, and arguments can
        // contain newlines; both become spaces so tables stay readable.
        let cleaned: String = raw
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let trimmed = cleaned.trim();
        if !trimmed.is_empty() {
            return truncate_chars(trimmed, 80);
        }
    }
    // Empty cmdline means a kernel thread, shown like ps shows it.
    format!("[{}]", comm)
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max.saturating_sub(3)).collect();
        format!("{}...", cut)
    }
}

/// Parse /proc/<pid>/stat. The comm field is parenthesized and may contain
/// spaces and parentheses, so fields are split after the last ')'.
fn parse_proc_stat(text: &str) -> Option<ProcStat> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close <= open {
        return None;
    }
    let pid: u32 = text[..open].trim().parse().ok()?;
    let comm = text[open + 1..close].to_string();
    let rest: Vec<&str> = text[close + 1..].split_whitespace().collect();
    // rest[0] is field 3 (state). utime is field 14, stime 15,
    // num_threads 20, rss 24.
    let get = |field: usize| -> Option<u64> { rest.get(field - 3).and_then(|v| v.parse().ok()) };
    Some(ProcStat {
        pid,
        comm,
        state: rest.first().copied().unwrap_or("?").to_string(),
        utime: get(14).unwrap_or(0),
        stime: get(15).unwrap_or(0),
        threads: get(20).unwrap_or(1),
        rss_pages: get(24).unwrap_or(0),
    })
}

fn parse_status_rss(text: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

fn build_processes(
    before: &HashMap<u32, ProcSnapshot>,
    after: &HashMap<u32, ProcSnapshot>,
    elapsed_secs: f64,
    cores: usize,
) -> Vec<ProcessInfo> {
    let mut out: Vec<ProcessInfo> = Vec::new();
    for (pid, snap) in after {
        let cpu_percent = match before.get(pid) {
            Some(prev) if elapsed_secs > 0.0 => {
                let delta = (snap.stat.utime + snap.stat.stime)
                    .saturating_sub(prev.stat.utime + prev.stat.stime);
                delta as f64 / TICKS_PER_SECOND / elapsed_secs * 100.0
            }
            _ => 0.0,
        };
        out.push(ProcessInfo {
            pid: *pid,
            name: snap.stat.comm.clone(),
            command: snap.command.clone(),
            cpu_percent,
            cpu_share_percent: cpu_percent / cores.max(1) as f64,
            rss_bytes: snap.rss_bytes,
            threads: snap.stat.threads,
            state: snap.stat.state.clone(),
        });
    }
    out
}

/// Plain words for a process state letter, for renderers.
pub fn state_label(state: &str) -> &'static str {
    match state {
        "R" => "running",
        "S" => "sleeping",
        "D" => "waiting on storage",
        "Z" => "zombie (finished, waiting to be collected)",
        "T" => "stopped",
        "I" => "idle",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str = "cpu  1000 20 500 8000 100 0 50 0 0 0\ncpu0 500 10 250 4000 50 0 25 0 0 0\ncpu1 500 10 250 4000 50 0 25 0 0 0\nintr 123\n";
    const STAT_LATER: &str = "cpu  1200 20 600 8500 150 0 60 0 0 0\ncpu0 600 10 300 4250 75 0 30 0 0 0\ncpu1 600 10 300 4250 75 0 30 0 0 0\nintr 200\n";

    #[test]
    fn parses_stat_and_counts_cores() {
        let s = parse_stat(STAT).unwrap();
        assert_eq!(s.cores, 2);
        assert_eq!(s.total.user, 1000);
        assert_eq!(s.total.idle, 8000);
    }

    #[test]
    fn cpu_percentages_from_delta() {
        let a = parse_stat(STAT).unwrap();
        let b = parse_stat(STAT_LATER).unwrap();
        let info = cpu_info(&a, &b, Some("Test CPU".into()), 2, 250);
        // Total delta 860 ticks, busy delta 310.
        assert!((info.busy_percent - 36.0).abs() < 1.0);
        assert!((info.iowait_percent - 5.8).abs() < 0.5);
        assert_eq!(info.cores, 2);
    }

    #[test]
    fn parses_meminfo() {
        let text = "MemTotal:       16384000 kB\nMemFree:         1024000 kB\nMemAvailable:    8192000 kB\nBuffers:          512000 kB\nCached:          4096000 kB\nSwapTotal:       4194304 kB\nSwapFree:        3145728 kB\n";
        let m = parse_meminfo(text).unwrap();
        assert_eq!(m.total_bytes, 16384000 * 1024);
        assert_eq!(m.available_bytes, 8192000 * 1024);
        assert_eq!(m.swap_used_bytes, (4194304 - 3145728) * 1024);
        assert!((m.available_percent() - 50.0).abs() < 0.1);
    }

    #[test]
    fn meminfo_without_total_is_none() {
        assert!(parse_meminfo("MemFree: 100 kB\n").is_none());
    }

    #[test]
    fn parses_loadavg_and_uptime() {
        let l = parse_loadavg("1.52 1.20 0.90 3/512 12345\n").unwrap();
        assert_eq!(l.one, 1.52);
        assert_eq!(l.running, 3);
        assert_eq!(l.total_tasks, 512);
        assert_eq!(parse_uptime("123456.78 987654.32\n"), Some(123456));
        assert!(parse_loadavg("garbage").is_none());
    }

    #[test]
    fn parses_cpuinfo() {
        let text = "processor\t: 0\nmodel name\t: AMD Ryzen 7 5800X\nprocessor\t: 1\nmodel name\t: AMD Ryzen 7 5800X\n";
        let (model, cores) = parse_cpuinfo(text);
        assert_eq!(model.as_deref(), Some("AMD Ryzen 7 5800X"));
        assert_eq!(cores, Some(2));
    }

    #[test]
    fn parses_pressure() {
        let text = "some avg10=1.23 avg60=0.50 avg300=0.10 total=12345\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        assert_eq!(parse_pressure_some_avg10(text), Some(1.23));
    }

    #[test]
    fn parses_proc_stat_with_tricky_comm() {
        // comm contains spaces and a parenthesis.
        let text = "1234 (my (odd) proc) S 1 1234 1234 0 -1 4194304 100 0 0 0 500 100 0 0 20 0 8 0 1000 1000000 2500";
        let s = parse_proc_stat(text).unwrap();
        assert_eq!(s.pid, 1234);
        assert_eq!(s.comm, "my (odd) proc");
        assert_eq!(s.state, "S");
        assert_eq!(s.utime, 500);
        assert_eq!(s.stime, 100);
        assert_eq!(s.threads, 8);
        assert_eq!(s.rss_pages, 2500);
    }

    #[test]
    fn parses_status_rss() {
        let text = "Name:\tfoo\nVmRSS:\t  204800 kB\nThreads:\t4\n";
        assert_eq!(parse_status_rss(text), Some(204800 * 1024));
        assert_eq!(parse_status_rss("Name:\tfoo\n"), None);
    }

    #[test]
    fn process_cpu_math() {
        let mut before = HashMap::new();
        let mut after = HashMap::new();
        let snap = |utime: u64, stime: u64| ProcSnapshot {
            stat: ProcStat {
                pid: 7,
                comm: "worker".into(),
                state: "R".into(),
                utime,
                stime,
                threads: 2,
                rss_pages: 100,
            },
            rss_bytes: 1024,
            command: "worker --fast".into(),
        };
        before.insert(7, snap(100, 0));
        after.insert(7, snap(200, 50));
        // 150 ticks = 1.5 CPU-seconds over 1 second on 4 cores.
        let procs = build_processes(&before, &after, 1.0, 4);
        assert_eq!(procs.len(), 1);
        assert!((procs[0].cpu_percent - 150.0).abs() < 0.1);
        assert!((procs[0].cpu_share_percent - 37.5).abs() < 0.1);
    }

    fn mem(available_pct: u64, swap_used_pct: u64) -> MemoryInfo {
        let total = 16_000_000_000u64;
        let swap_total = 4_000_000_000u64;
        MemoryInfo {
            total_bytes: total,
            available_bytes: total * available_pct / 100,
            used_bytes: total - total * available_pct / 100,
            cached_bytes: 0,
            swap_total_bytes: swap_total,
            swap_used_bytes: swap_total * swap_used_pct / 100,
        }
    }

    #[test]
    fn assess_calm_machine_is_comfortable() {
        let cpu = CpuInfo {
            model: None,
            cores: 8,
            busy_percent: 12.0,
            user_percent: 8.0,
            system_percent: 4.0,
            iowait_percent: 0.5,
            sample_ms: 250,
        };
        let load = LoadInfo {
            one: 0.5,
            five: 0.4,
            fifteen: 0.3,
            running: 1,
            total_tasks: 300,
        };
        let temps = vec![TempReading {
            label: "cpu".into(),
            celsius: 55.0,
        }];
        let (verdict, notes) = assess(
            Some(&cpu),
            Some(&mem(60, 5)),
            Some(&load),
            None,
            &temps,
            Some(3600),
            8,
        );
        assert_eq!(verdict, "Comfortable");
        assert!(notes.iter().all(|n| n.level == NoteLevel::Good));
    }

    #[test]
    fn assess_busy_machine_says_look() {
        let cpu = CpuInfo {
            model: None,
            cores: 4,
            busy_percent: 96.0,
            user_percent: 80.0,
            system_percent: 10.0,
            iowait_percent: 2.0,
            sample_ms: 250,
        };
        let load = LoadInfo {
            one: 6.0,
            five: 5.5,
            fifteen: 4.0,
            running: 6,
            total_tasks: 400,
        };
        let temps = vec![TempReading {
            label: "cpu".into(),
            celsius: 92.0,
        }];
        let (verdict, notes) = assess(
            Some(&cpu),
            Some(&mem(5, 80)),
            Some(&load),
            None,
            &temps,
            Some(3600),
            4,
        );
        assert_eq!(verdict, "Worth a look");
        assert!(notes.iter().any(|n| n.text.contains("Swap is")));
        assert!(notes.iter().any(|n| n.text.contains("92 C")));
        assert!(notes.iter().any(|n| n.text.contains("waiting its turn")));
    }

    #[test]
    fn assess_missing_data_still_reads() {
        let (verdict, notes) = assess(None, None, None, None, &[], None, 4);
        assert_eq!(verdict, "Busy but coping");
        assert_eq!(notes.len(), 1);
    }

    #[test]
    fn human_uptime_formats() {
        assert_eq!(human_uptime(45), "45s");
        assert_eq!(human_uptime(754), "12m 34s");
        assert_eq!(human_uptime(5 * 3600 + 180), "5h 03m");
        assert_eq!(human_uptime(3 * 86_400 + 4 * 3600 + 720), "3 days 4h 12m");
    }

    #[test]
    fn collect_from_fixture_tree() {
        let dir = tempfile::tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        let sys_root = dir.path().join("sys");
        std::fs::create_dir_all(proc_root.join("42")).unwrap();
        std::fs::create_dir_all(sys_root.join("class").join("thermal").join("thermal_zone0"))
            .unwrap();
        std::fs::write(proc_root.join("stat"), STAT).unwrap();
        std::fs::write(
            proc_root.join("meminfo"),
            "MemTotal: 16384000 kB\nMemAvailable: 8192000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
        )
        .unwrap();
        std::fs::write(proc_root.join("loadavg"), "0.50 0.40 0.30 1/100 999\n").unwrap();
        std::fs::write(proc_root.join("uptime"), "7200.0 10000.0\n").unwrap();
        std::fs::write(
            proc_root.join("cpuinfo"),
            "processor : 0\nmodel name : Fixture CPU\nprocessor : 1\nmodel name : Fixture CPU\n",
        )
        .unwrap();
        std::fs::write(
            proc_root.join("42").join("stat"),
            "42 (fixture) S 1 42 42 0 -1 0 10 0 0 0 100 50 0 0 20 0 3 0 100 1000000 1000",
        )
        .unwrap();
        std::fs::write(proc_root.join("42").join("status"), "VmRSS: 51200 kB\n").unwrap();
        std::fs::write(proc_root.join("42").join("cmdline"), "fixture\0--serve\0").unwrap();
        let zone = sys_root.join("class").join("thermal").join("thermal_zone0");
        std::fs::write(zone.join("type"), "cpu-thermal\n").unwrap();
        std::fs::write(zone.join("temp"), "55000\n").unwrap();

        let report = collect_from(
            &proc_root,
            &sys_root,
            &VitalsOptions {
                top: 5,
                sample_ms: 0,
            },
        );
        assert_eq!(report.cpu.as_ref().unwrap().cores, 2);
        assert_eq!(
            report.cpu.as_ref().unwrap().model.as_deref(),
            Some("Fixture CPU")
        );
        assert_eq!(report.memory.as_ref().unwrap().total_bytes, 16384000 * 1024);
        assert_eq!(report.uptime_seconds, Some(7200));
        assert_eq!(report.temperatures.len(), 1);
        assert_eq!(report.temperatures[0].celsius, 55.0);
        assert_eq!(report.top_memory.len(), 1);
        assert_eq!(report.top_memory[0].name, "fixture");
        assert_eq!(report.top_memory[0].command, "fixture --serve");
        assert_eq!(report.top_memory[0].rss_bytes, 51200 * 1024);
        assert_eq!(report.verdict, "Comfortable");
    }

    #[test]
    fn collect_from_empty_tree_is_graceful() {
        let dir = tempfile::tempdir().unwrap();
        let report = collect_from(
            &dir.path().join("no-proc"),
            &dir.path().join("no-sys"),
            &VitalsOptions {
                top: 5,
                sample_ms: 0,
            },
        );
        assert!(report.cpu.is_none());
        assert!(report.memory.is_none());
        assert!(!report.unavailable.is_empty());
        assert!(!report.verdict.is_empty());
    }
}
