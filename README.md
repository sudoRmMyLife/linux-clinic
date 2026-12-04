# Linux Clinic

**Take your penguin to the vet.** 🐧

Linux Clinic is a **Linux health check and system cleaner** tool that works like a doctor for your computer: it examines your system, explains every problem in plain language, and fixes it safely. Free up disk space on Linux, speed up your Linux boot, clean the systemd journal, prune Docker, find failed systemd services, and see exactly why your health score is what it is: every deducted point names its reason.

![Linux Clinic demo: health score 54, fixes applied one by one, score climbs](docs/demo.gif)

```bash
curl -fsSL https://linux-clinic.vercel.app/install.sh | sh
clinic
```

One command gives you a full checkup: a 0–100 health score, findings ranked by impact, and safe fixes with dry-run previews and undo. Nothing is ever deleted without showing you the exact commands first, and deletions go to the trash, not the void.

## Why a doctor, not just a cleaner?

Cleaners delete files. A doctor diagnoses first. Linux Clinic checks four families of problems:

| Family | What it examines |
|---|---|
| **Disk** | systemd journal size, Docker images/build cache/volumes, dev artifact graveyards (`node_modules`, `target/`, `.venv` in idle projects), `~/.cache` hogs, old kernels, package caches, trash, core dumps, giant forgotten files, filesystem and inode pressure |
| **Boot** | `systemd-analyze blame` translated into verdicts: "cups.service adds 6.1s to boot, safe to disable if you have no printer" |
| **Services** | Failed systemd units with their last error line and a plain-language likely fix; reboot-required detection after kernel updates |
| **Hygiene & packages** | SSH key permissions, world-writable files, listening ports inventory (with risky-port warnings), orphan packages, pending updates |

## The health score, explained

Your score starts at 100. Deductions are weighted by category: disk pressure (25), boot time (20), failed services (20), reclaimable junk (15), hygiene (10), package freshness (10), and **every point deducted states its reason**: "Journal is 4.2 GB (cap 500 MB) −6.0". No mystery numbers, no manufactured urgency. Fix things and watch the score climb. Run `clinic card` to get a shareable SVG report card.

## Install

**One-liner (recommended)**: installs to `~/.local/bin`, no sudo:

```bash
curl -fsSL https://linux-clinic.vercel.app/install.sh | sh
```

**Cargo:** the `clinic` crate is on its way to crates.io. Until it lands there, use the one-liner above or a release binary below.

**GitHub releases:** download the tarball for your architecture from [Releases](https://github.com/sudoRmMyLife/linux-clinic/releases), verify the SHA-256, and put `clinic` on your PATH.

Supports Arch, Debian/Ubuntu, and Fedora families (pacman/apt/dnf aware). Static musl binaries for x86_64 and aarch64.

## Usage

```bash
clinic              # interactive TUI checkup
clinic check        # text report (no changes)
clinic check --json # machine-readable report for scripts/CI
clinic fix <id>     # preview and apply one fix
clinic fix --all-safe
clinic undo         # reverse the last applied fix
clinic card         # write a shareable clinic-card.svg
clinic demo         # TUI with demo data (changes nothing)
```

In the TUI: `↑↓`/`jk` to move, `Enter` to preview a fix, `u` to undo, `r` to rescan, `q` to quit.

Configuration lives at `~/.config/clinic/config.toml` (thresholds, ignored checks, protected paths). See [CHECKS.md](CHECKS.md) for the full check catalog.

## Safety promises

- **Dry-run by default.** Every fix shows the exact commands before anything runs.
- **Deletions go to trash** with restore metadata. Never `rm` (the one exception: emptying trash items older than 30 days, which asks first and says it is permanent).
- **Undo everything.** Each applied fix lands in an undo log; `clinic undo` reverses it. If a step fails mid-fix, completed steps roll back.
- **Never touches your documents.** Only caches, logs, build artifacts, packages and services. Protected paths in config are refused outright.
- **`sudo` per command, never whole-process root.** The clinic itself runs as you.
- **No telemetry, no account, no network.** A single local binary.

## How it compares

| | Linux Clinic | BleachBit | Stacer | Mole (Linux) | TuxCleaner |
|---|---|---|---|---|---|
| Diagnosis with plain-language explanations | ✅ | ❌ | ❌ | Partial | Partial |
| Transparent health score (reasons shown) | ✅ | ❌ | ❌ | Score, no reasons | ❌ (by design) |
| Boot-time analysis with safe-to-disable verdicts | ✅ | ❌ | Partial | ❌ | ❌ |
| Failed-service diagnosis | ✅ | ❌ | ❌ | ❌ | ❌ |
| Disk cleanup (journal, Docker, dev artifacts) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Dry-run preview of exact commands | ✅ | Partial | ❌ | ✅ | ✅ |
| Undo / trash-based deletion | ✅ | ❌ | ❌ | ❌ | Partial |
| Change tracking between checkups | ✅ | ❌ | ❌ | ❌ | ❌ |
| Interface | Rust TUI + CLI | GUI | GUI (unmaintained) | CLI | Rust TUI |

BleachBit is a fine cleaner with 15+ years of history; Mole is excellent on macOS and early on Linux; TuxCleaner is a solid safety-first cleaner. Linux Clinic's bet is different: diagnosis first, cleaning is one treatment among several.

## Contributing

New checks are the easiest way in: each check is one self-contained module. Read [CHECKS.md](CHECKS.md) for the authoring guide and [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow. Issues labeled `good first check` are ready to pick up.

## License

MIT © Mehdi Rajabi. See [LICENSE](LICENSE).
