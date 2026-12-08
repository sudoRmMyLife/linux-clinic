# Linux Clinic

[![crates.io](https://img.shields.io/crates/v/clinic.svg)](https://crates.io/crates/clinic) [![downloads](https://img.shields.io/crates/d/clinic.svg)](https://crates.io/crates/clinic) [![docs.rs](https://docs.rs/clinic/badge.svg)](https://docs.rs/clinic) [![CI](https://github.com/sudoRmMyLife/linux-clinic/actions/workflows/ci.yml/badge.svg)](https://github.com/sudoRmMyLife/linux-clinic/actions/workflows/ci.yml)

**Take your penguin to the vet.** 🐧

Linux Clinic is a **Linux health check and system cleaner** tool that works like a doctor for your computer: it examines your system, explains every problem in plain language, and fixes it safely. Free up disk space on Linux, speed up your Linux boot, clean the systemd journal, prune Docker, find failed systemd services, and see exactly why your health score is what it is: every deducted point names its reason.

![Linux Clinic demo: the TUI checkup at 54/100, two fixes previewed and applied so the score climbs to 59, one fix undone, then the tools browser lists the thirteen read-only tools](docs/demo.gif)

```bash
curl -fsSL https://linux-clinic.vercel.app/install.sh | sh
clinic
```

One command gives you a full checkup: 26 checks, a 0-100 health score, findings ranked by impact, and safe fixes with dry-run previews and undo. Nothing is ever deleted without showing you the exact commands first, and deletions go to the trash, not the void.

The handbook lives at [linux-clinic.vercel.app/docs](https://linux-clinic.vercel.app/docs): install, first checkup, every command, the safety model, the health score, all checks, configuration, and the JSON contract.

Beyond the checkup, the clinic carries a few more tools: `clinic vitals` explains how the machine is doing right now, `clinic logs` digests recent system errors into plain language, `clinic net` explains what is listening and what is connected, and whether the host firewall guards the ports, `clinic space` shows where the disk space went, folder by folder, `clinic boot` explains how the last boot went and where the time went, `clinic services` explains what is running and what each service does, `clinic packages` explains what is installed, what it takes up, and what is waiting to update, `clinic users` explains who can log in and who holds administrator rights, `clinic hardware` explains what the machine is made of: system model, processor, memory, storage, and graphics with the driver in use, and `clinic history` shows how the machine's health has moved across recorded checkups: score trend, the areas that moved, home growth, with a one-line trend to share, and `clinic jobs` explains what runs on a schedule: systemd timers, cron entries, anacron jobs, and the at queue, each schedule in plain words with the quietly broken jobs named, and `clinic env` explains your shell and search path: PATH folders in order with the risky entries named, shadowed commands, startup files, and the standard variables (only named variables are ever shown; the full environment is never dumped), and `clinic bundle` gathers the checkup and the tools into one paste-ready support report for a forum post or an issue, with private details left out by construction: no account names, no process command lines, no log message text, no network addresses, home paths shortened (space, boot, services, packages, users, hardware, history, jobs, env, and bundle are new on main, next release). All read-only, all local, no network calls.

The current release is **0.3.0** (2026-12-05) with 20 checks. Main is a little ahead of it: SUSE and Alpine coverage, SMART drive health, time and locale sanity, a host firewall check, native .deb and .rpm packages, a man page, and a written JSON contract are merged and ship in the next weekly release. Where this README describes those, it says so.

## Why a doctor, not just a cleaner?

Cleaners delete files. A doctor diagnoses first. Linux Clinic checks four families of problems:

| Family | What it examines |
|---|---|
| **Disk** | systemd journal size, Docker images/build cache/volumes, dev artifact graveyards (`node_modules`, `target/`, `.venv` in idle projects), `~/.cache` hogs, old kernels, package caches, trash, core dumps, giant forgotten files, space and inode pressure on every writable local filesystem, deleted files still held open by running programs (the space no folder walk can find; new on main, next release), drive health from SMART data (failing verdicts, bad sectors, SSD wear; new on main, next release) |
| **Boot** | `systemd-analyze blame` translated into verdicts: "cups.service adds 6.1s to boot, safe to disable if you have no printer" |
| **Services** | Failed systemd units with their last error line and a plain-language likely fix; timers that will never fire (broken unit files, enabled but not running, missing or masked target services); programs closed because memory ran out in the last 7 days, with the most-closed programs named (new on main, next release); reboot-required detection after kernel updates |
| **Hygiene & packages** | SSH key permissions, world-writable files, listening ports inventory (with risky-port warnings), host firewall state checked against the exposed ports (installed but off, or no firewall tool found; new on main, next release), PATH folders that search the current folder or are writable by everyone (new on main, next release), worn laptop batteries, broken timezone and locale settings, an unsynchronized clock with NTP off (new on main, next release), orphan packages, pending updates, old snap revisions, unused flatpak runtimes and leftover app data, distro releases past (or near) their support end date |

## The health score, explained

Your score starts at 100. Deductions are weighted by category: disk pressure (25), boot time (20), failed services (20), reclaimable junk (15), hygiene (10), package freshness (10), and **every point deducted states its reason**: "Journal is 4.2 GB (cap 500 MB) −6.0". No mystery numbers, no manufactured urgency. Fix things and watch the score climb. Run `clinic card` to get a shareable SVG report card with your penguin mood and category bars, `clinic card --term` for a text card, or `clinic check --flex` for a one-line summary. Need a PNG? `rsvg-convert clinic-card.svg -o clinic-card.png`.

![Linux Clinic score card: 54 out of 100, Sluggish, with category bars and top findings](docs/card.svg)

## Install

**One-liner (recommended)**: installs to `~/.local/bin`, no sudo:

```bash
curl -fsSL https://linux-clinic.vercel.app/install.sh | sh
```

**Cargo:**

```bash
cargo install clinic
```

Builds from source; needs a Rust toolchain. The crate lives at [crates.io/crates/clinic](https://crates.io/crates/clinic).

**GitHub releases:** download the tarball for your architecture from [Releases](https://github.com/sudoRmMyLife/linux-clinic/releases), verify the SHA-256, and put `clinic` on your PATH.

**Packages (.deb, .rpm, AUR):** package definitions for Debian/Ubuntu, Fedora/RHEL and Arch live in [packaging/](packaging/README.md). Starting with the next weekly release, the .deb and .rpm are attached to the GitHub release next to the tarballs; the 0.3.0 release predates them. The Arch PKGBUILD and .SRCINFO are ready under `packaging/aur/`, but the AUR submission itself is still pending, so Arch users build locally with `makepkg -si` for now. To build a package yourself:

```bash
cargo deb -p clinic          # Debian/Ubuntu, needs cargo-deb
cargo generate-rpm -p crates/clinic-cli # Fedora/RHEL, needs cargo-generate-rpm
```

The 0.3.0 release covers the Arch, Debian/Ubuntu and Fedora families (pacman/apt/dnf aware). Main adds the SUSE and Alpine families (zypper/apk aware, including old-kernel cleanup rules for both), with the full test suite and a live checkup run in CI containers for Debian, Ubuntu, Arch, Fedora, openSUSE and Alpine; that coverage ships in the next release. Static musl binaries for x86_64 and aarch64.

## Usage

```bash
clinic              # interactive TUI checkup
clinic check        # text report (saves a local snapshot for change tracking)
clinic check --json # machine-readable report for scripts/CI
clinic fix <id>     # preview and apply one fix
clinic fix <id> --dry-run # print the exact commands, change nothing
clinic fix --all-safe
clinic undo         # reverse the last applied fix
clinic check --flex # one-line score summary to share
clinic card         # write a shareable clinic-card.svg
clinic card --term  # text card for terminals and chat
clinic demo         # TUI with demo data (changes nothing)
clinic vitals       # how the machine is doing right now, explained
clinic logs         # recent system errors, grouped, each with a hint
clinic net          # listening ports and connections, explained
clinic space        # where the disk space went, folder by folder (new on main)
clinic boot         # how the last boot went, and where the time went (new on main)
clinic services     # what is running, and what each service does (new on main)
clinic packages     # what is installed, biggest first, orphans and updates (new on main)
clinic users        # who can log in, and who holds the keys (new on main)
clinic hardware     # what this machine is made of (new on main)
clinic history      # score trend across checkups, with a shareable flex line (new on main)
clinic jobs         # what runs on a schedule, each schedule in plain words (new on main)
clinic env          # your shell and PATH, explained (new on main)
clinic bundle       # one paste-ready support report, private details left out (new on main)
clinic config       # show the effective configuration
clinic completions bash # print a shell completion script (bash, zsh, fish)
```

The tools (`vitals`, `logs`, `net`, `space`, `boot`, `services`, `packages`, `users`, `hardware`, `history`, `jobs`, `env`, `bundle`) are read-only and make no network calls; they read local system state and explain it. See [docs/tools.md](docs/tools.md) for the full guide.

All fourteen reports print JSON with `--json` (`check`, `vitals`, `logs`, `net`, `space`, `boot`, `services`, `packages`, `users`, `hardware`, `history`, `jobs`, `env`, `bundle`) for scripts and CI. On main, each document carries a `schema_version` (all fourteen at version 1) and follows the written contract in [docs/JSON.md](docs/JSON.md): field meanings, missing-versus-null rules, and what counts as a breaking change. In the 0.3.0 release only the checkup report carries `schema_version`, and there are no `space`, `boot`, `services`, `packages`, `users`, `hardware`, `history`, `jobs`, `env`, or `bundle` commands yet; all of it arrives in the next release. A CI score gate is one line: `clinic check --json | jq -e '.score.total >= 80'`.

A manual page lives at [docs/clinic.1](docs/clinic.1) in this repo: every command and flag, the safety model, configuration, files, and examples. Starting with the next release it also ships with the native packages and in the release tarballs, so `man clinic` works after a package install. `clinic --help` carries the short version.

Shell completions for bash, zsh, and fish come with the native packages starting with the next release, installed where each shell looks for them. Any install can generate the same scripts: `clinic completions bash > ~/.local/share/bash-completion/completions/clinic`, `clinic completions zsh > ~/.zsh/completions/_clinic` (with that directory on your `fpath`), or `clinic completions fish > ~/.config/fish/completions/clinic.fish`. The scripts are generated from the binary's own command definition, and the copies under [completions/](completions/) that the packages install are pinned to that output by tests, so they cannot drift from the real flags.

In the TUI: `↑↓`/`jk` to move, `Tab` to switch panes, `Enter` to preview a fix, `u` to undo, `r` to rescan, `t` to browse and run the read-only tools, `?` for help, `q` to quit.

Configuration lives at `~/.config/linux-clinic/config.toml` (thresholds, ignored checks, score weights, protected paths, trash directory). The older `~/.config/clinic/config.toml` path is still read when present and layered under the new file, so existing setups keep working. `clinic config` shows the effective settings and `clinic config --init` creates a starter file with every option explained (migrating legacy settings instead of replacing them). See [docs/tools.md](docs/tools.md#configuration) and [CHECKS.md](CHECKS.md) for the full check catalog.

## Safety promises

- **Dry-run first.** Every fix shows the exact commands before anything runs, and `clinic fix --dry-run` prints them without applying. Bulk fixes show every preview before asking.
- **Deletions go to trash** with restore metadata. Never `rm` (the one exception: emptying trash items older than 30 days, which asks first and says it is permanent).
- **Undo what can be undone, say so when it cannot.** Each applied fix lands in an undo log; `clinic undo` reverses it. A small number of treatments are permanent by nature (vacuuming old journal entries, emptying old trash, cleaning package caches); those always ask first, carry a warning, and are recorded honestly in the undo log. If a step fails mid-fix, completed steps roll back.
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
