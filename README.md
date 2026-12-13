# Linux Clinic

[![crates.io](https://img.shields.io/crates/v/clinic.svg)](https://crates.io/crates/clinic) [![downloads](https://img.shields.io/crates/d/clinic.svg)](https://crates.io/crates/clinic) [![docs.rs](https://docs.rs/clinic/badge.svg)](https://docs.rs/clinic) [![CI](https://github.com/sudoRmMyLife/linux-clinic/actions/workflows/ci.yml/badge.svg)](https://github.com/sudoRmMyLife/linux-clinic/actions/workflows/ci.yml) [![license](https://img.shields.io/crates/l/clinic.svg)](LICENSE)

**Take your penguin to the vet.** 🐧

Linux Clinic is a **Linux health check and system cleaner** that works like a doctor for your computer: it examines your system, explains every problem in plain language, and fixes it safely. Free up disk space on Linux, speed up your Linux boot, clean the systemd journal, prune Docker, find failed systemd services, and see exactly why your health score is what it is: every deducted point names its reason.

**Built to be safe to run:** open source (MIT), no telemetry, no account, and no network calls in the app itself. The checkup only reads. Every fix shows the exact commands first and asks before running, deletions go to the trash with restore metadata, and fixes are undoable, with the few permanent-by-nature ones (like vacuuming old journal entries) labeled and warned about before they run. It runs as you, never as whole-process root: `sudo` is requested per command, only where a fix needs it. Release downloads carry SHA-256 checksums, and the installer verifies them before installing. Full model under [Safety promises](#safety-promises).

![Linux Clinic demo: the checkup at 54/100, two fixes previewed with their exact commands and applied so the score climbs to 56, then 58, one fix undone, then the tools browser lists the fourteen read-only tools](docs/demo.gif)

Install in one line, no sudo, then run `clinic`. The installer downloads the release tarball from GitHub, verifies its SHA-256 checksum, and installs one binary to `~/.local/bin`. Prefer to look before you run? Read [install.sh](install.sh) first, or use Cargo or a release tarball below:

```bash
curl -fsSL https://linux-clinic.vercel.app/install.sh | sh
clinic
```

Or with Cargo: `cargo install clinic`. More options under [Install](#install).

Share your score. `clinic check --flex` prints one line:

```text
🐧 Linux Clinic 54/100 Sluggish on Arch Linux | Disk 15/25 Boot 12/20 Svc 16/20 Junk 0/15 Hyg 6/10 Fresh 5/10 | 25.6 GB reclaimable | linux-clinic.vercel.app
```

Put your score in your own README or dotfiles. `clinic card --badge` writes `clinic-badge.svg`, then paste:

```markdown
[![Linux Clinic health score](clinic-badge.svg)](https://github.com/sudoRmMyLife/linux-clinic)
```

Rerun the command after a checkup to refresh the badge. `clinic card` writes a full shareable report card instead.

If it earns it, a star on the repo helps other Linux folks find it.

One command gives you a full checkup: 63 checks, a 0-100 health score, findings ranked by impact, and safe fixes with dry-run previews and undo. Nothing is ever deleted without showing you the exact commands first, and deletions go to the trash, not the void.

The handbook lives at [linux-clinic.vercel.app/docs](https://linux-clinic.vercel.app/docs): install, first checkup, every command, the safety model, the health score, all checks, configuration, and the JSON contract.

Beyond the checkup, the clinic carries a few more tools: `clinic vitals` explains how the machine is doing right now, `clinic logs` digests recent system errors into plain language and says whether the log rotation rules still name logs that exist, `clinic net` explains what is listening and what is connected, whether the host firewall guards the ports, and whether name lookups (DNS) are configured to work, `clinic space` shows where the disk space went, folder by folder, `clinic boot` explains how the last boot went and where the time went, and whether the startup mount list (/etc/fstab) still names drives that exist, `clinic services` explains what is running and what each service does, `clinic packages` explains what is installed, what it takes up, what is waiting to update, and whether the package sources still verify signatures, `clinic users` explains who can log in and who holds administrator rights, `clinic hardware` explains what the machine is made of and how its parts are holding up: system model, processor, memory, storage, and graphics with the driver in use, plus drive wear, battery health, temperatures and fans, memory errors, and graphics temperature and load, and `clinic history` shows how the machine's health has moved across recorded checkups: score trend, the areas that moved, home growth, with a one-line trend to share, and `clinic jobs` explains what runs on a schedule: systemd timers, cron entries, anacron jobs, and the at queue, each schedule in plain words with the quietly broken jobs named, and `clinic env` explains your shell and search path: PATH folders in order with the risky entries named, shadowed commands, startup files, and the standard variables (only named variables are ever shown; the full environment is never dumped), and `clinic startup` explains what starts when you log in: the autostart entries, what each one runs, which are switched off or belong to another desktop, and the dead entries whose program is gone (entry files are read, never run), and `clinic bundle` gathers the checkup and the tools into one paste-ready support report for a forum post or an issue, with private details left out by construction: no account names, no process command lines, no log message text, no network addresses, home paths shortened (space, boot, services, packages, users, hardware, history, jobs, env, startup, and bundle arrived in 0.4.0). All read-only, all local, no network calls.

The current release is **0.9.0** (2026-12-12) with 59 checks. It adds nine checks for configuration that quietly stops working: kernel drivers that cannot load, sudo rules sudo itself refuses, sign-in stacks naming missing pieces, kernels without a working early-boot image, enabled services that cannot start, kernel settings that never take effect, boot module requests that never load, device rules that never take effect, and encrypted drives that will not unlock. The matching read-only tools carry the same verdicts, so the tool and the checkup read the same result.

## Why a doctor, not just a cleaner?

Cleaners delete files. A doctor diagnoses first. Linux Clinic checks four families of problems:

| Family | What it examines |
|---|---|
| **Disk** | systemd journal size, Docker images/build cache/volumes, dev artifact graveyards (`node_modules`, `target/`, `.venv` in idle projects), `~/.cache` hogs, old kernels, package caches, trash, core dumps, giant forgotten files, filesystem and inode pressure on every writable local filesystem, deleted files still held open by running programs (the space no folder walk can find), drive health from SMART data (failing verdicts, bad sectors, SSD wear), software RAID array health (degraded arrays running without their spare copy, arrays assembled but not running, mismatched blocks from consistency checks), filesystem error records (ext4 errors no repair has cleared, btrfs devices missing or recording corrupted blocks and failed operations); the log rotation rules checked against the files that exist, so a snippet still naming a removed service's log, a missing include or olddir folder, a log claimed by two blocks, or a rotate script naming a helper that was uninstalled is caught before the unrotated log fills the disk |
| **Boot** | `systemd-analyze blame` translated into verdicts: "cups.service adds 6.1s to boot, safe to disable if you have no printer"; the startup mount list (/etc/fstab) checked line by line, so a replaced drive's stale UUID is caught before the next boot stalls on it; the firmware boot entries checked against the loader files on the EFI system partition, so a removed distro's dead entry is caught before the next power-on falls through to the wrong system or lands in the firmware setup; the temporary file rules that create and clean the runtime folders at boot checked line by line, so a snippet still naming a removed service's user, a mistyped mode or age, or a copy source that moved is caught instead of systemd skipping the line in silence; the kernel modules checked against the kernels on disk, so a driver with no build for the running kernel, or none for the newest installed kernel it will break on at the next reboot, is caught while it can still be rebuilt; every kernel in /boot checked for its early-boot image beside it, so a kernel whose image build failed or truncated is caught before the reboot that stops before the root disk is found; the kernel modules requested at boot checked against the running kernel, so a request naming a module this kernel does not have (a typo, a renamed driver, a build that never landed) is caught instead of failing in silence at every boot; the encrypted drives set to unlock at boot (/etc/crypttab) checked against the devices and key paths that exist and the permission bits that keep a key file private, so a replaced drive's stale UUID, a deleted key file, a moved detached header, or a key file other accounts can read is caught before the next boot stalls at a passphrase prompt or drops to an emergency shell |
| **Services** | Failed systemd units with their last error line and a plain-language likely fix; enabled services whose program was uninstalled or moved under a unit file that stayed enabled, named before the next boot or restart fails on it; timers that will never fire (broken unit files, enabled but not running, missing or masked target services); scheduled jobs that never run (cron and anacron commands whose program is gone, schedule lines cron will skip), named with their file and line; login programs that never start because their autostart entries name missing programs (your own dead entry files move to trash, with undo); programs closed because memory ran out in the last 7 days, with the most-closed programs named; reboot-required detection after kernel updates |
| **Hygiene & packages** | SSH and GnuPG key permissions (including a home directory writable by others, which silently breaks SSH key login), credential files other accounts can read (cloud keys, registry logins, database passwords and API tokens left readable, judged by whether other accounts can actually reach them), swap files other accounts can read (swap holds copies of program memory, so a loose swap file is readable memory, tightened to 600 and safe while in use), world-writable files, shared temp folders missing the sticky bit that stops accounts deleting each other's files, TLS certificates expired or inside three weeks of expiry with renewal failing (Let's Encrypt and acme.sh certificates, read for their dates only), listening ports inventory (with risky-port warnings), host firewall state checked against the exposed ports (installed but off, or no firewall tool found), PATH folders that search the current folder or are writable by everyone, name lookup (DNS) settings that cannot work (a dangling resolv.conf, no usable nameserver, the systemd-resolved stub configured while resolved is stopped, localhost missing or misdirected), account files that let the wrong person sign in or lock everyone out (empty passwords, a second root-power account, shared user ids, missing login shells and home folders, no account left that can administer the machine), sudo rules sudo itself refuses (a syntax error visudo names by file and line, a missing rules file, or permissions sudo rejects, each locking the owner out of sudo while the machine otherwise looks fine), sign-in rules (PAM) naming modules or included files that do not exist (a required module gone, a missing common-* include, a stack with no module left that could pass, each failing sign-in even with a correct password), system account rules (sysusers) systemd skips or never reads (a membership line naming an account that does not exist, a fixed id disagreeing with the account already on the machine, a login shell that is gone, a rules file whose name does not end in .conf), account settings that no longer match the machine (an account lookup source whose module was removed, a database line written twice so the first is silently replaced, an empty id range or a mistyped default in login.defs), an SSH server whose settings invite guessing (empty passwords permitted, root password sign-in, key sign-in switched off, host keys readable by other accounts), privileged programs other users can replace or that grant another account's rights from a home or temp folder, the files that decide who is root left readable or changeable by other accounts (password hashes readable by everyone, a writable sudoers or account file, a system file not owned by root), service and schedule files root runs on its own left changeable by other accounts (a writable systemd unit, cron table, or scheduled script, or a writable folder root loads them from), kernel safety switches left off (the kernel log readable by everyone, kernel addresses printed for all, programs able to attach to each other, privileged core dumps allowed, the connection flood guard off, routing redirects accepted), kernel settings written for boot that never take effect (a sysctl line naming a setting this kernel does not have, a malformed line the loader skips, a settings file whose name does not end in .conf so the loader never reads it), a boot chain the firmware does not verify (Secure Boot switched off, or left in setup mode with no keys enrolled), a disk anyone who takes the drive can read (no LUKS encryption layer under the system or home filesystem, or swap on an unencrypted disk), worn laptop batteries, a processor or graphics processor running hot, memory errors the controller recorded, admin-written device rules (udev) whose helper programs are gone or cannot run or whose file name does not end in .rules so the loader never reads them, broken timezone and locale settings, an unsynchronized clock with NTP off, orphan packages, pending updates, package sources that accept unsigned packages (signature checks switched off for a repository or globally), a package manager left unable to work by an interrupted upgrade (packages dpkg lists in a bad state, a leftover pacman lock, dependency problems dnf reports), old snap revisions, unused flatpak runtimes and leftover app data, distro releases past (or near) their support end date |

## The health score, explained

Your score starts at 100. Deductions are weighted by category: disk pressure (25), boot time (20), failed services (20), reclaimable junk (15), hygiene (10), package freshness (10), and **every point deducted states its reason**: "Journal is 4.2 GB (cap 500 MB) −6.0". No mystery numbers, no manufactured urgency. Fix things and watch the score climb. Run `clinic card` to get a shareable SVG report card with your penguin mood and category bars, `clinic card --term` for a text card, `clinic card --badge` for a small README badge (score and mood, with the movement since your last recorded checkup), or `clinic check --flex` for a one-line summary. Need a PNG? `rsvg-convert clinic-card.svg -o clinic-card.png`.

![Linux Clinic score card: 54 out of 100, Sluggish, with category bars and top findings](docs/card.svg)

![Linux Clinic health score badge: 54 out of 100, Sluggish](docs/badge.svg)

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

**GitHub releases:** download the tarball for your architecture from [Releases](https://github.com/sudoRmMyLife/linux-clinic/releases), verify it by hand with `sha256sum -c clinic-*.tar.gz.sha256`, and put `clinic` on your PATH. Releases after 0.9.0 also carry a build provenance attestation: `gh attestation verify clinic-*.tar.gz --repo sudoRmMyLife/linux-clinic` proves the bytes were built by this repo's release workflow from the tagged source. See [SECURITY.md](SECURITY.md) for every verification route.

**Packages (.deb, .rpm, AUR):** package definitions for Debian/Ubuntu, Fedora/RHEL and Arch live in [packaging/](packaging/README.md). The .deb and .rpm are attached to each GitHub release next to the tarballs. The Arch PKGBUILD and .SRCINFO are ready under `packaging/aur/`, but the AUR submission itself is still pending, so Arch users build locally with `makepkg -si` for now. To build a package yourself:

```bash
cargo deb -p clinic          # Debian/Ubuntu, needs cargo-deb
cargo generate-rpm -p crates/clinic-cli # Fedora/RHEL, needs cargo-generate-rpm
```

The current release covers the Arch, Debian/Ubuntu, Fedora, SUSE and Alpine families (pacman/apt/dnf/zypper/apk aware, including old-kernel cleanup rules for each), with the full test suite and a live checkup run in CI containers for Debian, Ubuntu, Arch, Fedora, openSUSE and Alpine. Static musl binaries for x86_64 and aarch64.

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
clinic card --badge # write a README badge (rerun to refresh the score)
clinic card --term  # text card for terminals and chat
clinic demo         # TUI with demo data (changes nothing)
clinic vitals       # how the machine is doing right now, explained
clinic logs         # recent system errors, grouped, each with a hint
clinic net          # listening ports and connections, explained
clinic space        # where the disk space went, folder by folder
clinic boot         # how the last boot went, and where the time went
clinic services     # what is running, and what each service does
clinic packages     # what is installed, biggest first, orphans and updates
clinic users        # who can log in, and who holds the keys
clinic hardware     # what this machine is made of
clinic history      # score trend across checkups, with a shareable flex line
clinic jobs         # what runs on a schedule, each schedule in plain words
clinic env          # your shell and PATH, explained
clinic bundle       # one paste-ready support report, private details left out
clinic config       # show the effective configuration
clinic completions bash # print a shell completion script (bash, zsh, fish)
```

The tools (`vitals`, `logs`, `net`, `space`, `boot`, `services`, `packages`, `users`, `hardware`, `history`, `jobs`, `env`, `startup`, `bundle`) are read-only and make no network calls; they read local system state and explain it. See [docs/tools.md](docs/tools.md) for the full guide.

All fifteen reports print JSON with `--json` (`check`, `vitals`, `logs`, `net`, `space`, `boot`, `services`, `packages`, `users`, `hardware`, `history`, `jobs`, `env`, `startup`, `bundle`) for scripts and CI. Each document carries a `schema_version` (all fifteen at version 1) and follows the written contract in [docs/JSON.md](docs/JSON.md): field meanings, missing-versus-null rules, and what counts as a breaking change. In the 0.3.0 release only the checkup report carried `schema_version`; 0.4.0 carries it on all fifteen. A CI score gate is one line: `clinic check --json | jq -e '.score.total >= 80'`.

A manual page lives at [docs/clinic.1](docs/clinic.1) in this repo: every command and flag, the safety model, configuration, files, and examples. Starting with 0.4.0 it also ships with the native packages and in the release tarballs, so `man clinic` works after a package install. `clinic --help` carries the short version.

Shell completions for bash, zsh, and fish come with the native packages starting with 0.4.0, installed where each shell looks for them. Any install can generate the same scripts: `clinic completions bash > ~/.local/share/bash-completion/completions/clinic`, `clinic completions zsh > ~/.zsh/completions/_clinic` (with that directory on your `fpath`), or `clinic completions fish > ~/.config/fish/completions/clinic.fish`. The scripts are generated from the binary's own command definition, and the copies under [completions/](completions/) that the packages install are pinned to that output by tests, so they cannot drift from the real flags.

In the TUI: `↑↓`/`jk` to move, `Tab` to switch panes, `Enter` to preview a fix, `u` to undo, `r` to rescan, `t` to browse and run the read-only tools, `?` for help, `q` to quit. The header draws your recorded scores as a sparkline ending at the score on screen, with the movement since the previous checkup; `clinic history` tells the full story.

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
