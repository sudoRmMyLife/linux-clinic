# Linux Clinic

[![crates.io](https://img.shields.io/crates/v/clinic.svg)](https://crates.io/crates/clinic) [![downloads](https://img.shields.io/crates/d/clinic.svg)](https://crates.io/crates/clinic) [![docs.rs](https://docs.rs/clinic/badge.svg)](https://docs.rs/clinic) [![CI](https://github.com/sudoRmMyLife/linux-clinic/actions/workflows/ci.yml/badge.svg)](https://github.com/sudoRmMyLife/linux-clinic/actions/workflows/ci.yml) [![license](https://img.shields.io/crates/l/clinic.svg)](LICENSE)

**Take your penguin to the vet.** 🐧

Linux Clinic is a Linux health check and system cleaner. It examines your machine, explains each problem in plain language, and offers safe fixes. One checkup runs **63 checks**, gives a **0 to 100 health score**, and names the reason for every deducted point.

Current release: **1.0.1**. Check IDs, the config format, and JSON reports (`schema_version` 1) are stable.

> **Safe to run:** open source (MIT), no telemetry, no account, and no network calls in the app. The checkup only reads. Every fix shows its exact commands and asks first. Deletions go to trash with restore metadata, most fixes can be undone, and permanent fixes are labeled before they run. The app runs as you, with `sudo` requested per command only when needed. Release downloads include SHA-256 checksums and build provenance attestations, and the installer verifies the checksum before installing. See [Safety](#safety) and [SECURITY.md](SECURITY.md).

![Linux Clinic demo: a checkup, fix previews with exact commands, score improvements, an undo, and the read-only tools browser](docs/demo.gif)

## Install

One line, no sudo. This installs one binary to `~/.local/bin`:

```bash
curl -fsSL https://linux-clinic.vercel.app/install.sh | sh
clinic
```

Prefer to inspect it first? Read [install.sh](install.sh).

Other options:

```bash
cargo install clinic
```

- **GitHub releases:** static musl tarballs for x86_64 and aarch64, plus `.deb` and `.rpm` packages, from [Releases](https://github.com/sudoRmMyLife/linux-clinic/releases). Verify a tarball with `sha256sum -c clinic-*.tar.gz.sha256`, or check its provenance with `gh attestation verify clinic-*.tar.gz --repo sudoRmMyLife/linux-clinic`.
- **Arch:** the PKGBUILD in [packaging/aur/](packaging/README.md) is ready, but AUR submission is pending while registration is closed. Build locally with `makepkg -si` for now.
- **Build packages:** see [packaging/README.md](packaging/README.md).

Supported families: Arch, Debian and Ubuntu, Fedora, SUSE, and Alpine, with pacman, apt, dnf, zypper, and apk awareness. CI runs the test suite and a live checkup in Debian, Ubuntu, Arch, Fedora, openSUSE, and Alpine containers.

## Quick start

```bash
clinic               # interactive checkup
clinic check         # text report
clinic check --json  # machine-readable report
clinic fix <id>      # preview, then apply one fix
clinic fix <id> --dry-run
clinic fix --all-safe
clinic undo          # reverse the last applied fix
clinic demo          # explore with demo data, changes nothing
```

In the TUI, use `↑↓` or `jk` to move, `Tab` to switch panes, `Enter` to preview a fix, `u` to undo, `r` to rescan, `t` for tools, `?` for help, and `q` to quit.

Share your score:

```bash
clinic check --flex  # one-line summary
clinic card          # shareable clinic-card.svg
clinic card --badge  # small clinic-badge.svg for a README
clinic card --term   # text card
```

```text
🐧 Linux Clinic 54/100 Sluggish on Arch Linux | Disk 15/25 Boot 12/20 Svc 16/20 Junk 0/15 Hyg 6/10 Fresh 5/10 | 25.6 GB reclaimable | linux-clinic.vercel.app
```

For a README badge, run `clinic card --badge`, then paste:

```markdown
[![Linux Clinic health score](clinic-badge.svg)](https://github.com/sudoRmMyLife/linux-clinic)
```

Rerun it after a checkup to refresh the score. For PNG, use `rsvg-convert clinic-card.svg -o clinic-card.png`.

![Linux Clinic score card: 54 out of 100, Sluggish, with category bars and top findings](docs/card.svg)

## Health score

The score starts at 100. Deductions are weighted by area:

| Area | Points |
|---|---:|
| Disk pressure | 25 |
| Boot time | 20 |
| Failed services | 20 |
| Reclaimable junk | 15 |
| Hygiene | 10 |
| Package freshness | 10 |

Every deduction states its reason, for example: `Journal is 4.2 GB (cap 500 MB) -6.0`. No mystery numbers and no manufactured urgency.

## What it checks

Cleaners delete files. A doctor diagnoses first.

| Area | Examples |
|---|---|
| **Disk** | Journal and package caches, Docker images and build cache, idle dev artifacts, cache hogs, old kernels, trash, core dumps, large forgotten files, filesystem and inode pressure, deleted files still held open, SMART and RAID health, filesystem errors, and broken log rotation rules. |
| **Boot** | Slow services with safe-to-disable verdicts, stale `/etc/fstab` and crypttab entries, dead firmware boot entries, broken tmpfiles rules, missing kernel modules or early-boot images, and unsafe crypttab key permissions. |
| **Services** | Failed units with likely fixes, enabled services whose program is gone, timers and scheduled jobs that will never run, dead login autostart entries, repeated out-of-memory kills, and reboot-required state. |
| **Hygiene and packages** | SSH, GnuPG, credential, swap, and privileged-file permissions, world-writable files, expiring TLS certificates, exposed ports and firewall state, PATH and DNS problems, account, sudo, PAM, sysusers, and login-config errors, weak SSH server settings, kernel safety switches, Secure Boot and disk encryption, battery and temperature problems, broken timezone or clock settings, orphan packages, pending updates, unsigned package sources, interrupted package managers, old snaps and flatpak leftovers, and end-of-life distro releases. |

The full catalog, with check IDs and fix behavior, is in [CHECKS.md](CHECKS.md).

## Read-only tools

These tools explain local system state. They change nothing and make no network calls.

```bash
clinic vitals    # current machine health
clinic logs      # recent errors, grouped with hints
clinic net       # listening ports, connections, firewall, DNS
clinic space     # where disk space went
clinic boot      # last boot and where time went
clinic services  # running services, explained
clinic packages  # installed packages, orphans, updates
clinic users     # login accounts and admin rights
clinic hardware  # model, CPU, memory, storage, graphics, wear, battery
clinic history   # score trend across checkups
clinic jobs      # timers, cron, anacron, and at jobs
clinic env       # shell, PATH, and startup files
clinic startup   # login autostart entries
clinic bundle    # paste-ready support report with private details omitted
```

`bundle` omits account names, process command lines, log message text, and network addresses, and shortens home paths. See [docs/tools.md](docs/tools.md).

All fifteen reports support `--json`: `check` plus the fourteen tools above. The contract is documented in [docs/JSON.md](docs/JSON.md). A CI score gate can be one line:

```bash
clinic check --json | jq -e '.score.total >= 80'
```

## Configuration and docs

Configuration lives at `~/.config/linux-clinic/config.toml`. It controls thresholds, ignored checks, score weights, protected paths, and the trash directory. The older `~/.config/clinic/config.toml` is still read when present.

```bash
clinic config         # show effective settings
clinic config --init  # create a starter file
clinic completions bash
```

Shell completions are available for bash, zsh, and fish, and ship with native packages. The manual page is [docs/clinic.1](docs/clinic.1), also installed by native packages and release tarballs.

Full handbook: [linux-clinic.vercel.app/docs](https://linux-clinic.vercel.app/docs)

## Safety

- **Dry-run first.** Fixes show exact commands before running. Bulk fixes preview every change before asking.
- **Trash, not deletion.** Deletions keep restore metadata. The only permanent removal is emptying trash older than 30 days, after asking and warning.
- **Undo where possible.** Applied fixes enter an undo log. Permanent treatments, such as vacuuming old journal entries or cleaning package caches, ask first, warn clearly, and are recorded honestly. Failed steps roll back completed steps where possible.
- **Documents stay untouched.** The clinic works on caches, logs, build artifacts, packages, and services. Protected paths are refused.
- **No whole-process root.** It runs as your user and requests `sudo` per command.
- **Local only.** No telemetry, no account, no network calls.

Verification routes for downloads and releases are in [SECURITY.md](SECURITY.md).

## How it compares

Linux Clinic focuses on diagnosis first: plain-language findings, a transparent score with reasons, boot and failed-service analysis, exact-command previews, trash-based deletion with undo, and change tracking between checkups. Cleaning is one treatment, not the whole product.

## Contributing

New checks are the easiest way in. Each check is a self-contained module. Start with [CHECKS.md](CHECKS.md) and [CONTRIBUTING.md](CONTRIBUTING.md), or pick an issue labeled `good first check`.

If Linux Clinic helps your machine, a star helps other Linux users find it.

## License

MIT © Mehdi Rajabi. See [LICENSE](LICENSE).
