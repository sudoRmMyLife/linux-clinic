# Changelog

## Unreleased

### Added
- Shell completions for bash, zsh, and fish. The native packages install the scripts where each shell looks for them (`/usr/share/bash-completion/completions/clinic`, the zsh site-functions or vendor-completions directory, and `/usr/share/fish/vendor_completions.d/clinic.fish`), and release tarballs carry them under `completions/`. Any install can also print one: `clinic completions bash`, `clinic completions zsh`, or `clinic completions fish` writes the script to standard output, ready to save in the shell's user completion directory. The scripts are generated from the binary's own command definition, so commands, flags, and the shell argument itself complete correctly, and the copies the packages install are pinned to that generated output by tests: a command or flag change fails the suite until the scripts are regenerated. An unsupported shell name is rejected with the list of valid ones.
- A written JSON contract: `docs/JSON.md` now documents all four `--json` documents (check, vitals, logs, net) field by field, with the missing-versus-null rules, enum values, sort orders, and what counts as a breaking change. The vitals, logs, and net documents gained the `schema_version` field the checkup report already had (all four are at version 1), log groups gained `first_seen_unix` and `last_seen_unix` so scripts get real timestamps instead of display text, and every `generated_at` now uses the same RFC 3339 UTC format with the trailing Z. Contract tests pin the exact key set of every object, the enum spellings, and the rule that JSON written before these fields existed still loads. Vitals parsers also reject non-finite numbers now, so a malformed load or pressure reading can never turn into a null where scripts expect a number.
- A manual page: `man clinic` now works with the native packages, and the page lives at `docs/clinic.1` in the repo. It covers every command and flag, the safety model (preview first, trash instead of deletion, undo, permanent steps that ask and warn), the configuration file and its settings, the files the clinic keeps, environment variables, examples including a CI score gate, and exit statuses. Release tarballs carry `clinic.1` next to the binary. Two guards keep the page honest: a test fails when a command or flag is missing from it or its header names an old version, and CI renders it with groff on every push. `clinic --help` also gained the long description. Issue templates (bug report, new check request, feature request) and a pull request checklist joined the repo, asking for the version, distro, and JSON output that make reports reproducible.
- Distro coverage for the SUSE and Alpine families: openSUSE (Leap and Tumbleweed), SLES and Alpine are now detected as their own families with zypper and apk awareness. The packages check covers the zypper and apk caches (the clean fix asks first and warns, like the other families), zypper's unneeded packages, and pending updates from `zypper list-updates` and `apk version`, both read from local data only. The reboot check now compares the installed kernel on SUSE (rpm kernel packages against the running kernel, flavor suffix handled) and Alpine (`linux-*` packages against the running kernel) and only speaks up when a strictly newer kernel is installed. Locale guidance names the openSUSE route (`glibc-locale`, no locale-gen step), and Alpine is exempt from the generated-locale judgment because musl does not generate locales the glibc way. CI now runs the full test suite plus a real checkup in containers for Debian, Ubuntu, Arch, Fedora, openSUSE Tumbleweed and Alpine, asserting the detected family in the JSON report each time.
- Old-kernel cleanup now covers the SUSE and Alpine families. On SUSE, where several kernel versions live side by side, the check keeps the two newest of each flavor plus the running kernel (the same set SUSE's own purge-kernels keeps by default), honors kernels pinned in `multiversion.kernels` (including `oldest` and explicit version pins), matches the running kernel through the rpm build number that uname drops, and removes each old kernel together with its extra, optional, and header packages at the same version. Shared build packages (`kernel-devel`, `kernel-syms`, `kernel-source`) go only when their version is removable for every flavor, so a kept flavor never loses its headers. The fix names every package in one `zypper remove` command, asks first, and warns that removed kernels cannot be restored. On Alpine, apk replaces a kernel flavor in place on upgrade, so old versions never pile up; instead the check reports when more than two kernel flavors (such as `linux-lts`, `linux-virt`, and `linux-stable`) are installed, with their sizes and the running flavor named, and leaves the choice to the user, exactly like Arch. The score reason now says "1 removable old kernel" instead of "kernels" on every family.
- Native packages: the repo now carries package definitions for Debian/Ubuntu (.deb, via cargo-deb), Fedora/RHEL (.rpm, via cargo-generate-rpm) and Arch (an AUR PKGBUILD under `packaging/aur/`). Every format installs the same payload (`/usr/bin/clinic`, license, docs) under the package name `linux-clinic`, with `smartmontools` as an optional recommendation for the drive health check. CI builds the .deb and .rpm on every push, and release builds attach both to the GitHub release next to the tarballs. Build instructions and the AUR publishing steps live in `packaging/README.md`.
- New `smart-health` check: reads each drive's own SMART health diary with `smartctl` and translates the failure predictors into plain words. It flags a drive whose built-in health test says FAILED, measures that crossed the maker's warning line (including dips in the past), reallocated, pending, and uncorrectable sectors, SSD and NVMe write-life wear (percentage used, spare blocks running low, critical warnings decoded), unrecovered data errors, and drives running hot. Evidence from one drive combines into a single finding with capped points, so several weak signals cannot outscore one strong one, and every point names its reason. Report only: no software repairs a wearing drive, so the finding says to back up now and plan the replacement, with the exact `smartctl` command to watch the trend. Reading drive data usually needs administrator access; without it, or without `smartctl` installed, the check skips with that exact reason instead of guessing. Virtual disks have no SMART diary and are not examined.
- New `time-locale` check: examines the time and language settings every program quietly trusts. It flags a timezone link pointing at a zone file that no longer exists (programs fall back to UTC without saying so), `/etc/timezone` disagreeing with `/etc/localtime`, a clock that is not synchronized while no NTP service runs (the fix turns NTP on with `timedatectl set-ntp true`, asks first, warns that the first correction can step the clock, and undo turns NTP back off), a hardware clock kept in local time (a Low note, because dual-boot machines sometimes set that deliberately), and a configured locale that was never generated, which is what makes programs print "Cannot set LC_ALL" warnings and fall back to the C locale. Locale matching is lenient about codeset spelling (`en_US.UTF-8` matches the generated `en_US.utf8`), the C and POSIX locales are never flagged, and a missing `/etc/localtime` alone raises nothing, so containers stay quiet. Timezone and locale findings are report only with the exact command for the distro family, because those choices belong to the user.

### Fixed
- The reboot check no longer cries wolf. On SUSE it compared the rpm version (which ends in a build number, such as 6.4.0-150600.23.7.1) with the uname version (which drops that number), so a machine running its newest kernel was told a reboot was pending; the build number is now recognized as the same kernel. On Debian, another flavor of the running version (linux-image-6.8.0-45-lowlatency next to the running 6.8.0-45-generic) counted as a newer kernel; flavors of one version now compare as the same kernel. A custom running kernel newer than every packaged one also stays quiet on Debian and Fedora instead of reading as a stale boot, Fedora's "package kernel is not installed" line on minimal installs is no longer mistaken for a version, and on SUSE and Alpine only a newer version of the running flavor asks for a reboot.
- Debian old-kernel cleanup now treats flavors of one version as one kernel. The fallback is the newest older version with all its flavors kept together, and the shared header package of a version is purged only when every flavor of that version is removed, so a kept fallback flavor never loses the headers its module builds need. Before, flavor names could sort one flavor of the fallback version into the removable set and take the shared headers with it.
- The restart and timer-start fixes are offered only when the unit name is safe to pass to systemctl as an argument. A name systemctl could read as an option (mount units such as -.mount start with a dash) keeps its finding but gets manual guidance instead of an automatic fix that would fail or misfire.

## 0.3.0 (2026-12-05)

### Added
- New `timers` check: finds scheduled jobs that silently never happen. It flags timers whose unit file systemd refused to load (enabled on paper, dead in practice), timers that are enabled but not running (the fix starts the timer, asks first, warns that a persistent timer can run a missed job right away, and undo stops it again), timers waiting with no next run scheduled that have never fired, and timers that fire a service which does not exist or is masked. Deliberate states stay quiet: disabled and static timers, masked timers, and one-shot timers that already elapsed are not flagged, and a failed timer is reported by the failed-units check, not twice. Broken unit files and missing or masked targets are report only, with the exact commands to inspect them, because the right repair is a deliberate edit the clinic should not guess at.
- New `battery-health` check: compares the charge your battery holds on a full charge today with the capacity it was designed for, and reports wear in plain words when health drops below 80 percent (below 60 percent it warns that shutdowns without warning get likely). It reads the kernel battery figures directly (watt-hours where available, milliamp-hours otherwise), mentions the charge cycle count and battery model when the hardware reports them, and flags a battery that reports its own health as failed even when the capacity reading still looks fine. Report only: worn cells do not recover, so the finding explains the numbers and the replacement call instead of offering a software fix. Machines without a battery skip the check quietly, and peripheral batteries such as a wireless mouse are ignored.
- New `app-packages` check: old snap revisions kept for rollback (removed one by one after you confirm, with a warning that rollback to them ends), flatpak runtimes nothing installed depends on anymore (reported with the `flatpak uninstall --unused` command, which makes the final dependency call itself), and personal data folders left behind by uninstalled flatpak apps (moved to the trash, never deleted outright). Systems without snap or flatpak skip the check quietly.
- New `distro-eol` check: warns when your distro release has stopped receiving security updates, and again 90 days before support ends so the upgrade can be planned instead of rushed. It reads the `SUPPORT_END` date from your own os-release file when the distro ships one, and otherwise uses built-in support end dates for Ubuntu, Pop!_OS, Debian, Fedora, Linux Mint, RHEL and its clones, CentOS, openSUSE Leap, and Alpine. Rolling releases pass quietly, a release newer than the built-in data is treated as supported (the clinic never declares a new release dead), and anything without data is skipped with a plain reason. Report only: a release upgrade is a deliberate, backed-up job, so the finding explains the usual in-place upgrade route instead of offering an automatic fix.

- Published on crates.io: `cargo install clinic` now works.

### Changed
- The `old-kernels` check now treats a kernel as the whole set of packages it really is. On Debian and Ubuntu the cleanup purges each old kernel's module and header packages together with its image (the modules are where most of the space sits), and the finding reports how much space the removal frees, from the package database. The selection is stricter too: only kernels older than the running one can be removed, one fallback always stays, and a newer kernel that is installed but waiting for a reboot is never touched; the finding says so and suggests rebooting to start using it. Fedora now names the exact versions `dnf remove --oldinstallonly` would remove and their combined size, and the running kernel is protected even when it is not among the two newest. Arch lists each kernel flavor with its installed size. Every removal asks first and warns plainly that purged kernels cannot be restored.
- The installer no longer needs any version lookup on the normal path: releases now also carry a version-less asset (`clinic-<target>.tar.gz`), and `install.sh` fetches it through one fixed `releases/latest/download` URL. If that shortcut is unavailable (older releases), the installer falls back to resolving the version from the release page redirect and fetching the versioned asset. The GitHub API is never called, so API rate limits on shared IP addresses cannot break an install. Checksum verification is unchanged and still fails closed.

## 0.2.0 (2026-12-04)

### Added
- `clinic vitals`: processor, memory, swap, load, uptime, pressure, temperatures, and top processes, with a plain-language overall read. Reads procfs and sysfs only; missing sensors or restricted procfs are reported as unavailable instead of failing.
- `clinic logs`: recent system errors from the journal (falling back to `/var/log` files, then `dmesg`), grouped so repeats count once, each group with a sample line, a plain-language hint, and a suggested command that is printed, never run.
- `clinic net`: listening ports and active connections from the kernel socket tables, named by process where possible, each listener with an expected or worth-a-look read and the reason. Sends no network traffic and does no name lookups.
- `clinic config` shows the effective configuration (files loaded, ignored checks, trash directory, scaled score weights, thresholds); `clinic config --init` writes a starter file and migrates legacy settings instead of overwriting them. A global `--config PATH` flag selects a specific file. All three new tools accept `--json` for scripts.
- Shareable score flex: `clinic card` SVG now shows the penguin mood, per-category score bars, and top findings with point badges.
- `clinic card --term`: compact text card for terminals and chat (color on a TTY, plain when piped). `clinic card --out <path>` picks the file.
- `clinic check --flex`: one-line score summary for social posts.
- `clinic card --demo` and `clinic check --demo`: share output from demo data, for screenshots and samples. Nothing is scanned or saved.
- `clinic fix --dry-run` prints the exact commands a fix would run and changes nothing. An unknown fix id now suggests the closest current id.

### Changed
- TUI layout rebuilt for every terminal size from 40x12 up: tiered headers, scrollable diagnosis, preview, and help with pinned action lines, pane focus with Tab, and severity markers that stay distinct without color. The penguin now has a face for every mood.
- Checks run in parallel, and a check that panics is reported as skipped instead of ending the checkup.
- Score reasons always add up to the category deduction after the cap.
- Journal vacuum and package-cache cleaning ask first, with a plain warning that removed material cannot be restored.
- Config loading now layers the legacy `~/.config/clinic/config.toml` under `~/.config/linux-clinic/config.toml` instead of using only one of them. A malformed file is skipped with a warning instead of discarding the other file's settings, and unknown score weight keys are named in a warning.
- Config typos now fail loudly instead of being silently ignored, and implausible threshold values are rejected with a plain message.
- The listening-ports check now covers UDP services too, and the failed-units check includes failed user services. Restart fixes are only offered for unit types that can actually restart.
- The score is floored instead of rounded, so any real deduction moves it below 100, and reports say how many checks could not run.
- Machine-facing runs (`--json`, `--flex`, card) no longer walk the home directory to save a snapshot.
- Report text is stripped of terminal control characters, and tool output is parsed in the C locale so localized systems report the same findings.

### Fixed
- The executor refuses safe plans that contain irreversible steps, empty plans, and trash or chmod targets outside the safe areas.
- Undo restores files that were trashed with sudo, and keeps the remaining restore actions recorded if a step fails.
- Fix records are written atomically; if recording fails, the fix rolls back.
- `fix --all-safe` prints every exact preview before asking.
- Debian kernel ordering is numeric-aware, risky-port findings no longer duplicate across address families, and finding ids no longer collide for same-named caches or build folders.
- The installer requires the checksum file and a checksum tool, and verifies the tarball contains the binary before installing.
- A missing or relative HOME no longer turns the filesystem root into "home": the clinic refuses to scan or change anything until a real home directory is known.
- Trash previews name the real trash directory, trash slots are claimed atomically so parallel runs cannot collide, and command steps may only run an allowlist of system tools.
- Docker space figures use Docker's decimal units, a project whose dependencies were installed recently is no longer counted as idle, a readable `.ssh` directory with tight keys is no longer flagged, and sticky directories are not counted as world-writable holes.
- Core dumps only deduct points when they are old, the journal only deducts when it is over its cap, and boot blame only offers to disable services that are actually enabled.
- Piped output ends quietly instead of panicking, `--all-safe` exits nonzero when a fix fails, and the TUI says plainly when a terminal is too small to use.

## 0.1.1 (2026-12-04)

- Small copy fixes across the CLI output, TUI, docs, and installer. No behavior changes.

## 0.1.0 (2026-12-04)

First release. Take your penguin to the vet. 🐧

### Added
- Interactive TUI checkup (ratatui): penguin header, health score with
  category breakdown, findings grouped by family, diagnosis pane, fix
  preview modal, undo, rescan. Works at 80×24, respects `NO_COLOR`.
- `clinic check` text report and `--json` machine-readable report.
- `clinic fix <id>` and `clinic fix --all-safe` with dry-run previews and
  confirmation prompts.
- `clinic undo`: reverse the last applied fix from the undo log.
- `clinic card`: shareable SVG report card (score, mood, top findings).
- `clinic demo`: full TUI with fabricated data; fixes are simulated.
- Transparent 0–100 health score: weighted categories (disk pressure 25,
  boot 20, failed services 20, reclaimable junk 15, hygiene 10, package
  freshness 10), every deduction carries a human reason.
- 16 diagnostic checks across disk, boot, services, hygiene and packages:
  disk pressure, journal size, Docker space, dev artifact graveyards,
  cache hogs, old kernels, package cache/orphans/updates, trash, core
  dumps, giant old files, boot blame with safe-to-disable verdicts,
  failed units with likely-fix hints, reboot-required, SSH permissions,
  world-writable files, listening ports.
- Safe fix executor: trash-based deletion with freedesktop restore
  metadata, JSONL undo log, per-command sudo, rollback on failure,
  protected-path refusal.
- Change tracking: each checkup snapshots score, home directory growth,
  enabled services and listening ports; the next report diffs against it.
- Distro awareness for Arch, Debian and Fedora families (pacman/apt/dnf).
- Config at `~/.config/clinic/config.toml`: thresholds, ignored checks,
  protected paths.
- `install.sh` one-liner installer (checksum-verified, no sudo), GitHub
  Actions CI (fmt/clippy/test) and musl release builds for x86_64/aarch64.
