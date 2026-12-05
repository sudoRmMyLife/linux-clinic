# Linux Clinic roadmap

Linux Clinic aims to be the one tool Linux users keep installed: a doctor for the checkup, and a small knife of read-only tools around it (`vitals`, `logs`, `net`), all explaining the system in plain language. Trust is the core: explain first, fix safely, undo always, no telemetry.

## What "complete" means (the v1.0 bar)

Linux Clinic is complete when a stranger can install it, trust it with their system, and get real value without reading the source. Concretely:

1. **Safety, always**: every fix dry-runs first, shows the exact command, moves files to trash, and can be undone. No fix ships without a test proving the undo path. Zero known false-positive deletions.
2. **Check coverage**: disk, boot, services, junk, hygiene, freshness, plus snap/flatpak leftovers, end-of-life distro warnings, old kernels, journal size, orphaned packages per distro, failed timers, SMART disk health, battery health, timezone/locale sanity. Every check explains itself in plain words.
3. **Distro coverage**: Arch, Debian/Ubuntu, Fedora families fully; openSUSE and Alpine basics; graceful "generic checks only" elsewhere. CI runs the test suite against container images of each family.
4. **Distribution**: crates.io (`cargo install clinic`), AUR package, .deb and .rpm, install script, GitHub releases for x86_64 + aarch64. Versioned releases with changelogs.
5. **Docs**: man page, a docs section on the site, CONTRIBUTING, issue templates. Every check documented: what it looks at, why it matters, what the fix does.
6. **Stability promise**: JSON output schema versioned and stable from 1.0; config file for thresholds and ignored checks; no telemetry ever.

## Cadence

- **Daily** (small, steady): triage new issues and launch comments, fix one small thing or advance one roadmap item, keep CI green. Progress lands in the evening digest, not as noise during the workday.
- **Weekly**: one release if there is anything user-visible; changelog written for humans.
- **Milestones**: 0.2 fixes complete in TUI + config file (done: full TUI fix flow with preview, confirmation, undo, and rescan; config file with ignored checks, score weights, and trash directory; new tools `vitals`, `logs`, `net`; shareable score card) · 0.3 new checks (snap/flatpak done: old snap revisions, unused flatpak runtimes, leftover app data; end-of-life distro warnings done: SUPPORT_END from os-release first, built-in dates for the major families, 90-day early warning; kernels done: module and header packages purged with images, sizes from the package database, a newer kernel waiting for a reboot is never removed; battery health done: full-charge capacity against design capacity, worn below 80 percent, battery-reported failures flagged, report only; failed timers done: timers that will never fire (broken unit files, enabled but not running with a start fix and stop undo, no next run scheduled, missing or masked target services), deliberate states quiet, failed timers stay with the failed-units check; timezone/locale sanity done: dangling timezone links, /etc/timezone disagreement, unsynchronized clock with NTP off (fix turns NTP on with a stop undo), hardware clock in local time, configured locales that were never generated, containers and C locales quiet; SMART disk health done: per-drive findings from smartctl JSON evidence (failing verdicts, crossed maker warning lines, defect sectors, SSD and NVMe write-life wear, spare blocks, temperature), points capped per drive, report only with backup and replacement guidance, missing tool and missing administrator access skip with the exact reason; 0.3 complete) · 0.4 distro coverage + packaging (packaging definitions done: .deb via cargo-deb and .rpm via cargo-generate-rpm metadata in the clinic crate, an AUR PKGBUILD with .SRCINFO under packaging/aur/, CI builds both packages on every push and release builds attach them to the GitHub release, build and publishing steps in packaging/README.md; crates.io done in 0.3.0; distro coverage done: SUSE and Alpine families detected with zypper/apk package coverage (cache, unneeded packages, pending updates), SUSE and Alpine reboot detection, locale guidance per family with Alpine exempt from the glibc locale judgment, and a per-family container CI matrix (Debian, Ubuntu, Arch, Fedora, openSUSE Tumbleweed, Alpine) running the full test suite plus a live checkup that asserts the detected family; old-kernel cleanup done for the new families: SUSE keeps the two newest per flavor plus the running kernel and honors multiversion.kernels pins, removing each old kernel with its module and header packages, and Alpine reports extra kernel flavors like Arch since apk replaces versions in place; remaining: the AUR submission itself, which needs the maintainer's AUR account) · 1.0 stability promise.

## Quality standard for every change

- Tests pass, clippy clean with warnings denied, binary verified by running it.
- A new check needs: plain-language explanation, a fix or an honest "no safe fix", and a test.
- Launch feedback becomes GitHub issues within a day; nothing gets lost in comment threads.
- Releases only from green CI; checksums published; install script tested after each release.
