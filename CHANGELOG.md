# Changelog

## 0.1.1 (2026-12-04)

- Copy pass: removed em dashes from all user-facing text (CLI output, TUI, docs, installer). No behavior changes.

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
