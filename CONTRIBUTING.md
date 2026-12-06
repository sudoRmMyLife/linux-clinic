# Contributing to Linux Clinic

Thanks for helping take penguins to the vet. 🐧

## The easiest way in: write a check

Each diagnostic check is one self-contained module in `crates/clinic-checks/src/`. Issues labeled **`good first check`** describe a check someone wants; claim one, read [CHECKS.md](CHECKS.md), and open a PR. A good check is small, read-only, explains itself in plain language, and degrades gracefully when its tool is missing.

Ideas waiting for authors: Snap/Flatpak leftovers, EOL distro warning, duplicate big files, dead systemd timers, broken symlinks in `$HOME`, oversized `~/.local/share` apps, DNS sanity, zombie processes.

## Development

```bash
git clone https://github.com/sudoRmMyLife/linux-clinic
cd linux-clinic
cargo test --workspace          # all tests
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
cargo run -p clinic -- demo     # TUI with demo data (safe anywhere)
cargo run -p clinic -- check    # real checkup of your machine (read-only)
```

`clinic check` and `clinic demo` never modify your system. Fixes only run when you explicitly apply them, and even then they go through the executor (dry-run preview, trash-based deletion, undo log).

## Rules of the house

1. **Diagnosis first.** A check explains what is wrong and why it matters before offering any fix. Plain language, specific numbers.
2. **Read-only checks.** Checks never mutate. All mutations go through `clinic-core`'s executor as `FixPlan` steps.
3. **Dry-run and undo.** Every fix previews its exact commands. Deletions go to the trash. If a fix cannot be undone, it says so and requires confirmation.
4. **Degrade gracefully.** Missing tool, odd distro, container without systemd: return `CheckOutcome::skipped(reason)`, never panic.
5. **No network, no telemetry.** The clinic works offline and phones home to nobody.
6. **Tests with fixtures.** Parsers get unit tests with sample output; filesystem checks get temp-dir fixtures. `cargo test` must stay green and clippy clean.
7. **JSON is a contract.** The `--json` documents are a promise to scripts; [docs/JSON.md](docs/JSON.md) writes it down. New fields are additive and carry a serde default, the contract tests in `crates/clinic-core/src/json_contract.rs` and the contract page change in the same commit, and breaking changes bump `schema_version`.
8. **The command line is documented twice, and tests pin both.** A new command or flag updates `docs/clinic.1` in the same commit, and the shell completion scripts under `completions/` are regenerated with `clinic completions <shell>`. The test suite fails until both match the binary.

## Pull requests

- One check (or one fix) per PR keeps review fast.
- Include the check in `all_checks()` and the catalog table in CHECKS.md.
- Run `cargo fmt`, clippy with `-D warnings`, and the full test suite before pushing.

## Reporting bugs

Include your distro (`cat /etc/os-release`), the clinic version (`clinic --version`), and the output of `clinic check --json` for the relevant finding (redact paths you care about). If a fix misbehaved, the undo log at `~/.local/share/clinic/undo.jsonl` shows exactly what ran.
