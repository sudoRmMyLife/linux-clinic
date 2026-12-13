# Security and safety

Linux Clinic is open source under the MIT license. The app itself makes no
network calls: no telemetry, no account, no update check. It has no network
dependencies at all, which you can verify in the crate manifests. The only
download in the install flow is the release tarball from GitHub, and the
installer verifies its SHA-256 checksum before installing.

How it treats your system:

- The checkup and the read-only tools only read. Looking changes nothing.
- Every fix shows the exact commands first and asks before running.
  `clinic fix <id> --dry-run` prints them and changes nothing.
- Deletions go to the trash with restore metadata, never straight to the
  void. The one permanent deletion, emptying trash items older than
  30 days, asks first and says it is permanent.
- Fixes are undoable through `clinic undo`. A small number of treatments
  are permanent by nature (vacuuming old journal entries, emptying old
  trash, cleaning package caches); those are labeled and warned about
  before they run, and recorded honestly in the undo log.
- It runs as you, never as whole-process root. `sudo` is requested per
  command, only where a fix needs it.
- Your documents are never touched. Protected paths in the configuration
  are refused outright.
- Private details stay out of shared reports by construction: the support
  bundle carries no account names, no process command lines, no log
  message text, and no network addresses.

Reporting a problem: open an issue on GitHub, or write to the address on
the maintainer profile. If a fix ever behaves differently from its
preview, that is a bug worth reporting with the preview text attached.

## Verifying a download yourself

You do not have to trust the one-line installer. Alternatives, strongest
first:

1. Build from source: `cargo install clinic` compiles the published crate
   on your machine. The dependency list is short (serde, toml, clap,
   ratatui, crossterm, and a few small helpers) and pinned by the
   committed Cargo.lock. No network, TLS, or HTTP library is in the tree.
2. Check the release tarball by hand: download the tarball and its
   `.sha256` file from the GitHub release, then run
   `sha256sum -c clinic-*.tar.gz.sha256` before extracting.
3. Check where the bytes came from: releases built after 0.9.0 carry a
   GitHub build provenance attestation. With the GitHub CLI:
   `gh attestation verify clinic-*.tar.gz --repo sudoRmMyLife/linux-clinic`
   proves the file was built by this repository's release workflow from
   the tagged source, not uploaded from someone's laptop.
4. Read the installer before running it: it is a short POSIX shell script
   in this repository (install.sh), downloads only from github.com over
   HTTPS, verifies the checksum, and installs one file to ~/.local/bin.

Dependencies are audited in CI on every push (cargo audit against the
RustSec advisory database), and Dependabot watches both the crates and
the GitHub Actions used to build releases. The full test suite runs in
containers for Debian, Ubuntu, Arch, Fedora, openSUSE, and Alpine.
