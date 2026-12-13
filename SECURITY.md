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
