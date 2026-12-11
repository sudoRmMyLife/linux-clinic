# Check authoring guide

A check is a small read-only examination that produces zero or more **findings**. Each finding explains a problem in plain language, states its cost, deducts health-score points with a reason, and may offer a **fix plan**. This guide walks through writing one.

## Anatomy

Create `crates/clinic-checks/src/my_check.rs`:

```rust
use clinic_core::sys;
use clinic_core::{
    Check, CheckContext, CheckOutcome, Deduction, Family, Finding, FixPlan,
    FixStep, Impact, ScoreCategory, Severity, Safety,
};

pub struct MyCheck;

impl Check for MyCheck {
    fn id(&self) -> &'static str {
        "my-check" // stable; users reference it in config ignore lists
    }

    fn family(&self) -> Family {
        Family::Disk // Disk | Boot | Services | Hygiene | Packages
    }

    fn run(&self, ctx: &CheckContext) -> CheckOutcome {
        // 1. Gather evidence (read-only). Missing tool -> skip, never panic.
        let out = match sys::run_capture("some-tool", &["--flag"]) {
            Some(o) if o.success => o,
            _ => return CheckOutcome::skipped("some-tool unavailable"),
        };

        // 2. Decide: clean, or findings?
        let bytes = parse_something(&out.stdout);
        if bytes < 100 * 1024 * 1024 {
            return CheckOutcome::clean();
        }

        // 3. Diagnose in plain language, with numbers.
        let finding = Finding::new(
            "my-check-finding",        // stable id; `clinic fix <id>` uses it
            self.id(),
            Family::Disk,
            format!("Something is {}", sys::human_bytes(bytes)),
            "What it is, why it matters, what the fix does. Specific numbers \
             beat adjectives.".to_string(),
            Severity::Low,
        )
        .with_impact(Impact::bytes(bytes))
        .with_deduction(Deduction::new(
            ScoreCategory::ReclaimableJunk,
            2.0,
            format!("Something is {}", sys::human_bytes(bytes)),
        ))
        .with_fix(FixPlan::new(
            "Clean the something",
            Safety::Safe,
            vec![FixStep::Trash {
                paths: vec![ctx.home.join(".cache/something")],
                sudo: false,
                description: "Move the something cache to trash".into(),
            }],
        ));
        CheckOutcome::findings(vec![finding])
    }
}
```

Then register it: add `pub mod my_check;` and a `Box::new(...)` entry in `crates/clinic-checks/src/lib.rs`, plus a row in the catalog below.

## Rules

- **Read-only.** Never write, delete, or execute state-changing commands in a check. Describe the treatment as a `FixPlan`; the executor applies it.
- **Degrade gracefully.** `sys::run_capture` returns `None` when a binary is missing. Turn that into `CheckOutcome::skipped("reason")`. Containers, non-systemd inits, and odd distros are normal.
- **Plain language.** "Your printer service adds 6s to boot and you have no printer", not "cups.service: 6.123s". Every finding answers: what, why it matters, what happens if I fix it.
- **Honest deductions.** Points deducted must carry a reason string a user can verify. Scale points with impact and cap them sensibly (a single finding rarely deserves more than 5-6 points; categories cap automatically).
- **Fix safety.** `Safety::Safe` = reversible and low-risk (trash moves, cache cleans through trash, chmod). `Safety::Confirm` = service changes, kernel removal, anything irreversible. The executor refuses a `Safe` plan that contains an irreversible step, and `fix --all-safe` prints every preview before asking. Prefer `FixStep::Trash` over commands that delete. Commands that change system state should provide an `undo` step when one exists; when none exists, the plan must be `Confirm` with a warning that says what cannot be undone.
- **Respect config.** Honor `ctx.config.thresholds`, `ctx.config.is_protected(path)`, and never touch paths outside known-junk locations.
- **Bound your scans.** Cap directory depth, cap finding counts, skip symlinks. A checkup should finish in seconds.
- **Test it.** Parsers get fixture-string tests. Filesystem checks get temp-dir fixtures (see `artifacts.rs` and `ssh_perms.rs`). Sparse files (`File::set_len`) fake big files cheaply.

## Fix steps reference

| Step | Use for | Undo |
|---|---|---|
| `FixStep::Trash { paths, sudo, .. }` | Deleting junk (caches, artifacts, dumps) | Automatic (restore from trash) |
| `FixStep::Chmod { path, mode, sudo, .. }` | Permission fixes. With `sudo: true` the target must be a regular file and the new mode may only remove permission bits, never add any (the SSH host key tightening is the case this exists for). One addition is allowed because it only restricts: a directory writable by everyone gaining the sticky bit, with the new mode exactly the old mode plus that bit (the shared temp folder repair) | Automatic (old mode recorded) |
| `FixStep::Command { program, args, sudo, undo, .. }` | Package/service/journal operations | Provide `undo` when an inverse exists |
| `FixStep::EmptyTrashOld { .. }` | Emptying old trash only | Irreversible; must be `Safety::Confirm` |

## Score categories

Weights below are the defaults. Users can rebalance them with
`[score_weights]` in the config file (keys: `disk-pressure`, `boot`,
`failed-services`, `reclaimable-junk`, `hygiene`, `package-freshness`);
weights are relative shares scaled to the 0 to 100 score, and a weight
of 0 stops that category from affecting the score while its findings
and reasons still show. See [docs/tools.md](docs/tools.md#configuration).

| Category | Weight | For |
|---|---|---|
| `DiskPressure` | 25 | Filesystem/inode fullness, drive health |
| `Boot` | 20 | Boot time and slow units |
| `FailedServices` | 20 | Failed units, programs closed for memory |
| `ReclaimableJunk` | 15 | Space that safe fixes can reclaim |
| `Hygiene` | 10 | Permissions, exposed ports, risky state |
| `PackageFreshness` | 10 | Pending updates, orphans, reboot pending |

Users can override weights in `~/.config/linux-clinic/config.toml` under `[score_weights]` with keys `disk-pressure`, `boot`, `failed-services`, `reclaimable-junk`, `hygiene`, and `package-freshness`. The total is scaled back to 0-100, and listed deduction reasons always add up to the category deduction after the cap.

## Catalog

| Check id | Family | Examines |
|---|---|---|
| `disk-pressure` | Disk | Space and inode pressure on every writable local filesystem: root and home by name, the rest by mount point (a full /var, a data drive out of inodes, a memory-backed /tmp at the brim), inode findings carrying the file-slot counts. Read-only mounts (snap images sit at 100% by design), network mounts, container layers, and tiny memory filesystems stay out; stacked mounts report the filesystem on top, and one filesystem mounted several ways reports once |
| `deleted-open` | Disk | Deleted files that running programs still hold open: space no folder walk can find, with the holding programs, the largest deleted files, and the exact restart command for services (report only; other users' programs need administrator access to inspect, stated plainly) |
| `journal-size` | Disk | systemd journal size → vacuum |
| `docker-space` | Disk | Docker dangling images, build cache, volumes |
| `dev-artifacts` | Disk | Idle `node_modules`/`target`/`.venv` graveyards |
| `cache-hogs` | Disk | Oversized `~/.cache` subdirectories |
| `old-kernels` | Disk | Old kernels with their module and header packages. Debian keeps the running kernel plus the newest older version with all its flavors (shared headers stay while any flavor of that version is kept) and never removes a newer kernel waiting for a reboot; Fedora and SUSE keep the two newest plus the running one (SUSE also honors `multiversion.kernels` pins); Arch and Alpine report extra kernel flavors only, since the clinic will not choose which kernel you boot |
| `smart-health` | Disk | Drive health from SMART data: failing verdicts, crossed maker warning lines, reallocated, pending and uncorrectable sectors, SSD and NVMe write-life wear, low spare blocks, drive temperature. One capped finding per drive (report only; needs `smartctl`, and reading drive data usually needs administrator access, stated plainly when missing) |
| `packages` | Packages | Package cache, orphans, pending updates |
| `package-trust` | Packages | Package sources that accept unsigned packages, read from the source configuration of the detected family: apt `trusted=yes` (one-line and deb822) and the global `Acquire::AllowInsecureRepositories` and `APT::Get::AllowUnauthenticated` switches (last value wins across apt.conf.d), dnf/zypper `gpgcheck=0` on an enabled repository plus a global `gpgcheck=0` in dnf.conf [main], and pacman `SigLevel` carrying `Never` or `TrustAll`. Commented lines, disabled repositories, `repo_gpgcheck=0`, pacman's default `DatabaseOptional`, and HTTP mirrors stay quiet; Alpine reads as verified because apk always verifies and has no trust switch. Report only with the exact setting, file, and replacement, because removing a bypass before the repository key is installed breaks its updates. `clinic packages` carries the same summary as a `trust` object in its report, and the support bundle counts the unsigned sources |
| `app-packages` | Packages | Old snap revisions, unused flatpak runtimes, leftover flatpak app data |
| `distro-eol` | Packages | Release past (or near) its support end date; no security updates (report only) |
| `trash` | Disk | Trash size and age → empty old items |
| `core-dumps` | Disk | systemd core dumps |
| `giant-files` | Disk | Giant untouched files (report only) |
| `boot-blame` | Boot | Slow boot units with safe-to-disable verdicts |
| `fstab` | Boot | The startup mount list (/etc/fstab) judged against the devices and folders that exist: a drive the boot mounts that is missing without a `nofail` (the next boot can stall or drop to emergency mode), missing swap, a mount folder that does not exist, a bind mount whose source is gone, duplicate mount points, and lines mount cannot read. `nofail` and `noauto` entries may name absent drives, network mounts are judged on their local folder only, and a mount point mounted right now proves its device. Report only with the exact repair commands: the clinic does not edit /etc/fstab, because a wrong edit there can stop the machine from booting. `clinic boot` carries the same summary |
| `boot-entries` | Boot | The firmware boot entries (BootOrder and the Boot#### variables under /sys/firmware/efi/efivars) judged against the loader files on their EFI system partitions: an entry pointing at a loader file that is not there (High when no entry the firmware would try points at a loader that exists, so the next power-on can land in the firmware setup; Medium for a dead first entry the firmware falls through, which on a dual-boot machine starts the other system; Low for later dead entries) and boot order references to entries that do not exist (Low). Only provable states score: an entry is judged only when it is active, listed in the boot order, and its partition GUID matches an EFI system partition mounted right now, with the loader looked for on that partition the way the firmware reads FAT (case-insensitive); entries on unmounted disks, network entries, inactive entries, and unreadable entries never score, and a machine without UEFI firmware, an unmounted variable store, an unreadable boot order, and containers skip with the reason named. Report only with the exact `efibootmgr` and boot loader reinstall commands: the clinic writes no firmware variables and no boot loader files, because a wrong move in either place can strand a machine that currently boots. `clinic boot` carries the same summary as a `boot_entries` object in its JSON contract document, and the support bundle carries the fault count in its boot section |
| `failed-units` | Services | Failed units + likely fixes |
| `timers` | Services | Timers that will never fire: broken unit files, enabled but not running, no next run scheduled, or firing a missing or masked service. Starting a stopped timer is offered with a stop undo; the rest are report only |
| `autostart` | Services | Login programs that never start: autostart entries whose program (or `TryExec` check program) does not exist, read through the same classification `clinic startup` reports, so the tool and the check never disagree. Only proven dead entries score: switched-off entries, entries limited to another desktop, replaced copies, and program paths that cannot be judged stay quiet. A dead entry in your own autostart folder is offered a move to trash (asks first; undo restores the entry file, so reinstalling the program later revives it). System entries stay manual with the standard per-account off switch named first (a copy in your folder marked `Hidden=true`), because the clinic only trashes files inside the home folder and its known junk areas; protected and outside-home entries are listed with the exact `rm` command. At most ten entries get their own finding; further dead entries share one summary finding. A machine with no autostart folders, and containers, skip with the reason named |
| `dead-jobs` | Services | Scheduled jobs that never run, scored from the same classification `clinic jobs` reports, so the tool and the checkup never disagree: a cron or anacron command whose program is an absolute path that does not exist (the shell fails at once on every run, and the job's work, a backup, a cleanup, a report, quietly never happens), and a schedule line cron or anacron will skip (named with its file, line, and the reason in plain words). Only provable states score: bare program names, shell builtins, and compound commands are never guessed at, run-parts files cron ignores (non-executable scripts, names cron rejects) are deliberate disable switches and stay quiet, and timer faults stay with the timers check so nothing is counted twice. System jobs score Medium and your own crontab's jobs Low, at most ten findings plus one summary finding. Report only with the exact file and line and the edit route (`crontab -e` for your crontab, `sudoedit` for system files): the clinic does not edit schedule files, because a wrong edit can break every job in the file and the choice between reinstalling the program, pointing the line at its new home, or removing the line belongs to the machine owner. A schedule source that could not be read skips with that reason instead of claiming a clean bill, and containers skip because the host owns the schedule. `clinic jobs` carries the same list as a `dead_jobs` array in its JSON contract document, and the support bundle carries the dead-job count |
| `oom-kills` | Services | Programs closed because memory ran out in the last 7 days, from the journal's kernel records and systemd-oomd records: how often, which programs, and when last. One kill is a Low heads-up, repeated kills score higher. Report only, with swap, zram, and workload guidance; no journal or no kernel-log access skips with that reason, and programs closed by other tools are not counted |
| `reboot-required` | Packages | Kernel updated, reboot pending. Flavor and custom-kernel aware: it stays quiet when the running kernel is already the newest of its flavor, so a SUSE build number or a Debian flavor name never reads as a pending reboot |
| `battery-health` | Hygiene | Battery full-charge capacity against design capacity; worn batteries below 80% and battery-reported failures (report only) |
| `hardware-heat` | Hygiene | Processor and graphics temperatures from the kernel sensors: a hot part scores Medium, a warm part Low, one finding per part class from its worst sensor. The lines are the maker's critical limit when reported (hot 5 degrees under it, warm 20 under), else 90/75. Drive sensors stay with `smart-health`, so one hot drive is never counted twice (report only: cooling is physical work) |
| `memory-errors` | Hygiene | Memory error counters from the kernel EDAC drivers: errors the memory could not correct score High (back up, test, replace the stick), corrected errors score Low and Medium from 1,000 up. Machines without counters (most consumer hardware) skip with that reason (report only) |
| `time-locale` | Hygiene | Timezone pointing at a missing zone file, `/etc/timezone` disagreeing with `/etc/localtime`, clock not synchronized with NTP off (fix turns NTP on, undo turns it off), hardware clock kept in local time, configured locale never generated (report only) |
| `ssh-perms` | Hygiene | SSH key/config permissions: private keys (PEM, OpenSSH, and PuTTY `.ppk`), `config`, and `authorized_keys` readable by others, a group/world-writable `.ssh` directory, and a home directory writable by group or others, which sshd's StrictModes rejects for key login (fix removes only the group/other write bits, undo restores the old mode; report only with the manual command when the home directory is a symlink or holds a protected path) |
| `gnupg-perms` | Hygiene | GnuPG key permissions: a `.gnupg` directory reachable by group or others, loose private key and revocation certificate directories and files, and a loose legacy `secring.gpg`. The fix tightens directories to 700 and key files to 600 with undo; public key material stays unflagged and symlinks are never followed |
| `credential-perms` | Hygiene | Credential files other accounts can read: the files whose documented purpose is holding secrets (`.netrc`, `.pgpass`, git credential stores, AWS credentials, Kubernetes configs, the Docker registry login file, GitHub CLI hosts, `.pypirc`, RubyGems credentials, the Cargo credentials files, and a Vault token), judged by mode bits alone with contents never read, honoring the usual environment overrides (`NETRC`, `PGPASSFILE`, `AWS_SHARED_CREDENTIALS_FILE`, `KUBECONFIG`, `DOCKER_CONFIG`, `GH_CONFIG_DIR`, `CARGO_HOME`, `XDG_CONFIG_HOME`) when they are absolute. Only provable exposure scores at full weight: readable or changeable by everyone scores High and by a group with other members Medium, each requiring every folder above the file to let that class through; a group with provably no other members, a loose mode a private folder shields, and execute-only bits report at Low instead. A loose `.pgpass` also breaks the login it exists for, because PostgreSQL ignores a group- or world-readable password file. The fix tightens each file to 600 with undo; files that are protected by config, outside the home directory, or owned by another account are listed with the exact manual `chmod 600` command instead, and symlinks are never followed |
| `world-writable` | Hygiene | World-writable paths under `$HOME` |
| `temp-folders` | Hygiene | The shared temp folders (`/tmp`, `/var/tmp`, `/dev/shm`) judged by mode bits alone: a folder writable by everyone without the sticky bit lets any local account delete or replace other accounts' temp files, so a program that trusts the path it created can act on the wrong bytes. The sticky bit is the other half of the shared-folder design (only a file's owner can delete it), so a folder carrying it stays quiet, as do folders not writable by everyone, missing folders, and symbolic links, which are never followed. The fix adds the sticky bit and keeps every other permission, with undo restoring the old mode; the executor accepts this one bit addition on a sudo chmod because it only restricts deletion. Folders protected by config are listed with the exact `sudo chmod +t` command instead, and containers skip because the image owns these folders |
| `ports` | Hygiene | Listening ports + risky exposures |
| `firewall` | Hygiene | Host firewall state (ufw, firewalld, nftables, iptables) against the exposed listening ports: installed but off, or no tool found, while ports listen on all interfaces. Report only with safe enable commands (SSH allowed first); a state that cannot be verified without administrator access skips with that reason, and containers skip because the host firewall guards them |
| `env-path` | Hygiene | PATH hygiene in the environment the clinic was started from: PATH unset or empty, empty or relative entries that search the current folder, and PATH folders writable by everyone. Tightening a writable folder inside the home folder is offered as a reversible chmod with undo; system folders and PATH edits are report only with the exact commands. Missing folders and repeats deduct nothing (the `clinic env` tool explains them) |
| `name-lookups` | Hygiene | Name lookup (DNS) configuration, read without sending test queries: a dangling or missing `/etc/resolv.conf`, no usable nameserver and no local resolver to fall back to, nameserver lines that are not addresses, the systemd-resolved stub address (127.0.0.53) configured while resolved is stopped (starting an enabled-but-stopped resolved is offered as a fix with a stop undo; a disabled unit stays report only), resolved running with no upstream DNS server, localhost missing from or misdirected in `/etc/hosts`, a missing hosts file, an nsswitch hosts line that skips the hosts file or never asks the network, and nameservers past the first three that the C library never queries. File edits are report only with the exact commands; containers skip because the runtime manages these settings |
| `accounts` | Hygiene | The local account files judged for provable faults: an account that can sign in with an empty password (Critical when it is root), an empty password on a no-login account, a second account holding user id 0, two names sharing one user id (the designed nobody/nfsnobody pair stays quiet), one name listed twice, a login shell that does not exist, a system account with a login shell and a password set, a missing or wrongly owned home folder, and a machine no account can administer (root account missing, or root locked with no administrator; the locked-root claim needs the shadow file readable). The same fault list rides the `clinic users` report, so tool and check never disagree. Deliberate states stay unscored and explained by `clinic users`: passwordless sudo, container-runtime group membership, a root password login, expired passwords. Report only with the exact repair commands: the clinic does not edit the account files, because a wrong edit there can lock every account out. Containers skip because the image owns the account files |
| `ssh-server` | Hygiene | The SSH server's own settings, read the way sshd reads them (included files in place, first value wins, `Match` sections conditional): empty passwords permitted (Critical), root able to sign in with a password while a password alone completes a login (High; `AuthenticationMethods` forcing a key as well, and root key-only sign-in, stay quiet), key sign-in switched off so passwords are the only door, and host key files readable by other local accounts (sshd refuses to load them, and any local account can copy the server's private identity). Settings score only while the server listens; a loose host key scores either way and its repair is a tightening sudo chmod to 600 with an undo restoring the old mode. Settings repairs are report only with the exact lines and the `sshd -t` test: the clinic does not edit sshd_config, because a wrong edit can lock out remote access. `clinic net` carries the same summary. Containers skip because the image owns the configuration |
| `suid-binaries` | Hygiene | Privileged programs (setuid/setgid, which run with their owner's or group's rights instead of the caller's) that the wrong people can replace or reach: a privileged program writable by its group or by everyone, so anyone who can write it can replace code that runs with those rights (Critical when a root-owned program is writable by everyone), and a privileged program granting another account's or group's rights from the home folder or a shared temp folder, where the folder owner can rename the file away and put different code in its place. Ordinary system binaries stay quiet: a root-owned setuid program in a package-managed folder that only root can write is the designed state, a setuid program owned by the caller grants the caller nothing extra, and a privileged file nobody can execute grants nothing. The writable repair removes only the group and other write bits (a tightening chmod with undo restoring the old mode); removing the privilege bits in user folders asks first and warns that the program will run with the caller's own rights. Files under a protected path are listed but left out of the fix, symlinks are never followed, and the scan is bounded per folder |

| `system-files` | Hygiene | The files that decide who is root, judged by who can read or change them: the password files (/etc/shadow and /etc/gshadow) readable by every local account (Critical: the hashes can be copied and cracked offline) or by a named group that is neither the dedicated shadow group nor the root group, the account lists (/etc/passwd and /etc/group), the password files, the sudo rules (/etc/sudoers and the files sudo includes from /etc/sudoers.d, names with a dot or a trailing tilde skipped the way sudo skips them, the scan capped), or the /etc/sudoers.d folder itself writable by its group or by everyone (a writable folder lets someone add a new sudo rule file), and any of these files owned by someone other than root, whose owner can rewrite it whatever the mode says. Designed states stay quiet: passwd and group readable by everyone, shadow at 640 with group read for the shadow or root group, sudoers at 440, a group that cannot be named through /etc/group, and files that do not exist (no sudoers on a machine without sudo is not a fault). Repairs are tightening sudo chmods computed by masking the current mode, so bits are only ever removed, with undo restoring the old mode; wrong ownership is report only with the exact `sudo chown root` command, the sudoers.d folder is report only with its exact chmod because the sudo route covers regular files only, symbolic links report but are never changed through (the link target is managed elsewhere), and files under a protected path are listed but left out of the fix. Containers skip because the image owns these files |

| `root-jobs` | Hygiene | The files root runs on its own, judged by who can change them: systemd system unit files and drop-in overrides, the system crontab, cron.d tables, executable scripts in the periodic cron folders, and the anacron table, plus the folders holding them (a writable folder lets someone add a new unit or script root will run), writable by group or everyone (Critical when writable by everyone), and any of these paths owned by someone other than root, whose owner can rewrite or refill it whatever the mode says. Judged by stat alone, contents never read. Designed states stay quiet: unit files at 644, folders at 755, cron scripts at 755, and readable-by-everyone definitions (they hold no secrets). Symbolic links are never followed (enablement links and masked units carry no permissions of their own; the real file is judged where it lives), names the loaders skip are not judged (cron names with a dot or a trailing tilde, periodic scripts nobody can execute, non-unit files in unit folders), merged-usr aliases are scanned once, and the scan is bounded with at most 32 paths listed and fixed per finding. User units and user crontabs are out of scope because they run as their owner. Repairs are tightening sudo chmods masking only the group and other write bits, with undo restoring the old mode; wrong ownership and folders are report only with the exact `sudo chown root` or `sudo chmod` command, and files under a protected path are listed but left out of the fix. Containers skip because the image owns these files |
| `secure-boot` | Hygiene | Whether the UEFI firmware verifies the boot chain, read from the SecureBoot and SetupMode firmware variables under /sys/firmware/efi/efivars: switched off (the firmware runs boot code without checking its signature) and setup mode (no keys enrolled, so nothing is enforced whatever the switch says) each score Medium, report only with the firmware-setup route, the MOK enrollment route for self-built kernels and out-of-tree modules, and the `mokutil --sb-state` verification, because the switch lives in firmware setup and the clinic writes no firmware variables. Only provable states score: a machine without UEFI firmware skips (Secure Boot does not apply), an unmounted or unreadable variable store and values outside the 0/1 the specification allows skip as unprovable, setup mode is judged before the switch because it overrides it, and containers skip because the host owns the firmware. `clinic hardware` carries the same summary as a `secure_boot` object in its JSON contract document, and the support bundle carries the state in its machine section |
| `disk-encryption` | Hygiene | Whether anyone who takes the drive can read what is on it, proven by tracing the storage chain under the root and home filesystems through sysfs (layered devices through their `slaves` folders, encryption targets by their `dm/uuid`): a filesystem is encrypted when every branch passes through a LUKS target before reaching a physical disk, and not encrypted when a branch provably ends at a physical disk with no encryption layer in between, so LVM on LUKS and LUKS on LVM both read encrypted. Swap is judged the same way (a swap file inherits its filesystem's verdict, zram swap is safe because it clears at power off). Only provable states score: a virtual disk, a loop device, an unreadable encryption marker, a virtual machine (the host may encrypt below the guest), and ZFS (which encrypts per dataset, outside the block chain) read as unknown and skip. Report only with the LUKS routes (the installer's encryption option, reinstalling, or converting in place with `cryptsetup reencrypt` after a backup) and the honest limits: encryption protects a powered-off machine and a removed drive, not an unlocked running system, and drive-internal encryption (self-encrypting drives) and per-folder encryption (fscrypt) sit outside the chain this proof traces, so the findings name them and the config ignore route. `clinic hardware` carries the same summary as a `disk_encryption` object in its JSON contract document, and the support bundle carries the state in its machine section |
| `kernel-settings` | Hygiene | The kernel's own safety switches, read from /proc/sys: who may read the kernel log (kernel.dmesg_restrict), whether kernel memory addresses are printed for everyone (kernel.kptr_restrict), whether a program may attach to another program of the same user (kernel.yama.ptrace_scope), whether a privileged program may leave a core dump behind (fs.suid_dumpable, Medium), the half-open connection flood guard (net.ipv4.tcp_syncookies), and routing redirects accepted from the network (net.ipv4.conf.all.accept_redirects, judged only when the machine provably does not forward packets). A setting scores only in its open state; missing files (a kernel built without that switch) and values that do not parse as a number are not judged, and stricter-than-default values stay quiet. Settings whose right value depends on the workload, such as unprivileged user namespaces or the magic SysRq key, are not judged. Points add per open setting, capped at 6. The fix writes each safe value with `sysctl -w` (asks first), one step per setting, each undo restoring the old value; the executor accepts only these six settings written to a plain number. A sysctl write lasts until the next reboot, so the finding prints the exact /etc/sysctl.d lines that make it permanent. Containers skip because the host owns the kernel settings |

The `vitals`, `logs`, and `net` commands are tools, not checks: they read system state and explain it, but they do not produce findings or deductions. They are documented in [docs/tools.md](docs/tools.md).
