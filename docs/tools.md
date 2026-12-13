# Clinic tools: vitals, logs, net, space, boot, services, packages, users, hardware, history, jobs, env, startup, bundle, and config

The checkup (`clinic check`) diagnoses problems and offers safe fixes. The
tools on this page answer different questions: how is the machine doing
right now, what has been going wrong in the logs, what is talking on
the network and whether name lookups are set up to work, where the disk space went, how the last boot went,
what is running, what is installed, who can log in, what the
machine is made of, how its health has moved over time, what
runs on a schedule, and why a command is not found or runs the
wrong copy. The bundle gathers the checkup and the tools
into one paste-ready support report. All of them are read-only. None of them makes network calls:
they read local system state (procfs, sysfs, the systemd journal, log
files, the kernel socket tables, folder sizes, systemd's boot timing and service records,
the package manager's records, the account files, the hardware
records, the clinic's own checkup snapshots, the schedule records, and the starting environment) and explain it in plain language.
Every command also accepts `--json` for scripts. Each JSON document
carries a `schema_version` field and follows the contract in
[JSON.md](JSON.md): field meanings, missing-versus-null rules, and
what counts as a breaking change.

The tools also live inside the interactive interface: press `t` in
the TUI to browse them with a one-line explanation each, and Enter
to run one. The interface hands the terminal back while the tool
prints its report, then returns when you press Enter. The demo
interface lists the tools but runs none of them; it names the
command to use in a terminal instead.

## `clinic vitals`

How the machine is doing right now.

```bash
clinic vitals              # full report
clinic vitals --top 5      # shorter process lists
clinic vitals --json       # machine-readable
```

Vitals reports:

- **Processor**: model, core count, and busy percentage split into
  programs, system, and time waiting on storage. CPU figures come from
  two snapshots of `/proc/stat` taken 250 ms apart (adjust with
  `--sample-ms`), the same way `top` computes them.
- **Load**: the 1, 5, and 15 minute load averages, read against the core
  count. Load above the core count means work is waiting its turn.
- **Memory**: how much is *available* for new programs. Available is the
  number that matters; Linux uses spare memory as cache, so "free" alone
  makes a healthy machine look full. Swap use is shown next to it.
- **Pressure** (on kernels with PSI): the share of the last ten seconds
  programs spent waiting on processor, memory, or storage.
- **Temperatures**: thermal zones and hwmon sensors where readable. In
  containers and virtual machines there are often no sensors; vitals says
  so instead of failing.
- **Top processes**: by processor use and by memory use. Processor use is
  shown as a percentage of one core (a multithreaded program can pass
  100%) and as a share of the whole machine.

The report starts with an overall read ("Comfortable", "Busy but coping",
or "Worth a look") and the reasons behind it, each marked `[good]`,
`[watch]`, or `[look]`. The read is computed from the same numbers shown
below it, so you can check every claim.

## `clinic logs`

Recent system errors, grouped so repeats count once, each with a hint.

```bash
clinic logs                          # last 24 hours of journal errors
clinic logs --since "7 days ago"     # wider window
clinic logs --unit sshd.service      # one unit only
clinic logs --limit 25               # show more groups
clinic logs --json
```

Raw logs repeat the same error hundreds of times. `clinic logs` groups
entries by unit and message (numbers and ids are blanked out so repeats
match), orders groups by severity then frequency, and adds:

- a **sample** line, unmodified, with first and last seen times;
- a **hint** in plain language: what this kind of error usually means;
- a **suggested command** to dig deeper. Suggested commands are printed
  for you to run; the clinic never runs them.

Sources, in order: the systemd journal (`journalctl -p err`, bounded by
`--lines`, default 2000 scanned entries), then plain log files in
`/var/log` filtered to error-like lines, then the kernel log (`dmesg`).
In containers, where none of these exist, the digest says so and explains
where logs usually live instead. Priorities follow syslog: emergency,
alert, critical, error, warning.

Beside the errors, the digest carries the log rotation verdict: whether
the rules in `/etc/logrotate.conf` and the snippets it includes still
name log paths, includes, `olddir` folders, and rotate script programs
that exist, read the way logrotate reads them (`missingok` allows a log
to be absent, and the taboo suffixes logrotate skips in an included
folder are never judged). A stale rule errors at every scheduled run
and the log it names grows without bound, so each fault is named with
its file and line. The checkup's `logrotate` check scores the same
summary; the clinic never edits the rotation rules itself, because
whether the rule or the missing path is the wrong side is the owner's
call. Log contents are never read.

## `clinic net`

What is listening, what is connected, and whether that looks expected.

```bash
clinic net            # listeners and active connections
clinic net --all      # include transitional states like TIME_WAIT
clinic net --limit 50
clinic net --json
```

For each listening port, net shows the protocol, address, port, the
service that port usually is, the owning process when it can be named,
and a calm verdict:

- **expected**: loopback-only services, and recognized services where
  network reachability is normal (SSH, a web server).
- **worth a look**: services that deserve care when reachable (databases,
  Redis, Telnet, file sharing, remote desktop), or ports the clinic does
  not recognize. The explanation says what would make it fine (a strong
  login, a firewall rule, an intent to share it) and what to change if
  the exposure was not intended (bind to 127.0.0.1 or stop the service).

Active connections list the local and remote ends, whether the remote is
this machine, the local network, or the internet, and the owning process.
Transitional states (TIME_WAIT, CLOSE_WAIT, and friends) are counted and
explained; TIME_WAIT in particular is normal and the report says why.

The report also carries the host firewall state: whether ufw, firewalld,
nftables, or iptables is guarding the listening ports, its default
incoming policy, and the ports and services it lists as open when its
rules can be read. When the firewall is active and a reachable listener
is missing from its open list, net says the firewall likely blocks
outside access to it, so a shielded service does not read as exposed.
When the firewall is off while ports listen on the network, net names
it and points at `clinic check`, where the `firewall` check weighs the
exposure in the health score with the safe enable commands. Reading
nftables and iptables rules needs administrator access; without it the
state reports as unverified instead of guessed, and `sudo clinic net`
verifies it. Net never changes firewall rules.

The report also carries the name lookup (DNS) settings, because a
broken resolver makes a healthy network look dead: the nameservers
programs ask, the search domains, whether the systemd-resolved stub
at 127.0.0.53 is in use and actually running, the upstream servers
resolved reports, and whether localhost maps to this machine. The
read comes from the configuration files and the resolver's own
records only; net sends no test queries, so a configured state means
the settings are complete, not that a lookup was witnessed. When the
settings are broken (a dangling resolv.conf, no usable nameserver,
the stub configured while resolved is stopped), net names it and
points at `clinic check`, where the `name-lookups` check weighs each
fault in the health score with the exact fix. Net never edits DNS
settings.

The report also carries the SSH server's settings, because the
listening port alone does not say whether the door is guarded: the
configured ports and whether anything listens on them, whether root
can sign in and by which method, whether a password alone completes
a login or a key is forced as well, whether empty passwords are
permitted, whether user or group restrictions narrow the door, and
whether a host key file is readable by other local accounts (sshd
refuses to load such a key). The settings are read the way sshd
reads them: included files in place, the first value for each
keyword wins, and `Match` sections count as conditional rather
than global. When the settings invite guessing, net names it and
points at `clinic check`, where the `ssh-server` check weighs each
fault in the health score and offers the host key tightening as a
reversible fix. Net never edits SSH settings and never reads host
key contents.

Net reads the kernel socket tables (`/proc/net/tcp*`, `udp*`), maps
sockets to processes through `/proc/<pid>/fd`, reads the name
lookup settings (`/etc/resolv.conf`, `/etc/hosts`,
`/etc/nsswitch.conf`, and systemd-resolved's own records), and
reads the SSH server configuration (`/etc/ssh/sshd_config` and its
includes) plus the host key file permissions. It sends
no traffic and performs no name lookups, so addresses stay numeric. Sockets owned by other
users' programs cannot be named without sudo; the report says when that
happens, and `sudo clinic net` names them too. Interface traffic totals
come from `/proc/net/dev`.

## `clinic space`

Where the disk space went, explained.

```bash
clinic space                    # scan your home folder
clinic space ~/Downloads        # scan one folder
clinic space /var --top 25      # longer lists
clinic space --cross-filesystems  # include mounted drives inside the folder
clinic space --json
```

Space walks one folder tree and reports:

- **Filesystem totals**: how full the disk holding the folder is, from
  `df`. These are the disk truth.
- **Biggest places**: the top-level entries of the scanned folder,
  largest first, each with a plain-language explanation (what `.cache`
  is, why `node_modules` can be reinstalled, what a huge `.config`
  usually means).
- **Grouped by kind**: the same bytes sorted into caches, trash, build
  output and dependencies, downloads, media, and everything else. Every
  byte lands in exactly one group, so the groups add up to the scanned
  total. The cache and trash groups point at `clinic check`, which
  offers the actual fixes with previews and undo.
- **Largest single files**: anywhere under the folder, with the date
  each last changed and a note on what kind of file it is (disk image,
  installer, virtual machine disk, database).

Counting rules, stated plainly:

- Links are not followed. A symlink counts as a link, and its target is
  counted only when the target itself is inside the scanned area.
- Hard links count once. Two names for one file hold the bytes once on
  disk, and space reports them once.
- The scan stays on one filesystem. Mounted drives inside the folder
  are counted and left out unless `--cross-filesystems` is given, so
  scanning `/` does not wander into `/proc` or a mounted backup drive.
- Sizes are apparent file sizes (each file's byte length). A sparse
  file can occupy less on disk than its length; the filesystem totals
  above the lists are the authoritative disk figures.
- Entries that cannot be read (permissions) are counted and named in
  the read, so the scanned total reads as a floor, never as a guess.
  The scan also stops at a fixed entry limit (1,000,000) and says so;
  scan a narrower folder for exact numbers on very large trees.

Space never deletes anything. It is the map; `clinic check` is the
treatment, with previews, trash, and undo.

## `clinic boot`

How this boot went, and where the time went.

```bash
clinic boot            # the boot read
clinic boot --top 25   # longer slowest-units list
clinic boot --json
```

The checkup's boot-blame check flags the units that are safe to
disable and scores a slow boot. Boot answers the wider question
first: how long did booting take, and which part of it ate the
time. It reports:

- **The verdict and the read**: fast, normal, slow, or worth a
  look, with the reasons in plain words (a dominant unit, a long
  firmware phase, a boot that did not finish cleanly).
- **Boot phases**: firmware, boot loader, kernel, early boot
  (initrd), and services, each with its time, its share of the
  total, and what happens in that phase. When most of the boot
  happens before Linux starts, the report says so: no service
  tuning can shorten firmware time.
- **Slowest units**: the units that took longest to start, with a
  plain-language note on what each one does (the printing system,
  the login screen, waiting for the network). Units start in
  parallel, so these times overlap; the list is a ranking of
  where to look, not slices of the total. The ones that are safe
  to disable are `clinic check`'s call, with previews and undo.
- **Critical chain**: the chain of units the boot actually waited
  on, in order, with the moment each became ready. A unit can be
  slow without delaying the boot; the chain shows which ones did.
- **Failed units**: units in a failed state right now, so a boot
  that finished degraded says so instead of looking clean.
- **Startup mounts**: the startup mount list (/etc/fstab) judged
  line by line against the devices and folders that exist. A
  drive the boot mounts that is missing, with no `nofail` to
  excuse it, can stall the next boot or drop it to emergency
  mode, so boot names those lines before they land, along with
  missing swap, missing mount folders, duplicate lines, and
  lines mount cannot read. Entries with `nofail` or `noauto`
  may name absent drives, and a mount point mounted right now
  proves its device. The checkup's `fstab` check scores the
  same faults with the exact repair commands; the clinic never
  edits /etc/fstab itself, because a wrong edit there can stop
  the machine from booting.
- **Firmware boot entries**: the boot entries in the firmware's
  own variables, judged against the loader files on their EFI
  system partitions. An entry left behind by a removed
  distribution points at a loader that is not there, and the
  firmware falls through to another system at power-on; when
  no entry points at a loader that exists, the machine lands
  in the firmware setup. Only entries whose partition is
  mounted can be judged, and entries on other disks stay
  unjudged rather than guessed. The checkup's `boot-entries`
  check scores the same faults with the `efibootmgr` repair
  commands; the clinic never writes firmware variables
  itself.
- **Early-boot images**: every kernel in /boot paired with
  the early-boot image (initramfs) that mounts the root
  disk. A kernel update whose image build failed, or a
  truncated image, boots fine today and stops the next
  reboot before the root disk is found, so boot names the
  kernels whose image is missing, empty, or far too small.
  A missing image counts only when the machine provably
  boots with one (a sibling kernel has its image, or the
  image builder is configured); a machine that may boot
  without an image by design is named as unjudged, never
  as sound. The checkup's `initramfs` check scores the
  same faults with the rebuild command per family; the
  clinic never writes into /boot itself.
- **Kernel settings (sysctl)**: the kernel settings
  written for boot in the sysctl.d folders and
  /etc/sysctl.conf, judged against the keys under
  /proc/sys. A line naming a setting this kernel
  does not have, a line without an `=`, and a file
  whose name does not end in `.conf` are all skipped
  by the loader in silence, so boot names them
  beside the timing they were meant to apply at. A
  leading `-` marks a setting optional and stays
  quiet, and glob keys count as unjudgeable, never
  as faults. The checkup's `sysctl-config` check
  scores the same faults with the repair routes; the
  clinic never edits these files itself, because the
  intended key and value are the owner's call.
- **Boot module requests**: the kernel modules
  requested at boot in the modules-load.d folders
  and /etc/modules, judged against the running
  kernel's module index. A request naming a module
  this kernel does not have fails at every boot in
  silence, and a file whose name does not end in
  `.conf` is never read, so boot names them beside
  the timing they were meant to load at. Built-in
  modules, aliases, and already loaded modules
  resolve quietly, and an unresolved name under an
  incomplete index counts as unjudgeable, never as
  a fault. The checkup's `modules-load` check
  scores the same faults with the repair routes;
  the clinic never edits these files or loads
  modules itself, because whether the driver should
  be installed, rebuilt, renamed, or dropped is the
  owner's call.
- **Temporary files (tmpfiles)**: the rules that
  create and clean the runtime folders and files
  in the tmpfiles.d folders, judged line by line.
  A line naming a user or group that no longer
  exists, a mistyped type, mode, or age, a copy
  line whose source is gone, and a file in an
  admin folder whose name does not end in `.conf`
  are all skipped by systemd in silence, so boot
  names them beside the timing they were meant to
  run at. Adjust-only lines naming paths that do
  not exist, symlink targets, and specifier paths
  stay quiet, and an account nobody can answer
  for counts as unjudgeable, never as a fault. The
  checkup's `tmpfiles` check scores the same
  faults with the repair routes; the clinic never
  edits these files itself, because they are
  mostly owned by packages and which side is wrong
  is the owner's call.
- **Encrypted drives (/etc/crypttab)**: the drives
  set to unlock at boot, judged against the devices
  and key paths that exist, and the permission bits
  that keep a key file private. A line naming a
  drive that was replaced, a key file that was
  deleted, or a detached header that moved stalls
  or fails the next boot, and a key file other
  accounts can read defeats the encryption for
  anyone with a shell, so boot names them beside
  the timing they were meant to unlock at. `nofail` and
  `noauto` lines, an already open target, passphrase
  and random-key fields, and token unlocks stay
  quiet, and layered devices and removable-mount
  key paths count as unjudgeable, never as faults.
  The section appears only when drives are listed.
  The checkup's `crypttab` check scores the same
  faults with the repair routes; the clinic never
  edits /etc/crypttab itself, because a wrong edit
  there can leave a drive locked at boot, and key
  file contents are never read. Its one automatic
  fix tightens a loose key file's permissions,
  removing the group and other bits, with an undo
  that restores the old mode.

Boot reads systemd's own timing records (`systemd-analyze time`,
`blame`, and `critical-chain`, plus `systemctl` for the system
state), the startup mount list with the kernel's device
listings, the firmware boot variables with the mounted EFI
system partitions, the kernel and early-boot image files
in /boot, the sysctl configuration files with the
kernel's own setting list under /proc/sys, and the
modules-load configuration files with the running
kernel's module index, the temporary file rules
with the account files and the system account
lookup, and the encrypted-drive unlock list with
the kernel's device listings. In containers and virtual machines systemd often reports
only the services phase; the report says the total is partial
instead of presenting it as the full power-on time. Without
systemd timing data at all, boot says so and explains why.

## `clinic services`

What is running, and what each service does.

```bash
clinic services            # the services read
clinic services --top 30   # longer running list
clinic services --json
```

The checkup already judges services: failed units with restart
fixes, timers that will never fire, slow starters that are safe
to disable. Services answers the wider question first: what is
running on this machine right now. It reports:

- **The verdict and the read**: all quiet or worth a look, with
  the reasons in plain words (a failed service, one service
  holding a large share of memory, running services the clinic
  does not recognize).
- **Running now**: every running service, system and user
  session, with a plain-language note on what it does (the
  printing system, audio, containers, the login screen). Where
  systemd accounting reports them, memory use and CPU time since
  start ride along, and the list sorts heaviest first.
- **Set to start at boot, not running now**: enabled services
  that are stopped. Many start on demand, woken by a socket, a
  timer, or another service, so stopped does not mean broken;
  the timers check in `clinic check` flags the scheduled jobs
  that will never fire.
- **Failed services**: services in a failed state, including
  unit files systemd refused to load, pointed at `clinic check`
  for the last error line and the restart fix.
- **Enabled service programs**: whether the program each
  enabled service will run at boot or login still exists and
  can run, read from the enable links and unit files the way
  systemd reads them, drop-ins included. A program
  uninstalled under a unit file that stayed enabled is named
  here before the next start fails on it; the unit-programs
  check in `clinic check` scores the same summary. Masked
  units and condition guards stay quiet, and commands that
  cannot be judged (a path built from a variable, a program
  inside an image) are counted, never scored.

Memory figures come from systemd's accounting, which is off for
many services by default. Where systemd reports no number, the
report says so instead of printing a zero: a missing size is a
reporting gap, not a problem. One-shot jobs that ran and
finished cleanly are counted, not listed as stopped. Services
reads `systemctl` output (`list-unit-files`, `list-units`, and
`show`) and the enabled unit files; on systems without
systemd it says so and explains why.

## `clinic packages`

What is installed, and what it takes up.

```bash
clinic packages            # the packages read
clinic packages --top 30   # longer biggest list
clinic packages --json
```

The checkup already judges packages: cache size with a cleanup
fix, orphan packages, pending updates. Packages answers the
wider question first: what is installed on this machine. It
reports:

- **The verdict and the read**: all quiet or worth a look, with
  the reasons in plain words (security updates waiting, orphan
  packages with their combined size, a cache worth cleaning,
  one package holding a large share of everything installed).
- **The counts**: packages installed and their total size, how
  many you chose directly and how many came in as
  dependencies, the download cache size, and snap and flatpak
  counts when those are installed.
- **Package trust**: whether the package sources still verify
  signatures, read from their configuration files (apt
  `trusted=yes` and the global unauthenticated switches, dnf
  and zypper `gpgcheck=0`, pacman `SigLevel` set to `Never` or
  `TrustAll`). Each source that accepts unsigned packages is
  named with its setting and file; `clinic check` carries the
  exact repair, because switching a repository back to
  verified installs breaks its updates until its signing key
  is installed. Commented lines, disabled repositories, and
  plain HTTP mirrors never count; Alpine reads as verified
  because apk always verifies. The same summary is the
  `trust` object in the JSON report.
- **Biggest packages**: the largest packages by the manager's
  own installed-size figures, each with a plain-language note
  on what kind of package it is (the kernel, build headers,
  firmware, a shared library) when the clinic recognizes the
  name.
- **Orphan packages**: dependency packages nothing needs
  anymore, sized where the manager reports sizes, pointed at
  `clinic check` for the removal command.
- **Updates waiting**: the names with an update in the local
  package lists, with the security count where apt marks it.

Packages reads the manager's local records (dpkg, rpm,
pacman, or apk, plus apt-mark, dnf, and zypper list commands)
and the package source configuration files.
Nothing is refreshed and no network call is made, so update
counts are as fresh as your last list refresh; the report says
so. Sizes are the manager's installed-size figures, and the
report states how many packages they cover; `clinic space`
carries the filesystem truth. Some managers do not mark which
packages you chose (zypper) or keep an orphan list (apk removes
unneeded dependencies itself); the report names those gaps
instead of guessing. On Arch, packages from outside the
official repositories (the AUR or local builds) are counted and
named as worth remembering at upgrade time. On apt systems,
packages held back from updates are counted too.

## `clinic users`

Who can log in, and who holds the keys.

```bash
clinic users            # the users read
clinic users --json
```

The checkup already judges the edges of account security: SSH
key permissions, listening ports. Users answers the wider
question first: which accounts exist on this machine, which of
them can log in, and who can administer it. It reports:

- **The verdict and the read**: all quiet or worth a look, with
  the reasons in plain words (an empty password, another
  root-power account, passwordless sudo, a service account
  that can log in like a person, failed logins piling up).
- **Personal accounts (and root)**: every account in the
  personal id range from /etc/login.defs, with its shell,
  password status, administrator rights and how they arrive,
  last login, sessions open now, and home folder state.
- **System accounts with a login shell**: service accounts
  whose shell allows a login, with their password status.
- **Container-runtime groups**: members of the docker, lxd,
  and incus-admin groups, which can control the machine
  through the runtime without sudo.
- **Failed logins**: how many recent failures are recorded
  and which account they mostly aimed at.
- **Sudo rules**: visudo's verdict on whether sudo accepts
  its own configuration. A syntax error, a missing rules
  file, or permissions sudo rejects mean sudo refuses
  every command until the rules are repaired; the
  sudo-config check scores that state.
- **Sign-in rules (PAM)**: whether the sign-in stacks in
  /etc/pam.d name modules and included files that exist.
  A missing required module, a missing included file, or
  a stack with no module left that could pass fails
  sign-in even with a correct password; the pam-config
  check scores that state.
- **System accounts (sysusers)**: whether the sysusers
  rules that create the users and groups services run
  as name types, accounts, ids, and shells systemd can
  apply. A membership line naming an account that does
  not exist, a fixed id disagreeing with the existing
  account, a missing login shell, or a rules file
  systemd never reads mean the account is not created
  as written; the sysusers check scores that state.
- **Account settings**: whether the account lookup
  sources in /etc/nsswitch.conf name modules that
  exist and the new-account defaults in
  /etc/login.defs are values their readers can
  apply. A removed directory client still named as
  a source, a database written twice, an empty id
  range, or a mistyped default mean accounts are
  found and made some other way than the files
  describe; the login-config check scores that
  state.

Password hashes are never read into the report. Each account
carries only a status (set, locked, empty, or unknown), from
/etc/shadow when it is readable and from the passwd field
otherwise; the shadow file needs administrator access, and
without it the report says the status is unknown instead of
guessing. An empty password needs no hash to judge: it means
the login prompt asks for nothing. Administrator rights come
from the sudo rules when they are readable, so a group counts
only when a rule grants it (wheel membership alone grants
nothing where the rules do not grant the wheel group); when
the rules cannot be read, rights fall back to the sudo,
wheel, and admin groups and the report says so. Sudo rules
that use aliases are named as a gap rather than resolved.
Only local accounts are listed: accounts from a directory
service (LDAP, SSSD) live outside /etc/passwd, and the report
names that when the system uses one. Users changes nothing;
the commands it suggests are printed, never run, and the
fixable findings (SSH key permissions and friends) stay with
`clinic check`.

The report also groups the provable faults in the account
files: empty passwords, extra root-power accounts, shared
user ids, duplicate names, missing login shells, system
accounts that can sign in like a person, missing or wrongly
owned home folders, and a machine no account can administer.
The `accounts` check in `clinic check` scores those faults
from the same list, so a machine with a passwordless account
no longer scores clean while this tool explains why.
Deliberate states stay explained here and unscored:
passwordless sudo (cloud images ship it on purpose),
container-runtime group membership, a root password login,
and expired passwords. The check is report only with the
exact repair commands, because a wrong edit to the account
files can lock every account out.

## `clinic hardware`

What this machine is made of, and how its parts are holding
up.

```bash
clinic hardware         # the hardware read
clinic hardware --json
```

Vitals says how the machine is doing right now, space says
where the bytes went, and the checkup warns when a drive
starts failing. Hardware answers the question that comes
first on an unfamiliar machine: what is in here? It reports:

- **The verdict and the read**: all quiet or worth a look,
  with the reasons in plain words (a spinning system disk,
  a tight memory size, firmware older than five years, a
  graphics device on a basic framebuffer driver or with no
  driver at all, a virtual machine).
- **Machine**: system maker and model, board, form factor
  (laptop, desktop, rack mount), firmware version and date,
  the kernel version and architecture, and whether Secure
  Boot verifies the boot chain (on, off, setup mode with no
  keys enrolled, or not applicable on a machine without
  UEFI firmware), read from the firmware variables, and
  whether the disk is encrypted: the storage chain under
  the system and home filesystems traced device by device
  (an encryption layer anywhere in the chain reads
  encrypted; a chain ending at a physical disk with no
  layer reads not encrypted; a virtual disk, a virtual
  machine host layer, or ZFS reads could not be verified),
  with swap judged the same way.
- **Processor**: model, physical cores, threads, and the
  highest clock the kernel reports.
- **Memory**: total memory and swap, from the kernel's own
  figures.
- **Storage**: every disk with its model, size, and kind
  (NVMe, SSD, spinning hard drive, flash, or virtual disk),
  with the disk that holds the system marked.
- **Graphics**: each display controller with its model name
  (from `lspci` when installed), the kernel driver in use,
  and a plain note on what that driver means (the open
  nouveau driver against the proprietary NVIDIA one, the
  standard amdgpu and i915 drivers, virtual displays).
- **Drive health**: each drive's verdict (Healthy, Watch, or
  Replace soon) with its reasons and numbers: rated write
  life used or remaining, total bytes written, hours
  powered on, temperature, reallocated and pending sectors,
  spare blocks, and power cycles, read from the drive's own
  SMART diary through `smartctl`.
- **Battery health**: full-charge capacity against design
  capacity, charge cycles, and the current charge and state.
- **Temperatures and fans**: every sensor with its normal,
  warm, or hot state, judged against the maker's critical
  limit when the sensor reports one.
- **Memory health**: how much memory is available, whether
  swap is under pressure, and the memory controller's
  corrected and uncorrected error counters where the
  hardware exposes them (mostly ECC machines).
- **Graphics health**: temperature and busy percentage where
  the driver exposes them.
- **Device rules (udev)**: the admin-written device rules
  (the `*.rules` files in /etc/udev/rules.d,
  /run/udev/rules.d, and /usr/local/lib/udev/rules.d)
  judged on the helper programs they name: a rule whose
  `RUN`, `PROGRAM`, or `IMPORT{program}` helper was
  uninstalled, moved, or lost its execute permission
  quietly never takes effect, and so does a rule file
  whose name does not end in .rules, which the loader
  never reads. Vendor rules are not judged, because
  they ship for hardware and software that may not be
  installed. Broken rules also raise a look note at the
  top, and `clinic check` scores the same evidence with
  the repair routes.

Every verdict names its reasons and numbers. Sections
appear only when their readings exist, so desktops show no
battery section and virtual machines show no temperatures
section. A part the report calls replace soon also raises a
look note at the top, and `clinic check` scores the same
evidence (the drive, battery, heat, and memory-error
checks read through the same shared health code, so the
checkup and the report can never disagree about what a
drive or battery said).

The counting states its edges. Memory type, speed, and slot
layout live in firmware tables that need administrator
access, so the report names that gap (`dmidecode -t memory`
is the route) instead of guessing. The system disk is found
through the root filesystem; when the root does not map to
one disk (overlay, LVM, RAID), no disk is marked and the
report says why. Graphics model names need `lspci`; without
it the vendor and driver stand in. A virtual machine is
named from the firmware identity, with the processor's
hypervisor flag as a fallback, because its hardware is what
the host chose to present. Serial numbers and UUIDs are
never read: the firmware files that carry them are not
opened, and the drive reading copies no serial field.
Drive health needs `smartctl` (package smartmontools) and
usually administrator access; without either, the gap is
named instead of guessed. Memory error counters exist
mostly on ECC machines; without them the memory section
says what it can from availability and swap pressure.
Hardware reads /proc and /sys, plus smartctl for drive
health, and changes nothing; the scored warnings stay with
`clinic check`, and live load stays with `clinic vitals`.

## `clinic history`

How this machine's health has moved across recorded
checkups.

```bash
clinic history          # the trend read
clinic history --flex   # one line to share
clinic history --json
```

Every checkup already diffs itself against the previous
one ("score 70 -> 82 since ..."). History shows the longer
story from the snapshots the checkup records. It reports:

- **The verdict and the read**: improving, declining, or
  holding steady (a movement of 5 points or more first to
  latest counts as a trend), with the reasons in plain
  words: the best or lowest checkup, the score range, the
  findings movement, and the area that moved most.
- **The score trend**: one block per checkup on a fixed 0
  to 100 scale, so a flat run of 90s reads flat and high
  instead of stretched. The summary carries the first and
  latest scores, the change, the best, worst, and average,
  and the span in days.
- **Recorded checkups**: each one with its date, score,
  mood, change against the previous checkup, and findings
  count.
- **Score areas**: points deducted per category at the
  first and latest checkup in the window, biggest
  improvement first, so "which area got better" has a
  number, not a guess.
- **Home folders**: the tracked folders that grew or
  shrank at least 100 MB between the window ends, largest
  movement first (`--top` caps the list, the rest are
  counted).
- **Services and ports**: enabled services and listening
  ports present at one end of the window only, so a port
  that started listening last week is visible in the
  trend, not just in today's checkup.

The counting states its edges. Snapshots are recorded by
text checkups, the interactive interface, and fix runs;
`clinic check --json`, `--flex`, and `clinic card` do not
record one, so scripts stay fast and free of side effects.
Only the last 20 checkups are kept, so the trend window is
the retained window and the report names it. Home sizes
cover the tracked top folders at each checkup; a folder
tracked at one end only is listed as entering or leaving
the tracked set, never as growing from or shrinking to
zero. Category trends need snapshots that recorded the
category breakdown; snapshots from before that was stored
leave the trend unavailable, and the report says so
instead of inventing one. A window spanning less than a
day is called short. History reads the snapshot file only
and changes nothing; today's diagnosis and fixes stay
with `clinic check`, and the shareable one-liner is
`clinic history --flex`.

## `clinic jobs`

What runs on a schedule, and whether any of it is quietly
broken.

```bash
clinic jobs            # the full inventory
clinic jobs --json
```

The checkup's timers check judges one slice of scheduled
work: timers that will never fire. Jobs shows the whole
picture first. It reports:

- **Systemd timers**: system and user-session timers,
  soonest next run first. Each one names what it runs, its
  schedule in plain words (from systemd's calendar and
  monotonic timer properties), its exact next and last
  runs, and its state: waiting, enabled, disabled, static,
  masked, elapsed.
- **Cron entries**: the system table (`/etc/crontab`),
  `/etc/cron.d`, your own crontab, and the run-parts
  folders (`/etc/cron.daily` and friends). Each schedule is
  translated into plain words: `30 3 * * *` reads "every
  day at 03:30", `*/15 * * * *` reads "every 15 minutes",
  `0 4 * * 1` reads "on Mondays at 04:00", and the
  `@`-shortcuts (`@daily`, `@weekly`, `@reboot`, and the
  rest) read the same way. When both day-of-month and
  day-of-week are restricted, cron runs the job when
  either matches, and the words say so.
- **Anacron**: entries from `/etc/anacrontab` with their
  period in plain words ("every day", "every week") and
  their start delay.
- **One-off at jobs**: how many are queued and when the
  earliest runs, when `atq` is installed.
- **Worth a look**: the jobs that will not run as written:
  a timer enabled but not running, a timer whose unit file
  systemd refused to load, a timer firing a service that
  is missing or masked, a schedule line cron will skip
  (named with its file and line number), and a scheduled
  command whose program is an absolute path that does not
  exist. Deliberate states stay quiet: disabled, static,
  and masked timers are listed, not flagged.

The edges are stated instead of hidden. Cron next-run
times are not computed: cron runs on local time, so each
cron schedule is translated into words instead, while
systemd timers carry exact next runs from systemd's own
accounting. Other users' crontabs need administrator
access and are not read; only your own crontab is read,
through `crontab -l`. Files in the cron folders that cron
ignores (names it does not accept, run-parts files that
are not executable) schedule nothing and are counted.
Without systemd, as in a container, the timer inventory is
unavailable with that reason, while the cron sources still
report. Jobs reads schedule records only and changes
nothing; the fixable timer findings and their fixes stay
with `clinic check`. The checkup's dead-jobs check scores
the dead cron and anacron jobs from this same
classification, and the JSON report carries them as a
structured `dead_jobs` list (kind, file, line, account,
schedule in plain words, and the missing program or skip
reason) next to the prose attention items.

## `clinic env`

Your shell and search path, explained: why a command is
not found, runs the wrong copy, or works in one terminal
and not another.

```bash
clinic env             # the full read
clinic env --json
clinic env --top 30    # list more shadowed commands
```

Every command you type is found through PATH, in order,
first match wins. Env shows that lookup plainly:

- **PATH in search order**: each folder with its command
  count and state. The risky entries are named: an empty
  entry (a leading, trailing, or doubled colon) and a
  relative entry both search the folder you happen to be
  in, so a planted program can run under a trusted name;
  a folder writable by everyone lets anyone plant one.
  Missing folders and repeats are listed as worth
  knowing, not as risks.
- **Shadowed commands**: names found in more than one
  folder, with the copy that wins. Often deliberate (your
  own build ahead of the system one); the list explains
  version surprises. Folders that are the same folder
  through links (the merged /bin and /usr/bin) never
  shadow themselves.
- **Shell**: the SHELL variable against the login shell
  in the account record, including a SHELL program that
  does not exist.
- **Startup files**: the files your shell reads
  (.bashrc, .zshrc, config.fish, and friends, plus the
  system ones), by size. Contents are never read, and no
  shell code is ever run: measuring startup time would
  mean executing your shell configuration.
- **Standard variables and XDG folders**: HOME, LANG,
  EDITOR, the XDG folders with their resolved paths and
  permissions (the runtime folder should be 0700), and
  the umask new files start with, translated into the
  permissions files and folders actually get.

Two edges are deliberate. Only a fixed list of standard
variables is ever shown, by name: the full environment is
never dumped, because environments routinely carry
tokens. And the report judges the environment the clinic
was started from, which is your shell's environment in a
terminal; sudo and cron use their own PATH, and the
report says so. Env changes nothing; the scored PATH
findings (the env-path check) and their fix stay with
`clinic check`.

## `clinic startup`

What starts when you log in, explained: why login feels
slow, where a tray program comes from, or why an app
stopped starting by itself.

```bash
clinic startup         # the full read
clinic startup --json
```

Every desktop runs autostart entries at login: small
`.desktop` files in your autostart folder
(~/.config/autostart) and the system ones (/etc/xdg).
Startup reads them the way the desktop does:

- **Starts at login**: the entries that run, with the
  command each one starts and any login delay it asks
  for. Each program adds its startup time to login, so
  this list is the first place to look when login feels
  slow.
- **Worth a look**: entries whose program no longer
  exists, or whose TryExec check program is missing.
  They start nothing, silently, at every login. The
  report names the entry file to remove.
- **Switched off**: entries marked `Hidden=true` or with
  the GNOME enabled flag off. A switched-off copy in
  your folder is how desktops record your choice;
  deleting your copy would switch the system entry back
  on.
- **For another desktop**: entries limited with
  OnlyShowIn or NotShowIn that do not start here. When
  the current desktop cannot be read, as over a bare SSH
  connection, limited entries are judged as starting and
  the report says so.
- **Replaced**: system files shadowed by a same-named
  copy in your folder. Your copy is the one that counts.

Startup reads the entry files only: it never runs the
programs they name and changes nothing. Switching an
entry off stays a desktop settings choice. Systemd user
services also start at login (`clinic services` lists
them), and work on a schedule is `clinic jobs`. The
checkup weighs the broken entries: the `autostart`
check scores each login program that never starts and
offers to move your own dead entry files to the trash,
with undo putting them back.

## `clinic bundle`

One paste-ready support report, assembled from the
checkup and the tools above.

```bash
clinic bundle                 # Markdown to standard output
clinic bundle --out bundle.md # write it to a file
clinic bundle --json          # the same bundle as JSON
clinic bundle --top 15        # list more top findings
```

Asking for help usually means pasting facts: the distro,
the kernel, the hardware, what failed, what the logs
say. The bundle gathers those facts in one Markdown
report with the clinic's diagnosis on top: the health
score with its category table and top findings, the
machine and its kernel, how the machine is doing right
now, the last boot, the services with failures named,
the packages with updates waiting, the accounts as
counts only, the scheduled jobs worth a look, the
recent error groups, and the score trend across
recorded checkups.

The bundle is made to be shared, so private details
stay out by construction:

- Account names, full names, home paths, and login
  hosts never enter it. Accounts appear as counts:
  how many personal accounts, how many administrators,
  how many empty passwords, how much failed-login
  pressure.
- Process command lines and arguments never enter it.
  Processes appear by name, with their processor and
  memory use.
- Log message text never enters it. Error groups carry
  the unit, the count, the times, and the hint, so a
  pasted bundle cannot leak a path or an address from
  a log line.
- Network addresses and connections never enter it:
  the bundle has no network section. Listening-port
  findings from the checkup can still appear by port
  and process, as the checkup reports them.
- Hardware serial numbers and UUIDs are never read by
  the clinic at all.
- Finding titles and reasons can name files, so home
  paths are shortened to `~` (including `/var/home`
  paths on atomic Fedora), other home folders read
  `/home/user`, and personal user names in the
  remaining text become `user`. A user name standing
  inside a finding id is replaced the same way, so an
  id in a shared bundle can differ from the checkup's
  id; `clinic fix` suggests the closest id when the
  shared one does not match.

The bundle's privacy section lists all of this in the
report itself. Still, review it before posting: finding
titles can name files and services, and package and
unit names are shown as they are.

The bundle runs a fresh checkup but records no
snapshot, like the card and flex runs, so the trend
section reads checkups recorded earlier. Run
`clinic check` first when the trend should include
today. Bundle changes nothing; the fixes stay with
`clinic check`.

## Configuration

```bash
clinic config           # show the effective configuration
clinic config --init    # create a starter file (never overwrites)
clinic --config PATH check   # use a specific config file
```

The config file lives at `~/.config/linux-clinic/config.toml`. The older
location `~/.config/clinic/config.toml` is still read when present: the
legacy file loads first and the new file is layered on top, so existing
setups keep working. `clinic config --init` migrates a legacy file's
settings into the new location instead of replacing them with defaults.
A malformed file is skipped with a warning; settings from the other file
still apply. With an explicit `--config`, a missing or malformed file is
an error, because you named that file.

Every setting is optional. A full example:

```toml
# Checks to skip entirely, by id (see CHECKS.md for the catalog).
ignored_checks = ["ports"]

# Paths no fix may ever touch.
protected_paths = ["/home/me/important"]

# Where trashed files go. Default: ~/.local/share/Trash
# trash_dir = "~/.local/share/Trash"

[thresholds]
journal_cap_mb = 500
artifact_age_days = 90
giant_file_bytes = 1073741824
giant_age_days = 180
trash_age_days = 30
cache_hog_min_bytes = 524288000
journal_min_report_bytes = 104857600

[score_weights]
# How much each area counts toward the 0 to 100 health score.
# These are relative shares: they are scaled to add up to 100, so raising
# one lowers the others. A weight of 0 stops that area from affecting
# the score; its findings are still shown with their reasons.
disk-pressure = 25
boot = 20
failed-services = 20
reclaimable-junk = 15
hygiene = 10
package-freshness = 10
```

Notes on individual settings:

- `ignored_checks` lists check ids to skip. Skipped checks are named in
  the report with the reason "ignored in config".
- `trash_dir` moves where fixes put trashed files, and the trash check
  reads the same directory. A leading `~/` is expanded; a relative path
  is taken relative to your home directory. The safety validation is
  unchanged: protected and critical paths are still refused, and undo
  works the same.
- `score_weights` rebalances the health score. Keys are the category
  keys (`disk-pressure`, `boot`, `failed-services`, `reclaimable-junk`,
  `hygiene`, `package-freshness`); unknown keys are named in a warning
  and ignored. Deductions are still capped per category and every point
  still names its reason; only the category sizes change. `clinic
  config` prints the scaled weights that scoring will use.
- `protected_paths` and `[thresholds]` work as before.

## Safety notes for the tools

- Vitals, logs, net, space, boot, services, packages, users,
  hardware, history, jobs, env, and bundle never change the
  system. They read files and, for logs, run `journalctl` or
  `dmesg` in read-only modes with bounded output. Space reads
  folder sizes and runs `df` for the filesystem totals. Boot
  reads `systemd-analyze` and `systemctl` timing records.
  Services reads `systemctl` service records. Packages reads
  the package manager's local records and list commands, and
  refreshes nothing. Env reads the starting environment and
  folder records, shows only a fixed list of standard
  variables, and never runs shell code. Bundle assembles the
  other reports and writes only where `--out` tells it to.
- No network calls: no DNS lookups, no telemetry, no downloads.
- Reads are bounded (file sizes, entry counts, process counts), so the
  tools stay fast and behave in containers with restricted procfs.
- `clinic config --init` writes only the config file, refuses to
  overwrite an existing one, and says exactly what it did.
