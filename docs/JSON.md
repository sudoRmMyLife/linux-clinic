# JSON output contract

Fifteen commands print JSON for scripts and CI:

| Command | Document |
|---|---|
| `clinic check --json` | The checkup report |
| `clinic vitals --json` | The vitals report |
| `clinic logs --json` | The log digest |
| `clinic net --json` | The network report |
| `clinic space --json` | The space report |
| `clinic boot --json` | The boot report |
| `clinic services --json` | The services report |
| `clinic packages --json` | The packages report |
| `clinic users --json` | The users report |
| `clinic hardware --json` | The hardware report |
| `clinic history --json` | The history report |
| `clinic jobs --json` | The jobs report |
| `clinic env --json` | The env report |
| `clinic startup --json` | The startup report |
| `clinic bundle --json` | The support bundle |

This page is the contract for those fifteen documents. It says what
each field means, which fields may be missing or null, and what
kind of change counts as breaking. Contract tests in
`crates/clinic-core/src/json_contract.rs` pin the shapes described
here; when a test fails, either this page and the tests change in
the same commit, or the code change was an accident.

## Versioning

Every document carries `schema_version`, an integer that starts at
1. Each document versions independently: a breaking change to the
vitals report bumps only the vitals version.

From 1.0 on, the promise is:

- Within one `schema_version`, existing fields keep their name,
  type, unit, and meaning. Fields are not removed or renamed.
- Additive changes do not bump the version: a new field, a new
  check, a new finding id, a new enum value, a new fix step kind.
  Consumers must tolerate unknown fields and unknown enum values
  by ignoring them (or skipping the element that carries them),
  never by failing the whole document.
- Breaking changes bump the version: removing or renaming a field,
  changing a type or unit, changing whether an existing optional
  field is omitted or null, removing or renaming an enum value,
  changing a documented sort order, changing the timestamp format.
- Prose is not part of the contract. Titles, explanations, hints,
  notes, and reasons are written for people and may be reworded in
  any release. Scripts should key on ids, enum values, and numbers,
  never on prose wording.

The clinic's own JSON reading follows the same rules: unknown
fields are ignored, and fields added after version 1 shipped load
with defaults when they are absent, so JSON written by an older
clinic still loads in a newer one.

## Rules for every document

- Standard output carries exactly one JSON document, pretty
  printed, followed by a newline. Warnings and errors go to
  standard error, so piping standard output into a JSON parser is
  always safe.
- Object field order is not guaranteed. Parse the document; do not
  match on text.
- `generated_at_unix` is integer seconds since the Unix epoch
  (UTC). `generated_at` is the same instant as RFC 3339 text in
  UTC with second precision, for example `2026-12-06T01:31:59Z`.
- Integers are JSON integers. Floats may print with several
  decimal places; compare them with a tolerance, not for equality.
  No field ever carries NaN or infinity: values that cannot be
  represented are sanitized or rejected while parsing system data.
- Arrays whose order is documented below keep that order. Arrays
  of prose lines (`notes`, `unavailable`, `changes`) are in
  reading order and carry no machine meaning.

### Missing fields and null

The fifteen documents use two rules, frozen per document:

- The checkup report omits optional fields when they have no
  value. A finding without a fix has no `fix` key; a distro
  without a support end date has no `support_end` key. Test for
  presence, not for null.
- The vitals, logs, net, space, boot, services, packages, users, hardware, history, jobs, env, and bundle reports always
  carry their fields and use null for "no value". A vitals report
  on a machine whose memory figures cannot be read has
  `"memory": null`.

New fields follow the rule of the document they join.

## The checkup report (`clinic check --json`)

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Document version, currently 1 |
| `generated_at_unix` | integer | When the checkup ran, epoch seconds |
| `generated_at` | string | Same instant, RFC 3339 UTC |
| `distro` | object | Detected distribution, see below |
| `score` | object | Health score breakdown, see below |
| `findings` | array | Diagnosed issues, most severe first |
| `skipped` | array | Checks that could not run, with reasons |
| `changes` | array of strings | "What changed since last checkup" lines. JSON runs on a real machine do not save snapshots, so this is empty there today; `check --demo --json` shows sample lines |

### `distro`

| Field | Type | Meaning |
|---|---|---|
| `id` | string | os-release `ID`, lowercased (`ubuntu`, `arch`, `unknown`) |
| `name` | string | Display name from os-release |
| `version_id` | string | os-release `VERSION_ID`; may be empty |
| `family` | string | One of `arch`, `debian`, `fedora`, `suse`, `alpine`, `unknown` |
| `support_end` | string, omitted when unknown | `SUPPORT_END` from os-release, `YYYY-MM-DD` |

### `score`

| Field | Type | Meaning |
|---|---|---|
| `total` | integer | Health score, 0 to 100. Floored: any deduction moves it below 100 |
| `mood` | string | `thriving` (90-100), `healthy` (70-89), `sluggish` (45-69), or `critical` (0-44) |
| `categories` | array | Always all six categories, in the fixed order below |

Each category object:

| Field | Type | Meaning |
|---|---|---|
| `category` | string | `disk-pressure`, `boot`, `failed-services`, `reclaimable-junk`, `hygiene`, `package-freshness` (in this order) |
| `weight` | number | Category weight; the six weights sum to 100 by default |
| `deducted` | number | Points deducted, capped at the weight |
| `reasons` | array | One entry per deduction: `finding_id`, `points`, `reason` (prose). The points always sum to `deducted` |

### `findings`

Sorted by severity (most severe first), then by reclaimable bytes,
then by seconds.

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Lookup key for `clinic fix <id>`. Stable for the same subject; a `-2`, `-3` suffix is added when two findings in one report would collide. Read ids from the report you act on |
| `check_id` | string | Id of the check that produced the finding; the same ids the config ignore list uses |
| `family` | string | `disk`, `boot`, `services`, `hygiene`, or `packages` |
| `title` | string | Headline, prose |
| `explanation` | string | Plain-language explanation, prose |
| `severity` | string | `info`, `low`, `medium`, `high`, or `critical` |
| `impact` | object | Measurable cost; always present, may be `{}` |
| `impact.bytes` | integer, omitted when none | Bytes a fix could reclaim, or bytes at risk |
| `impact.seconds` | number, omitted when none | Seconds of boot or wait time involved |
| `deduction` | object, omitted when none | Score deduction: `category`, `points` (positive), `reason` (prose) |
| `fix` | object, omitted when none | Treatment plan, see below. Absent means report only: no safe automatic fix |

### `fix` and its steps

| Field | Type | Meaning |
|---|---|---|
| `title` | string | What the fix does, prose |
| `safety` | string | `safe` (eligible for `clinic fix --all-safe`, always reversible) or `confirm` (asks first; may contain irreversible steps) |
| `steps` | array | Steps in execution order |
| `warning` | string, omitted when none | Extra warning shown before applying, prose |

Each step is an object tagged by `kind`:

| `kind` | Fields | Meaning |
|---|---|---|
| `command` | `program`, `args` (array of strings), `sudo` (boolean), `description`, `undo` (step, omitted when none) | Run one command with exactly this argv; execution never goes through a shell. `undo` is the inverse step, when one exists |
| `trash` | `paths` (array of strings), `sudo`, `description` | Move paths to the trash with restore metadata. Paths are always valid UTF-8; a fix whose paths are not is dropped and the finding explains why |
| `chmod` | `path`, `mode`, `sudo`, `description` | Set permission bits. `mode` is the decimal integer of the bits (448 means 0700). `sudo` true runs through sudo and only ever tightens a regular file; absent in JSON written before the field existed means false |
| `empty-trash-old` | `older_than_days`, `description` | Permanently delete trash items older than the given days. Irreversible by definition; plans using it are always `confirm` |

Consumers that only read reports (score gates, dashboards) can
ignore `fix` entirely. Consumers that parse fix plans must skip
step kinds they do not recognize instead of failing.

### `skipped`

Each entry is `check_id` plus a prose `reason` ("smartctl is not
installed", "no battery found on this machine"). A skipped check
never deducts points; it means "not examined", not "healthy".

## The vitals report (`clinic vitals --json`)

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Currently 1 |
| `generated_at_unix`, `generated_at` | integer, string | As above |
| `verdict` | string | One-line read: `Comfortable`, `Busy but coping`, or `Worth a look`. Display text; use `notes[].level` for logic |
| `notes` | array | Plain-language read. Each note: `level` (`good`, `watch`, or `look`) and prose `text` |
| `cpu` | object or null | Processor figures, null when `/proc/stat` cannot be read |
| `memory` | object or null | Memory figures, null when `/proc/meminfo` cannot be read |
| `load` | object or null | Load averages, null when unreadable |
| `uptime_seconds` | integer or null | Seconds since boot |
| `pressure` | object or null | Pressure stall figures; null on kernels without PSI |
| `temperatures` | array | Sensor readings; empty when none are readable |
| `top_cpu` | array | Processes by processor use, descending |
| `top_memory` | array | Processes by memory use, descending |
| `unavailable` | array of strings | What could not be read on this system, and why (prose) |

Nested objects:

- `cpu`: `model` (string or null), `cores` (integer),
  `busy_percent`, `user_percent`, `system_percent`,
  `iowait_percent` (numbers, 0 to 100, measured over the sample),
  `sample_ms` (integer, the sampling interval used).
- `memory`: `total_bytes`, `available_bytes` (memory available
  for new programs without swapping; the number that matters),
  `used_bytes` (total minus available), `cached_bytes`,
  `swap_total_bytes`, `swap_used_bytes`. All integers.
- `load`: `one`, `five`, `fifteen` (numbers), `running`,
  `total_tasks` (integers).
- `pressure`: `cpu_some_avg10`, `memory_some_avg10`,
  `io_some_avg10` (numbers, percent of the last ten seconds spent
  waiting, or null per field when that file is unreadable).
- `temperatures[]`: `label` (string), `celsius` (number).
- `top_cpu[]` and `top_memory[]`: `pid` (integer), `name`,
  `command` (strings; kernel threads show as `[name]`),
  `cpu_percent` (number; percent of one core, can pass 100 for
  multithreaded programs), `cpu_share_percent` (number, 0 to 100,
  share of the whole machine), `rss_bytes` (integer), `threads`
  (integer), `state` (the kernel's one-letter process state:
  `R`, `S`, `D`, `Z`, `T`, `I`, or another kernel letter).
  Both lists hold at most the `--top` count (clamped to 1-50).

## The log digest (`clinic logs --json`)

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Currently 1 |
| `generated_at_unix`, `generated_at` | integer, string | As above |
| `source` | string | `journal`, `log-files`, `kernel-log`, or `none` |
| `source_detail` | string | How the source was read, prose |
| `window` | string | The time window covered, prose (for example `since 24 hours ago`) |
| `scanned` | integer | Entries read from the source |
| `total_errors` | integer | Error entries that went into grouping |
| `groups` | array | Grouped errors, most severe first |
| `hidden_groups` | integer | Groups beyond the `--limit` display cap |
| `busiest_unit` | object or null | `unit` and `count` of the unit with the most entries; null when there are no entries |
| `logrotate` | object | The log rotation rules, judged against the files that exist. The logrotate check scores it. Additive in schema version 1: reports written before this section existed load with the not-collected summary (`state` `unknown`) |
| `notes` | array of strings | Reading guidance, prose |
| `unavailable` | array of strings | Sources that could not be read, prose |

Groups sort by worst priority (most severe first), then by count
descending, then by recency. Each group:

| Field | Type | Meaning |
|---|---|---|
| `unit` | string | systemd unit or syslog identifier |
| `signature` | string | The message with numbers, hex ids, and login usernames blanked out; the grouping label. Display text: grouping details may improve between releases |
| `count` | integer | Entries in the group |
| `worst_priority` | integer | Lowest (most severe) syslog priority in the group: 0 emergency to 7 debug |
| `first_seen`, `last_seen` | string | Display timestamps. Journal entries use RFC 3339 UTC; log-file entries keep the file's own date text; kernel entries say `boot +Ns`. Use the unix fields for arithmetic |
| `first_seen_unix`, `last_seen_unix` | integer or null | Epoch seconds when the source carries real timestamps (journal); null for log-file and kernel sources |
| `sample` | string | One real message from the group, unmodified |
| `hint` | string | What this usually means, prose |
| `suggested_command` | string or null | A command the reader can run to dig deeper. Printed for the user; the clinic never runs it |

The `logrotate` object:

- `logrotate`: `state` (`healthy`, `broken`, or
  `unknown`), `faults` (at most 10), `hidden_faults`,
  `files_total` (configuration files read, includes
  counted), `blocks_total`, `paths_total` (log paths
  named in blocks), `paths_checked` (judged by
  existence or excused by `missingok`),
  `paths_may_be_absent` (allowed to be absent by
  `missingok`), `unjudgeable` (paths that could not
  be judged either way: removable mounts, relative
  paths, folder globs), `detail` (prose). No main
  configuration and no snippets reads `healthy` with
  `files_total` 0; snippets with no main configuration
  to include them read `broken`. A container and an
  unreadable configuration file read `unknown` with
  the reason in `detail`.
- `logrotate.faults[]`: `kind` (`missing-main-config`,
  `missing-log-path`, `missing-include`,
  `missing-olddir`, `duplicate-log-path`,
  `missing-script-program`,
  `script-program-not-executable`, or
  `unreadable-config`), `file` (the configuration
  file the fault sits in), `line` (1-based line
  number, or null when the fault sits on no one
  line), `subject` (the path the fault is about, as
  written, or null), `detail` (prose). Script
  arguments and log contents are never carried.

## The network report (`clinic net --json`)

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Currently 1 |
| `generated_at_unix`, `generated_at` | integer, string | As above |
| `listeners` | array | Listening ports, sorted by port, then protocol |
| `firewall` | object | Host firewall state (below). Absent in JSON written before the firewall object existed; consumers must treat a missing `firewall` as state `unknown` |
| `name_lookups` | object | Name lookup (DNS) configuration state (below). Absent in JSON written before the name lookup object existed; consumers must treat a missing `name_lookups` as state `unknown` |
| `ssh_server` | object | SSH server settings state (below). Absent in JSON written before the SSH server object existed; consumers must treat a missing `ssh_server` as state `unknown` |
| `connections` | array | Active connections, sorted by process name, then remote address |
| `hidden_connections` | integer | Connections beyond the `--limit` cap (clamped to 1-200) |
| `other_states` | array | Counts of transitional TCP states, by count descending |
| `interfaces` | array | Per-interface byte counters |
| `notes` | array of strings | Reading guidance, prose |
| `unavailable` | array of strings | What could not be read, prose |

Each listener:

| Field | Type | Meaning |
|---|---|---|
| `proto` | string | `tcp` or `udp` |
| `address` | string | Display address. The IPv4 and IPv6 forms of one listener merge into one entry, so this can read `0.0.0.0, [::]`. Use `port` and `scope` for logic |
| `port` | integer | Port number |
| `scope` | string | `loopback` (this machine only), `all-interfaces`, or `specific` (one interface address) |
| `process` | object or null | Owning process: `pid`, `name`. Null when the owner belongs to another user and cannot be named without sudo |
| `service` | string or null | What this port usually is, when recognized (prose) |
| `verdict` | string | `expected` or `worth a look` |
| `explanation` | string | Why that verdict, prose |

The `firewall` object:

| Field | Type | Meaning |
|---|---|---|
| `state` | string | `active` (a firewall guards incoming traffic), `inactive` (installed but off, or rules that guard nothing), `not-installed` (no firewall tooling found), or `unknown` (tooling exists but the state could not be verified, usually because reading rules needs administrator access; containers also report `unknown`) |
| `tool` | string or null | `ufw`, `firewalld`, `nftables`, or `iptables`; null when no tool was found or the state cannot be tied to one tool |
| `default_input_policy` | string or null | `drop`, `reject`, or `accept`; null when it cannot be read |
| `open_ports` | array of strings | Ports the firewall lists as open, as `22/tcp`, sorted by port then protocol, at most 50. Empty when no rules could be read |
| `open_services` | array of strings | Named services the firewall lists as open (firewalld service names, ufw app profiles), sorted, at most 50 |
| `rules_known` | boolean | True when the open lists reflect rules the clinic actually read. False when they are empty because the rules need administrator access; an empty list with `rules_known` false means "not read", never "nothing open" |
| `detail` | string | Plain-language read of the state and its limits (prose) |

The `name_lookups` object:

| Field | Type | Meaning |
|---|---|---|
| `state` | string | `configured` (the settings are complete; no test query was sent, so this never claims a lookup was witnessed), `degraded` (lookups mostly work but part of the configuration is off), `broken` (lookups fail or fall back to nothing), or `unknown` (settings could not be read, or a container runtime manages them) |
| `resolv_conf` | string | `present`, `missing`, `dangling-symlink`, or `unreadable` |
| `resolv_conf_target` | string or null | The link target when `resolv_conf` is `dangling-symlink`; null otherwise |
| `nameservers` | array of strings | Valid nameserver addresses from resolv.conf, in file order, at most 10 |
| `invalid_nameservers` | array of strings | Nameserver values that are not addresses; programs ignore these lines |
| `search_domains` | array of strings | Search domains from resolv.conf, at most 10 |
| `stub_resolver` | boolean | The systemd-resolved stub address 127.0.0.53 is among the nameservers |
| `stub_listening` | boolean | A socket listens on the stub address, so it answers even when the unit state reads stopped |
| `resolved_active` | boolean or null | systemd-resolved is active; null when systemd did not answer |
| `resolved_startable` | boolean or null | The resolved unit can be started (enabled, enabled at runtime, static, or indirect); null when systemd did not answer |
| `upstream_dns` | array of strings | DNS servers systemd-resolved reports globally and per link, deduplicated, at most 10. Only read when resolved is active |
| `upstream_known` | boolean | True when resolvectl output parsed with recognizable sections, so an empty `upstream_dns` means none configured, never not read |
| `local_resolver_listening` | boolean | A resolver listens on port 53 at a loopback or wildcard address |
| `nss_files` | boolean or null | The nsswitch hosts line consults the hosts file; null when no hosts line could be read |
| `nss_network_source` | boolean or null | The nsswitch hosts line consults a network name source (dns, resolve, or an mdns variant); null when no hosts line could be read |
| `nss_resolve` | boolean | The nsswitch hosts line uses nss-resolve, so lookups go to systemd-resolved directly |
| `localhost` | string | `loopback` (localhost maps to this machine), `missing` (the hosts file never names it), `wrong-address` (named only at non-loopback addresses), `hosts-missing` (no hosts file), or `unknown` |
| `container` | boolean | True when a container runtime manages these settings; the state is then `unknown` |
| `detail` | string | Plain-language read of the state and its limits (prose) |

The `ssh_server` object:

| Field | Type | Meaning |
|---|---|---|
| `state` | string | `not-installed` (no sshd configuration found), `dormant` (configured but nothing listens on the SSH ports), `guarded` (listening with no provable fault), `risky` (listening with a setting that invites attack, or a loose host key), or `unknown` (configuration unreadable, or a container owns it) |
| `config_present` | boolean | An sshd configuration file exists |
| `listening` | boolean | Something listens on one of the configured SSH ports |
| `ports` | array of integers | Configured SSH ports in configuration order; 22 when none is set. Empty when no configuration was read |
| `permit_root_login` | string | Effective `PermitRootLogin`: `yes`, `prohibit-password` (the OpenSSH default), `forced-commands-only`, or `no` |
| `password_authentication` | boolean | Effective `PasswordAuthentication` |
| `kbd_interactive_authentication` | boolean | Effective `KbdInteractiveAuthentication` (the `ChallengeResponseAuthentication` alias counts as the same setting) |
| `pubkey_authentication` | boolean | Effective `PubkeyAuthentication` |
| `permit_empty_passwords` | boolean | Effective `PermitEmptyPasswords` |
| `password_path_sufficient` | boolean | A password alone can complete a login: a password method is on and `AuthenticationMethods` does not force a key as well |
| `auth_methods_require_pubkey` | boolean | Every `AuthenticationMethods` alternative requires a public key |
| `max_auth_tries` | integer | Effective `MaxAuthTries` (6 by default) |
| `restrictions_present` | boolean | An `AllowUsers`, `AllowGroups`, `DenyUsers`, or `DenyGroups` line narrows who may sign in |
| `match_blocks_present` | boolean | The configuration carries conditional `Match` sections; the settings above are the global ones |
| `loose_host_keys` | array | Host key files readable by group or others, at most 10. Each entry: `path` and `mode` (permission bits as a decimal integer, 420 means 0644) |
| `host_keys_checked` | integer | Host key files examined |
| `container` | boolean | True when a container runtime owns the configuration; the state is then `unknown` |
| `detail` | string | Plain-language read of the state and its limits (prose) |

Each connection: `proto`, `local` and `remote` (display
`address:port` strings; IPv6 in brackets), `state` (a TCP state
label such as `ESTABLISHED`, `TIME_WAIT`, `CLOSE_WAIT`, or
`active` for UDP), `remote_kind` (`this machine`,
`local network`, or `internet`), and `process` (object or null,
as above).

Each `other_states` entry: `state` (TCP state label), `count`,
`explanation` (prose). Each `interfaces` entry: `name`,
`received_bytes`, `sent_bytes`: the kernel's raw counters since
boot, which reset when an interface restarts.

## The space report (`clinic space --json`)

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Currently 1 |
| `generated_at_unix`, `generated_at` | integer, string | As above |
| `root` | string | The scanned folder or file, as an absolute path |
| `verdict` | string | One-line read: `Room to spare`, `Getting full`, `Nearly full`, `Worth a look`, or `Nothing scanned`. Display text; use `notes[].level` and `filesystem.use_percent` for logic |
| `notes` | array | Plain-language read. Each note: `level` (`good`, `watch`, or `look`) and prose `text` |
| `filesystem` | object or null | Totals for the filesystem holding `root`, from `df`; null when they cannot be read |
| `scanned_bytes` | integer | Apparent bytes counted under `root`. Hard links count once; links are not followed |
| `files`, `directories`, `symlinks` | integer | Entries counted by kind. The root folder itself counts as one directory |
| `unreadable` | integer | Entries that could not be read (permissions) and were left out; above 0, `scanned_bytes` is a floor |
| `duplicate_hardlinks` | integer | Hard links whose bytes were already counted under another name |
| `skipped_other_filesystems` | integer | Mounted filesystems inside the scanned area left out to stay on one disk (always 0 with `--cross-filesystems`) |
| `truncated` | boolean | True when the scan stopped at the entry limit; totals are a floor |
| `breakdown` | array | Top-level entries of `root`, largest first (ties by path), at most the `--top` count (clamped to 1-100) |
| `hidden_breakdown_entries` | integer | Breakdown entries beyond the `--top` cap |
| `largest_files` | array | Largest single files under `root`, largest first (ties by path), at most the `--top` count |
| `categories` | array | Category sizes, largest first. Only categories holding bytes appear, and they add up to `scanned_bytes` |
| `unavailable` | array of strings | What could not be read on this system, and why (prose) |

Nested objects:

- `filesystem`: `source` (device or source name), `mount_point`,
  `total_bytes`, `used_bytes`, `available_bytes` (integers),
  `use_percent` (number, 0 to 100 as `df` reports it; it can pass
  100 on filesystems with reserved space in some `df` outputs, so
  treat it as the `df` figure, not a computed ratio).
- `breakdown[]`: `name` (entry name), `path` (absolute path),
  `kind` (`directory`, `file`, `symlink`, or `other`), `bytes`
  (integer; for a folder, the sum under it), `percent_of_scanned`
  (number, share of `scanned_bytes`; 0 when nothing was scanned),
  `files` (integer files counted under the entry; 1 for a file
  entry, 0 for links), `explanation` (prose).
- `largest_files[]`: `path`, `bytes`, `percent_of_scanned`,
  `modified_unix` (integer epoch seconds, or null when the
  modification time cannot be read), `note` (prose on the file
  type).
- `categories[]`: `category` (`cache`, `trash`, `dev-artifacts`,
  `downloads`, `media`, or `other`), `bytes`,
  `percent_of_scanned`, `explanation` (prose). Grouping is by
  folder name and file type, first matching rule wins (trash,
  then cache, then dev-artifacts, then downloads, then media);
  grouping details may improve between releases, so key logic on
  `scanned_bytes` and `breakdown`, not on category borders.

Sizes are apparent sizes (file byte lengths). A sparse file can
occupy less on disk than its length; `filesystem` carries the
authoritative disk figures.

When `root` is the filesystem's mount point, the scan completed,
and `used_bytes` exceeds `scanned_bytes` by at least 1 GiB and at
least a tenth of `used_bytes`, `notes` gains a `watch` note about
the unaccounted space pointing at deleted files held open by
running programs. The gap is a signpost, not a measured figure:
file lengths and disk blocks differ, and unreadable entries sit
outside the walk. Scripts that need the measured held space use
the checkup report's deleted-open finding.

## The boot report (`clinic boot --json`)

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Currently 1 |
| `generated_at_unix`, `generated_at` | integer, string | As above |
| `verdict` | string | One-line read: `Fast boot`, `Normal boot`, `Slow boot`, `Worth a look`, or `No boot timing data`. Display text; use `total_seconds`, `failed_units`, and `notes[].level` for logic |
| `notes` | array | Plain-language read. Each note: `level` (`good`, `watch`, or `look`) and prose `text` |
| `total_seconds` | number or null | Total boot time when systemd reported one (firmware to finished). Null when only some phases were reported, as in containers and virtual machines |
| `phases` | array | Boot phases in boot order. Empty when systemd reported no phase split |
| `target` | string or null | The target systemd says was reached, such as `graphical.target`; null when not reported |
| `target_reached_seconds` | number or null | When that target was reached, seconds into the userspace phase |
| `system_state` | string or null | `systemctl is-system-running` state (`running`, `degraded`, `starting`, and friends); null when it cannot be read |
| `slowest` | array | Slowest-starting units, slowest first (ties by unit name), at most the `--top` count (clamped to 1-100) |
| `hidden_units` | integer | Timed units beyond the `--top` cap |
| `units_measured` | integer | Units with timing data in total |
| `critical_chain` | array | The chain of units the boot waited on, target first, at most 15 steps |
| `failed_units` | array of strings | Units in a failed state right now, at most 20 |
| `mount_table` | object | The startup mount list (/etc/fstab) judged against the devices and folders that exist. Additive in schema version 1: reports written before this section existed load with the not-collected summary |
| `boot_entries` | object | The firmware boot entries judged against the loader files on their mounted EFI system partitions. Additive in schema version 1: reports written before this section existed load with the not-collected summary |
| `initramfs` | object | The kernel and early-boot image pairing in /boot. Additive in schema version 1: reports written before this section existed load with the not-collected summary |
| `sysctl_config` | object | The kernel settings written for boot, judged against the keys under /proc/sys. The sysctl-config check scores it. Additive in schema version 1: reports written before this section existed load with the not-collected summary |
| `modules_load` | object | The kernel modules requested at boot, judged against the running kernel's module index. The modules-load check scores it. Additive in schema version 1: reports written before this section existed load with the not-collected summary |
| `crypttab` | object | The encrypted drives set to unlock at boot (/etc/crypttab), judged against the devices and key paths that exist and the permission bits that keep a key file private. The crypttab check scores it. Additive in schema version 1: reports written before this section existed load with the not-collected summary |
| `tmpfiles` | object | The temporary file rules that create and clean the runtime folders, judged against the types, modes, ages, and accounts that exist. The tmpfiles check scores it. Additive in schema version 1: reports written before this section existed load with the not-collected summary |
| `unavailable` | array of strings | What could not be read on this system, and why (prose) |

Nested objects:

- `phases[]`: `phase` (`firmware`, `loader`, `kernel`, `initrd`,
  or `userspace`), `seconds` (number), `percent_of_total` (number,
  share of `total_seconds`, or of the summed phases when no total
  was reported; 0 when neither exists), `explanation` (prose).
- `slowest[]`: `unit` (unit name), `seconds` (number; how long
  the unit took to start. Units start in parallel, so these times
  overlap and do not add up to the boot total),
  `percent_of_userspace` (number, share of the userspace phase
  for scale, capped at 100; 0 when the userspace time is
  unknown), `note` (prose on what the unit does, or null for
  units the clinic does not recognize).
- `critical_chain[]`: `unit`, `active_at_seconds` (number; when
  the unit became active, seconds after userspace start),
  `start_seconds` (number, or null when systemd did not report
  how long the unit took to start).
- `mount_table`: `state` (`sound`, `degraded`, `broken`, or
  `unknown`; broken means a drive the boot mounts is missing
  without a `nofail`, so the next boot can stall or drop to
  emergency mode), `entries_total` (integer; list entries,
  comments and blanks aside), `entries_checked` (integer;
  entries whose device and folder could be judged),
  `entries_may_be_absent` (integer; entries with `nofail` or
  `noauto`, allowed to name an absent drive), `problems`
  (array, at most 10, in line order), `problems_hidden`
  (integer), `container` (boolean), `detail` (prose).
- `mount_table.problems[]`: `kind` (`missing-device`,
  `missing-swap`, `missing-mount-point`, `missing-bind-source`,
  `duplicate-mount-point`, or `unreadable-line`), `line`
  (integer; 1-based line in /etc/fstab), `device` (string, as
  written; empty for an unreadable line), `mount_point`
  (string), `fs_type` (string), `detail` (prose).
- `boot_entries`: `state` (`sound`, `degraded`, `broken`,
  `not-uefi`, or `unknown`; broken means every entry the
  firmware would try was judged and none points at a loader
  that exists), `entries_total` (integer; Boot#### variables
  read), `entries_in_order` (integer; entries the boot order
  lists), `entries_checked` (integer; listed entries whose
  loader file could be judged), `entries_unverifiable`
  (integer; listed entries that could not be judged, because
  their partition is not mounted or they name no loader
  file), `entries` (array, at most 24, in boot order),
  `entries_hidden` (integer), `container` (boolean),
  `detail` (prose).
- `boot_entries.entries[]`: `number` (integer; Boot0003 is
  3), `description` (string, the firmware label sanitized
  for display, or null for a dangling boot order reference),
  `active` (boolean; whether the firmware will try the
  entry), `order_position` (integer, 1-based, or null),
  `loader_path` (string as stored, with backslashes, or
  null when the entry names no file), `status` (`ok`,
  `missing`, `unverifiable`, `inactive`, or `dangling`),
  `detail` (prose). Only active entries whose partition
  GUID matches a mounted EFI system partition are judged
  `ok` or `missing`; everything else is `unverifiable` or
  `inactive` and never scores.
- `initramfs`: `state` (`sound`, `degraded`, `broken`, or
  `unknown`; broken means the running or newest kernel, or
  every kernel, has no working early-boot image, so the next
  reboot can stop before the root disk is found; degraded
  means only older kernels are affected), `kernels_total`
  (integer; kernel images judged in /boot), `kernels_paired`
  (integer; kernels with an image beside them), `faults`
  (array, at most 10, running and newest first),
  `hidden_faults` (integer), `container` (boolean), `detail`
  (prose). A missing image is a fault only when the machine
  provably boots with one (a sibling kernel has its image, or
  the image builder is configured); a machine that may boot
  without an image by design reads `unknown`, never `sound`.
- `initramfs.faults[]`: `kind` (`missing-image`,
  `empty-image`, `truncated-image`, or `empty-kernel`),
  `kernel_file` (the /boot kernel file name), `kernel` (the
  version or flavor it names), `image_file` (the expected or
  found image file name, or null for an empty kernel),
  `running` (boolean; this is the kernel running now),
  `newest` (boolean; the newest versioned kernel in /boot),
  `detail` (prose).
- `sysctl_config`: `state` (`healthy`, `broken`, or
  `unknown`; broken means a kernel setting written for
  boot never takes effect), `faults` (array, at most
  10, in file and line order), `hidden_faults`
  (integer), `settings_checked` (integer; assignment
  lines judged against /proc/sys), `files_checked`
  (integer; config files read and judged),
  `unjudgeable` (integer; settings that could not be
  judged either way, such as glob keys, counted and
  never faulted), `detail` (prose). No settings
  written at all reads `healthy`; a container, no
  /proc/sys folder, or a config file that could not
  be read reads `unknown`, never `healthy`.
- `sysctl_config.faults[]`: `kind` (`unknown-key`,
  `malformed-line`, or `ignored-file`), `file` (the
  config file path), `line` (integer, 1-based; for an
  ignored file, its first assignment line), `subject`
  (the kernel setting the fault is about, or null for
  a malformed line), `detail` (prose). The written
  value is never carried.
- `modules_load`: `state` (`healthy`, `broken`, or
  `unknown`; broken means a kernel module requested
  at boot never loads), `faults` (array, at most 10,
  in file and line order), `hidden_faults` (integer),
  `modules_checked` (integer; module requests judged
  against the running kernel's index), `files_checked`
  (integer; config files read and judged),
  `unjudgeable` (integer; requests that could not be
  judged either way, such as names outside the plain
  set or unresolved names under an incomplete index,
  counted and never faulted), `kernel_release` (the
  running kernel release the requests were judged
  against, or null when it could not be read),
  `detail` (prose). No requests written at all reads
  `healthy`; a container, no module folder or index
  for the running kernel while requests exist, or a
  config file that could not be read reads `unknown`,
  never `healthy`.
- `modules_load.faults[]`: `kind` (`unknown-module`
  or `ignored-file`), `file` (the config file path),
  `line` (integer, 1-based; for an ignored file, its
  first request line), `subject` (the module the
  fault is about), `detail` (prose). Arguments
  written after the module name are never carried.
- `crypttab`: `state` (`healthy`, `degraded`,
  `broken`, or `unknown`; broken means an encrypted
  drive set to unlock at boot, or the key, header,
  or script that opens it, is missing), `faults`
  (array, at most 10, in line order), `hidden_faults`
  (integer), `entries_total` (integer; entries in
  the list), `entries_checked` (integer; entries
  whose source device could be judged or was
  excused), `entries_may_be_absent` (integer;
  `nofail` and `noauto` entries), `unjudgeable`
  (integer; devices and paths that could not be
  judged either way, such as layered devices and
  removable-mount key paths, counted and never
  faulted), `detail` (prose). No /etc/crypttab at
  all, or a file naming no drives, reads `healthy`
  with zero entries; a container or an unreadable
  file reads `unknown`, never `healthy`.
- `crypttab.faults[]`: `kind` (`missing-device`,
  `missing-key-file`, `missing-header`,
  `missing-script`, `duplicate-target`,
  `unreadable-line`, or `loose-key-file`), `line`
  (integer, 1-based), `target` (the target name the
  line claims, or null for an unreadable line),
  `subject` (the device or path the fault is about,
  as written, or null for an unreadable line),
  `detail` (prose). A `loose-key-file` fault also
  carries `mode` (the key file's permission bits,
  for example 420 for mode 644) and `exposure`
  (`everyone`, `group`, or `not-exposed`: how far
  the loose bits provably reach, folders above the
  file and group membership counted); both fields
  are absent on other kinds and in reports written
  before they existed. Key file contents are never
  read or carried.
- `tmpfiles`: `state` (`healthy`, `broken`, or
  `unknown`; broken means a temporary file rule
  systemd should apply at boot or on its cleanup
  timer never runs), `faults` (array, at most 10,
  in file and line order), `hidden_faults`
  (integer), `entries_checked` (integer; entries
  judged in files systemd reads), `files_checked`
  (integer; config files read and judged),
  `unjudgeable` (integer; entries and fields that
  could not be judged either way, such as a
  specifier account or a copy source under a
  runtime folder, counted and never faulted),
  `detail` (prose). No configuration files at all
  reads `healthy` with zero files; a container or
  a config file that could not be read reads
  `unknown`, never `healthy`.
- `tmpfiles.faults[]`: `kind` (`unknown-type`,
  `malformed-line`, `relative-path`, `bad-mode`,
  `bad-age`, `missing-user`, `missing-group`,
  `missing-copy-source`, or `ignored-file`),
  `file` (the config file path), `line` (integer,
  1-based; for an ignored file, its first
  entry-shaped line), `subject` (the path or
  account name the fault is about, or null for a
  malformed line), `detail` (prose). The argument
  a line carries is never carried, the copy
  source path excepted.

Times come from systemd's own accounting (`systemd-analyze time`,
`blame`, and `critical-chain`). A blame time can pass the moment
the target was reached, because a unit can finish starting after
the boot is declared done; that is why `percent_of_userspace` is
a scale, not a slice.

## The services report (`clinic services --json`)

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Currently 1 |
| `generated_at_unix`, `generated_at` | integer, string | As above |
| `verdict` | string | One-line read: `All quiet`, `Worth a look`, or `No service data`. Display text; use `summary.failed`, `summary.memory_known`, and `notes[].level` for logic |
| `notes` | array | Plain-language read. Each note: `level` (`good`, `watch`, or `look`) and prose `text` |
| `summary` | object | Counts and totals; see below |
| `running` | array | Running services, heaviest first where memory is known (services without a memory figure last), ties by unit name then scope. At most the `--top` count (clamped to 1-200) |
| `hidden_running` | integer | Running services beyond the `--top` cap |
| `enabled_not_running` | array | Services set to start at boot or login but not running now, by unit name, at most 50 |
| `hidden_enabled_not_running` | integer | Enabled-but-stopped services beyond the cap |
| `failed` | array | Services in a failed state, by unit name, at most 20. Unit files systemd refused to load count as failed |
| `hidden_failed` | integer | Failed services beyond the cap |
| `unit_programs` | object | Whether the enabled services name programs that exist and can run. The unit-programs check scores it. Reports written before the field existed load with the unknown default |
| `unavailable` | array of strings | What could not be read on this system, and why (prose) |

`summary` fields: `installed` (service files known; aliases and
templates excluded), `running`, `running_system`, `running_user`,
`finished` (one-shot services that ran and finished cleanly),
`enabled_at_boot`, `enabled_not_running`, `failed`, `masked`
(blocked from ever starting), `memory_known` (running services
systemd reports memory for), `memory_total_bytes` (sum of the
reported figures; null when no running service reports memory),
`total_memory_bytes` (total machine memory; null when it cannot
be read).

Nested objects:

- `running[]`, `enabled_not_running[]`, `failed[]` share one
  shape: `unit` (unit name), `scope` (`system` or `user`),
  `state` (`running`, `stopped`, or `failed`; running includes
  services on their way up), `description` (systemd's own
  description, cleaned for display, or null), `note` (prose on
  what the service does, or null for units the clinic does not
  recognize), `starts_at_boot` (boolean; the service file is
  enabled), `main_pid` (integer, or null when the service has no
  main process), `memory_bytes` (integer, or null when systemd
  accounting is off for this service), `cpu_seconds` (number;
  CPU time used since the service started, or null).
- `unit_programs`: `state` (`healthy`, `broken`, or
  `unknown`), `faults` (proven faults, system services
  first, at most 10), `hidden_faults` (faults beyond the
  cap), `container` (boolean; the summary was not judged
  because the machine is a container), `detail` (the
  verdict in plain words). Each fault carries `unit`,
  `scope` (`system` or `user`), `kind`
  (`program-missing`, `program-not-executable`, or
  `unit-file-missing`), `program` (the program path
  judged, inside the unit's `RootDirectory` when one is
  set, or null when the unit file itself is missing),
  `unit_file` (the file the command was read from, or
  null when it is missing), and `detail`. `healthy`
  means every judged command names a program that
  exists and can run; commands that could not be judged
  (a path built from a variable or specifier, a bare
  name, a program inside a `RootImage`, a program that
  could not be examined) are counted in `detail`, never
  scored. `broken` means an enabled service cannot
  start until the program is restored, the unit file is
  fixed, or the service is disabled. `unknown` means
  the enabled services could not be judged (a container,
  no systemd unit folders, no enabled services, nothing
  that could be judged), and never claims a clean bill.

Memory and CPU figures come from systemd's accounting
(`MemoryCurrent`, `CPUUsageNSec`). Accounting is off for many
services by default, so null is common and means "not reported",
never zero. Enabled-but-stopped is not an error state: many
services start on demand, woken by a socket, a timer, or another
service. One-shot services that finished cleanly are counted in
`summary.finished` and appear in no list.

## The packages report (`clinic packages --json`)

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Currently 1 |
| `generated_at_unix`, `generated_at` | integer, string | As above |
| `verdict` | string | One-line read: `All quiet`, `Worth a look`, or `No package data`. Display text; use the `summary` counts and `notes[].level` for logic |
| `notes` | array | Plain-language read. Each note: `level` (`good`, `watch`, or `look`) and prose `text` |
| `distro_name`, `distro_id` | string | Distro display name and id from os-release |
| `package_manager` | string | `pacman`, `apt`, `dnf`, `zypper`, `apk`, or `unknown` |
| `summary` | object | Counts and totals; see below |
| `trust` | object | Whether package sources still verify signatures; see below. Reports written before the field existed load with the `unknown` default |
| `state` | object | Whether the package manager itself can still work; see below. Reports written before the field existed load with the `unknown` default |
| `biggest` | array | Biggest packages first, packages without a size last, ties by name then arch. At most the `--top` count (clamped to 1-200) |
| `hidden_biggest` | integer | Installed packages beyond the `--top` cap |
| `orphans` | array | Orphan packages, biggest first where sizes are known, ties by name then arch, at most 50 |
| `hidden_orphans` | integer | Orphan packages beyond the cap |
| `updates` | array of strings | Names of packages with an update waiting in the local lists, by name, duplicates removed, at most 50 |
| `hidden_updates` | integer | Pending updates beyond the cap |
| `unavailable` | array of strings | What could not be read on this system, and why (prose) |

`summary` fields: `installed` (packages in the manager's
records; dpkg counts only the installed state, rpm skips the
gpg-pubkey key records), `size_known` (installed packages with a
known size), `total_size_bytes` (sum of the known installed
sizes; null when no package reports a size), `manual_count`
(packages the user chose directly; null when the manager does
not mark packages that way, as zypper does not),
`dependency_count` (the rest; null when `manual_count` is null),
`foreign_count` (Arch packages from outside the official
repositories; null on other managers), `held_count` (apt
packages held back from updates; null on other managers),
`orphan_count` (dependency packages nothing needs anymore; null
on apk, which removes them itself, or when the list could not be
read), `orphan_size_bytes` (combined size of the orphans with a
known size; null when the count is unknown or no orphan reports
a size), `pending_updates` (updates waiting in the local lists,
counted after duplicate removal so it agrees with the `updates`
list; null when the list could not be read), `security_updates`
(security updates among the pending ones; only apt marks them,
so null on other managers), `cache_bytes` (downloaded package
cache size; null when the cache directory does not exist),
`snap_packages`, `flatpak_apps`, `flatpak_runtimes` (counts, or
null when snap or flatpak is not installed).

`trust` fields: `state` (`verified` when every package source
read still verifies signatures, or the manager always verifies
as apk does; `unsigned-accepted` when at least one source
accepts unsigned packages; `unknown` when the settings could
not be read or the family is not one whose settings are known),
`offenses` (sources that accept unsigned packages, in file
order, at most 10), `hidden_offenses` (offending sources
beyond the cap), `global_offense` (a global switch covers
every source), `detail` (prose summary of the state; the
package-trust check uses it as its score reason or skip
reason). The trust settings are read from the source
configuration of the detected family (apt sources and
apt.conf switches, dnf and zypper repository files, pacman
SigLevel); commented lines, disabled repositories, and plain
HTTP mirrors never count as offenses.

`state` fields: `state` (`healthy` when the manager's own
audit reports no bad state; `broken` when it reports a state
that blocks or breaks package operations; `unknown` when the
state could not be read or the family has no read-only audit
the clinic trusts), `issues` (proven bad states, in the
manager's report order, at most 10), `hidden_issues` (bad
states beyond the cap), `detail` (prose summary of the state;
the package-state check uses it as its skip reason). The state
is read from the manager's own audit (dpkg's `--audit` report,
the pacman database lock against the process table, dnf's
`check` dependency audit); a lock beside a running pacman is
work in progress and reads healthy.

Nested objects:

- `state.issues[]`: `kind` (`dpkg-bad-state` for a package
  dpkg lists in a bad state, `stale-lock` for a pacman lock
  with no pacman running, `dependency-problem` for a problem
  dnf check reports), `subject` (the package or file the issue
  is about), `detail` (prose: the state in plain words),
  `repair` (prose: the exact repair route with its command).
- `trust.offenses[]`: `source` (prose label for the source),
  `file` (the configuration file the setting lives in),
  `setting` (the setting as written, for example
  `gpgcheck=0`), `repair` (prose: the exact replacement, key
  step first), `global` (true when the setting covers every
  source).
- `biggest[]` and `orphans[]` share one shape: `name` (package
  name), `version` (installed version, or null), `arch` (package
  architecture, or null), `size_bytes` (installed size from the
  manager's own figures, or null when it reports none), `manual`
  (true when the user chose the package directly, false for a
  dependency, or null when the manager does not mark packages
  that way), `note` (prose on what kind of package this is, or
  null for names the clinic does not recognize).

Sizes are the manager's installed-size figures (dpkg
Installed-Size, rpm SIZE, pacman installed size, apk installed
size). They describe what the manager accounts to each package;
the filesystem totals in `clinic space` are the disk truth.
Update and orphan counts come from the local package lists only:
nothing is refreshed, so the counts are as fresh as the last
list refresh. An orphan name the inventory does not carry still
counts, with null size and version.

## The users report (`clinic users --json`)

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Currently 1 |
| `generated_at_unix`, `generated_at` | integer, string | As above |
| `verdict` | string | One-line read: `All quiet`, `Worth a look`, or `No account data`. Display text; use the counts and `notes[].level` for logic |
| `notes` | array | Plain-language read. Each note: `level` (`good`, `watch`, or `look`) and prose `text` |
| `uid_min`, `uid_max` | integer | The personal-account id range from /etc/login.defs (1000 and 60000 when unreadable) |
| `accounts_total` | integer | Account records read from /etc/passwd |
| `human_accounts` | integer | Accounts in the personal id range |
| `system_accounts` | integer | Accounts outside the personal range, root aside (including nobody) |
| `root_accounts` | integer | Accounts with user id 0; more than 1 means another name holds full root power |
| `users` | array | Root and personal accounts, by user id then name, at most 500 |
| `hidden_users` | integer | Personal accounts beyond the cap |
| `system_login_shells` | array | System accounts whose shell allows a login, by name then user id, at most 100 |
| `hidden_system_login_shells` | integer | Such accounts beyond the cap |
| `extra_root_accounts` | array of strings | User id 0 accounts not named root, by name |
| `empty_password_accounts` | array of strings | Accounts with an empty password, by name |
| `faults` | array | Provable faults in the local account files, in fixed kind order; the accounts check scores these. Reports written before the field existed load with an empty array |
| `root_equivalent_group_members` | array | Members of the docker, lxd, and incus-admin groups, by group then user |
| `failed_logins` | object or null | Failed login pressure from the recent records; null when they could not be read |
| `shadow_readable` | boolean | Whether /etc/shadow could be read |
| `sudoers_readable` | boolean | Whether /etc/sudoers could be read |
| `sudo_config` | object | visudo's verdict on the sudo rules: whether sudo accepts its own configuration. The sudo-config check scores it. Reports written before the field existed load with the unknown default |
| `pam_config` | object | Whether the PAM sign-in stacks name modules and included files that exist. The pam-config check scores it. Reports written before the field existed load with the unknown default |
| `sysusers` | object | Whether the sysusers rules name types, accounts, ids, and shells systemd can apply. The sysusers check scores it. Additive in schema version 1: reports written before the field existed load with the not-collected summary |
| `login_config` | object | Whether the account lookup sources name modules that exist and the new-account defaults are values their readers can apply. The login-config check scores it. Additive in schema version 1: reports written before the field existed load with the not-collected summary |
| `unavailable` | array of strings | What could not be read on this system, and why (prose) |

Nested objects:

- `users[]`: `name`, `uid`, `primary_group` (name of the
  primary group, or null when the group list could not be
  read), `full_name` (from the account record, or null),
  `shell` (login shell; an empty field is reported as
  /bin/sh), `can_log_in` (the shell exists and allows an
  interactive login: not nologin, false, true, sync, halt,
  or shutdown), `password_status` (`set`, `locked`, `empty`,
  or `unknown`; hashes are never part of the document),
  `password_last_change_unix` (or null when the shadow file
  carries no date or forces a change at the next login),
  `password_expired` (the password has expired or must
  change at the next login), `account_expires_unix` (or null
  when the account never expires), `is_administrator` (can
  run any command as root), `admin_via` (how the rights
  arrive: `root account`, `sudoers`, `sudoers group rule`,
  `sudo group`, `wheel group`, or `admin group`; empty when
  not an administrator), `passwordless_sudo` (sudo runs at
  least one command without a password; null when the sudo
  rules could not be read, and for root), `passwordless_root`
  (sudo runs any command as root without a password; null
  like `passwordless_sudo`), `limited_sudo` (sudo grants
  specific commands only), `last_login_unix` (or null when
  the account has never logged in or the record could not be
  read), `last_login_from` (host or terminal of the last
  login, or null), `logged_in_now`, `sessions_now`, `home`,
  `home_exists`, `home_owned_by_user` (or null when the home
  folder does not exist).
- `system_login_shells[]`: `name`, `uid`, `shell`,
  `password_status` (same values as above).
- `faults[]`: `kind` (`empty-password-login`,
  `empty-password-no-login`, `extra-root`,
  `duplicate-uid`, `duplicate-name`, `missing-shell`,
  `system-login-password`, `missing-home`,
  `home-wrong-owner`, or `no-administrator`),
  `accounts` (account names involved, at most 10;
  empty for `no-administrator`, which is about the
  machine as a whole), `detail` (plain-language
  statement of the fault). Only states the evidence
  proves become faults: the `no-administrator` kind
  needs a readable shadow file before a locked root
  password is claimed, and the designed
  nobody/nfsnobody user id sharing is not a
  `duplicate-uid`.
- `root_equivalent_group_members[]`: `user`, `group`.
- `sudo_config`: `state` (`healthy`, `broken`, or
  `unknown`), `errors` (proven faults in visudo's report
  order, at most 10), `hidden_errors` (faults beyond the
  cap), `detail` (the verdict in plain words). Each
  error carries `kind` (`syntax`, `missing-file`, or
  `bad-permissions`), `file`, `line` (the line visudo
  names, or null when it names none), and `detail`.
  `healthy` means visudo parsed every rules file with
  no error; `broken` means sudo refuses commands until
  the rules are repaired; `unknown` means the rules
  could not be judged (no sudo installed, the rules
  need administrator access to read, or a rules fault
  the system-files check already scores), and never
  claims a clean bill.
- `pam_config`: `state` (`healthy`, `broken`, or
  `unknown`), `faults` (proven faults in file and line
  order, at most 10), `hidden_faults` (faults beyond
  the cap), `detail` (the verdict in plain words).
  Each fault carries `kind` (`missing-module`,
  `missing-include`, or `empty-stack`), `file`, `line`
  (the line naming the missing piece, or null for a
  whole-stack fault), `subject` (the module, included
  file, or stack step), and `detail`. `healthy` means
  every judged stack names modules and included files
  that exist; `broken` means a sign-in step fails
  until the rules are repaired; `unknown` means the
  stacks could not be judged (no /etc/pam.d folder, no
  module folder to resolve bare names against, a file
  that could not be read, an include cycle), and never
  claims a clean bill.
- `sysusers`: `state` (`healthy`, `broken`, or
  `unknown`), `faults` (proven faults in file and line
  order, at most 10), `hidden_faults` (faults beyond
  the cap), `entries_checked`, `files_checked`,
  `unjudgeable` (entries and fields that could not be
  judged either way), `detail` (the verdict in plain
  words). Each fault carries `kind` (`unknown-type`,
  `malformed-line`, `invalid-name`, `bad-id`,
  `missing-id-file`, `bad-range`, `missing-user`,
  `missing-group`, `id-conflict`, `missing-shell`, or
  `ignored-file`), `file`, `line` (or null), `subject`
  (the account, path, or range the fault is about, or
  null), and `detail`. `healthy` means every judged
  entry names a type, account, id, and shell systemd
  can apply, or no rules are written; `broken` means a
  written line or file never takes effect; `unknown`
  means the rules could not be judged (a container, a
  config file that could not be read, or the summary
  was not collected), and never claims a clean bill.
- `login_config`: `state` (`healthy`, `broken`, or
  `unknown`), `faults` (proven faults in file and line
  order, at most 10), `hidden_faults` (faults beyond
  the cap), `entries_checked`, `files_checked`,
  `unjudgeable` (fields that could not be judged
  either way), `detail` (the verdict in plain words).
  Each fault carries `kind` (`malformed-line`,
  `duplicate-database`, `empty-sources`,
  `missing-module`, `bad-action`, `bad-value`, or
  `inverted-range`), `file`, `line` (or null),
  `subject` (the database, source, or key the fault
  is about, or null), and `detail`. `healthy` means
  every judged source names a module that exists and
  every judged default is a value its reader can
  apply, or neither file is written; `broken` means
  a written setting never takes effect; `unknown`
  means the settings could not be judged (a
  container, a config file that could not be read, or
  the summary was not collected), and never claims a
  clean bill.
- `failed_logins`: `sampled` (failed attempts in the records
  read), `sample_limit` (how many recent records are read at
  most), `top_user` (account the most failures aimed at, or
  null when none are recorded), `top_user_count`.

Administrator rights come from the sudo rules when they are
readable: a group counts only when a rule grants it, so wheel
membership alone grants nothing on systems whose rules do not
grant the wheel group. When the rules cannot be read, rights
fall back to membership in the sudo, wheel, and admin groups,
and `passwordless_sudo` and `passwordless_root` are null.
Password status comes from /etc/shadow when readable, else
from the passwd field where it carries the status itself.
Only local accounts are listed; accounts from a directory
service (LDAP, SSSD) are not in /etc/passwd and are named in
`unavailable` when the system uses one.

## The hardware report (`clinic hardware --json`)

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Currently 1 |
| `generated_at_unix`, `generated_at` | integer, string | As above |
| `verdict` | string | One-line read: `All quiet`, `Worth a look`, or `No hardware data`. Display text; use `notes[].level` for logic |
| `notes` | array | Plain-language read. Each note: `level` (`good`, `watch`, or `look`) and prose `text` |
| `system` | object or null | Firmware identity of the machine; null when no identity field could be read |
| `cpu` | object or null | Processor facts; null when no processor record could be read |
| `memory` | object or null | Memory totals; null when they could not be read |
| `kernel` | object or null | Kernel version and architecture; null when the version could not be read |
| `disks` | array | Storage devices, system disk first, then by size descending, then name; at most 32 |
| `hidden_disks` | integer | Storage devices beyond the cap |
| `graphics` | array | Display controllers, by PCI slot; at most 8 |
| `hidden_graphics` | integer | Display controllers beyond the cap |
| `unavailable` | array of strings | What could not be read on this system, and why (prose) |
| `health` | object | How the parts are holding up. Additive in schema version 1: reports written before this section existed load with an empty health picture |
| `secure_boot` | object | Whether the firmware verifies the boot chain. Additive in schema version 1: reports written before this section existed load with the not-collected summary (`state` `unknown`) |
| `disk_encryption` | object | Whether the storage chains under the system and home filesystems pass through an encryption layer, and whether swap is encrypted. Additive in schema version 1: reports written before this section existed load with the not-collected summary (`state` `unknown`) |
| `udev_rules` | object | The admin-written udev device rules, judged on the helper programs they name and whether the loader reads the files at all. The udev-rules check scores it. Additive in schema version 1: reports written before this section existed load with the not-collected summary (`state` `unknown`) |

Nested objects:

- `system`: `vendor` (system maker, or null), `product`
  (model name, or null), `board` (board maker and model, or
  null), `chassis` (form factor in words: `Desktop`,
  `Laptop`, `Notebook`, `Rack mount`, `Tablet`, and the
  other translated SMBIOS codes; null when the firmware
  does not say or uses an untranslated code),
  `firmware_version` (or null), `firmware_date`
  (`YYYY-MM-DD`, or null when the firmware date cannot be
  parsed), `virtual_machine` (hypervisor name such as
  `QEMU/KVM`, or `virtual machine` when only the processor
  flag gives it away; null on physical hardware). Firmware
  placeholder strings ("To be filled by O.E.M.", "None",
  "0", and friends) read as null. Serial numbers and UUIDs
  are never part of the document.
- `cpu`: `model` (cleaned of trademark marks and the clock
  suffix, or null), `physical_cores` (from the topology
  files when present, else from the processor records; null
  when neither can prove a count, never more than
  `threads`), `threads` (logical processors), `max_mhz`
  (highest reported clock in MHz, or null when the machine
  exposes no frequency data).
- `memory`: `total_bytes` (MemTotal; the kernel's "kB" is
  kibibytes), `swap_total_bytes` (0 when there is no swap).
  Memory type, speed, and slot layout are not in the
  document: reading them needs administrator access, and
  the gap is named in `unavailable`.
- `kernel`: `version` (kernel release), `architecture`
  (machine architecture such as `x86_64`, or null).
- `disks[]`: `name` (kernel device name; the device is
  `/dev/<name>`), `model` (from the device, or null),
  `size_bytes` (sector count times 512), `kind` (`nvme`,
  `ssd`, `hdd`, `flash`, `virtual`, or `unknown`; from the
  device name and the kernel's rotational flag), `removable`
  (removable media), `holds_system` (the root filesystem
  sits on this device; false for every device when the root
  does not map to one disk, as with overlay, LVM, or RAID).
  Zero-size devices (empty card readers) are not listed.
  Loop, ram, device-mapper, RAID, and optical devices are
  not listed.
- `graphics[]`: `name` (model name from `lspci`, or null
  when `lspci` is not installed or does not name the
  device), `vendor` (chip maker in words, or `Unknown`),
  `vendor_id` and `device_id` (PCI ids as the kernel writes
  them, lowercased, for example `0x10de`), `driver`
  (kernel driver bound to the device, or null when none is
  in use), `note` (plain-language note on the driver, or
  null when the driver is not one the clinic explains).

- `health`: `drives` (array), `batteries` (array),
  `thermals` (object), `memory` (object or null), `gpus`
  (array), `unavailable` (array of strings naming health
  readings that could not be taken; the same strings ride
  the top-level `unavailable` list). Verdicts everywhere
  in the health section are `healthy`, `watch`, or
  `replace-soon`, and every verdict carries `reasons`
  (array of prose strings naming the numbers behind it;
  key on the verdict, never on the prose).
- `health.drives[]`: `name` (kernel device name), `model`
  (or null), `verdict`, `reasons`, `percentage_used` (NVMe
  rated write life used, percent; null for ATA drives),
  `tbw_written` (total bytes written in plain words such
  as `120 TB`; null when unreported), `power_on_hours`
  (or null), `temperature_c` (or null), `reallocated` and
  `pending` (sector counts; null for NVMe drives),
  `wear_remaining_percent` (ATA rated write life
  remaining; null for NVMe drives), `media_errors`,
  `available_spare` (percent), `power_cycles`, and
  `unsafe_shutdowns` (NVMe figures; null when unreported).
  Drive serial numbers are never part of the document.
- `health.batteries[]`: `name`, `model` (or null),
  `health_percent` (full-charge capacity as a share of
  design, percent; null when capacity data is unusable),
  `full_display` and `design_display` (capacities in plain
  words such as `42.0 Wh` or `3,900 mAh`; null with
  `health_percent`), `cycles` (charge cycles, or null),
  `charge_percent` (current charge, or null), `status`
  (charge state such as `Discharging`, or null), `failure`
  (the battery's own failure state, or null), `verdict`,
  `reasons`.
- `health.thermals`: `sensors` (array of `label`,
  `celsius`, `crit_celsius` (the maker's critical limit,
  or null), `kind` (`cpu`, `drive`, `gpu`, or `other`),
  `state` (`normal`, `warm`, or `hot`; hot is 5 degrees
  under the critical limit when one is reported, else 90
  for processor and graphics, 65 for drives, 80 for other
  sensors; warm is 20 under the limit, else 75, 55, or
  70)), `fans` (array of `label` and `rpm`), `verdict`
  (the worst sensor `state`; `normal` when no sensors
  read), `reasons`.
- `health.memory`: `total_bytes`, `available_bytes`,
  `swap_total_bytes`, `swap_used_bytes`, `ecc_corrected`
  and `ecc_uncorrected` (memory controller error counters;
  null when the machine exposes none, which is most
  consumer hardware), `verdict`, `reasons`. Null as a
  whole when `/proc/meminfo` could not be read.
- `health.gpus[]`: `name` (DRM card name such as
  `card0`), `driver` (or null), `temperature_c` (or null),
  `busy_percent` (0 to 100, or null), `verdict`,
  `reasons`. Cards exposing neither temperature nor busy
  percentage are not listed.

- `secure_boot`: `state` (`enforcing`, `off`,
  `setup-mode`, `not-uefi`, or `unknown`),
  `secure_boot_enabled` (the SecureBoot firmware variable
  as read, or null when it was not read or did not parse),
  `setup_mode` (the SetupMode variable as read, or null
  when the variable is absent or did not parse),
  `container` (true when a container runtime owns the
  firmware, which forces `unknown`), `detail` (prose
  naming the state or the reason it cannot be proven).
  `setup-mode` means no keys are enrolled, so signatures
  are not enforced whatever `secure_boot_enabled` says.
  `not-uefi` means the machine does not boot with UEFI
  firmware. Key on `state`, never on the prose.
- `disk_encryption`: `state`, `system`, and `home` (each
  `encrypted`, `not-encrypted`, `partially-encrypted`, or
  `unknown`; `home` is null when home shares the system
  filesystem, so the system verdict already covers it),
  `swap` (`encrypted`, `not-encrypted`, `no-swap`, or
  `unknown`), `virtual_machine` and `container` (booleans;
  a container forces `unknown`, and a virtual machine
  downgrades a plain chain to `unknown` because the host
  may encrypt below the guest), `detail` (prose naming the
  traced chain or the reason it cannot be proven). The
  verdicts come from tracing the storage chain under each
  filesystem: `encrypted` means every branch passes
  through an encryption target, `not-encrypted` means a
  branch provably ends at a physical disk with no
  encryption layer, and `partially-encrypted` means the
  proof splits across branches or filesystems. Key on the
  verdict fields, never on the prose.
- `udev_rules`: `state` (`healthy`, `broken`, or
  `unknown`), `faults` (array of `kind`
  (`program-missing`, `program-not-executable`, or
  `ignored-file`), `file`, `line` (the fault line,
  or the first rule-looking line of an ignored
  file), `subject` (the helper program, or the
  rule key that proves an ignored file holds
  rules), and `detail` prose; at most 10),
  `hidden_faults` (faults beyond the cap),
  `helpers_checked` (helper programs judged),
  `files_checked` (admin rule files read),
  `unjudgeable` (helpers that could not be judged
  either way, such as names written with
  substitutions), `detail` (prose naming the state
  or the reason it cannot be proven). Only the
  admin folders (/etc/udev/rules.d,
  /run/udev/rules.d, and /usr/local/lib/udev/rules.d)
  are judged: vendor rules ship for hardware and
  software that may not be installed, so a missing
  vendor helper never scores. Arguments written
  after a program name are never part of the
  document. Key on `state` and `kind`, never on
  the prose.

The verdict is `Worth a look` when any note has level
`look`: a spinning system disk, memory at or below 4 GiB,
a graphics device on the basic framebuffer driver
(`simpledrm`), a drive, battery, or memory verdict of
`replace-soon`, a sensor running `hot`, or a Secure Boot
state of `off` or `setup-mode`, a disk encryption state
of `not-encrypted` or `partially-encrypted`, swap
judged `not-encrypted`, or a `udev_rules` state of
`broken`. Watch notes
(memory at or below 8 GiB, firmware older than five
years, two or fewer processor threads, a virtual machine,
a graphics device with no driver, a `watch` health
verdict, a sensor running `warm`) do not change the
verdict. `No hardware data` means every record was
unreadable. Scripts should key on `kind`, `holds_system`,
the byte counts, `notes[].level`, and the health
`verdict`, `state`, and numeric fields, never on the
prose.

## The history report (`clinic history --json`)

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Currently 1 |
| `generated_at_unix`, `generated_at` | integer, string | As above |
| `verdict` | string | One-line read: `Improving`, `Declining`, `Holding steady`, `One checkup recorded`, or `No checkup history yet`. Display text; use `summary.score_change` and `notes[].level` for logic |
| `notes` | array | Plain-language read. Each note: `level` (`good`, `watch`, or `look`) and prose `text` |
| `checkups` | array | Recorded checkups in the window, oldest first |
| `checkups_count` | integer | Length of `checkups` |
| `summary` | object or null | The window in numbers; null with fewer than two checkups |
| `sparkline` | string | One block character per checkup on a fixed 0 to 100 scale, oldest first; empty with no checkups |
| `categories` | array | Per-category movement, biggest improvement first; empty when the trend is unavailable |
| `category_trend_available` | boolean | True when both ends of the window recorded the category breakdown |
| `home_movers` | array | Home folders tracked at both ends that moved at least 100 MB, largest movement first |
| `hidden_movers` | integer | Movers beyond the `--top` cap |
| `home_entered` | array | Folders tracked at the latest end only, by size descending |
| `home_left` | array | Folders tracked at the first end only, by size descending |
| `services_added`, `services_removed` | arrays of strings | Enabled services present at one end only, by name |
| `ports_added`, `ports_removed` | arrays of integers | Listening ports present at one end only, ascending |
| `snapshots_kept` | integer | Snapshots kept per machine (20); older checkups fall out of the window |
| `unavailable` | array of strings | What could not be read, and why (prose) |

Nested objects:

- `checkups[]`: `taken_at` (RFC 3339 UTC), `taken_at_unix`,
  `score_total` (0 to 100), `mood` (`thriving`, `healthy`,
  `sluggish`, or `critical`, as in the checkup report),
  `findings_count`, `score_delta` (score change against the
  previous listed checkup; null for the first listed
  checkup, never absent).
- `summary`: `first_score`, `latest_score`, `score_change`
  (latest minus first; positive is healthier), `best_score`
  and `best_at_unix`, `worst_score` and `worst_at_unix`,
  `average_score` (mean across the window, one decimal),
  `findings_change` (latest minus first), `span_seconds`,
  `span_days` (one decimal). Ties for best and worst keep
  the earliest checkup.
- `categories[]`: `category` (`disk-pressure`, `boot`,
  `failed-services`, `reclaimable-junk`, `hygiene`,
  `package-freshness`), `first_deducted` and
  `latest_deducted` (points the category lost at each end,
  one decimal), `deducted_change` (latest minus first;
  negative means the category improved). Sorted by
  `deducted_change` ascending, ties in the category order
  above. Only categories recorded at both ends appear.
- `home_movers[]`: `name` (folder name under the home
  directory), `first_bytes`, `latest_bytes`, `change_bytes`
  (latest minus first; positive is growth). Only folders
  tracked at both ends appear, and only movements of at
  least 100 MB (100 times 1024 times 1024 bytes).
- `home_entered[]` and `home_left[]`: `name`, `bytes` (size
  at the end where the folder was tracked). No growth
  figure is claimed for these folders: snapshots track the
  top folders at each checkup, so a folder tracked at one
  end only may simply have crossed the tracked set's edge.

The verdict is `Improving` when `score_change` is 5 or
more, `Declining` when it is -5 or less, and `Holding
steady` between. Snapshots are recorded by text checkups,
the interactive interface, and fix runs; `--json`,
`--flex`, and card runs do not record one. Only the last
`snapshots_kept` checkups are retained, so the window is
the retained window, never the machine's whole life.
Scripts should key on `summary`, `checkups[].score_total`,
`categories[].deducted_change`, and the byte counts, never
on the prose or the sparkline characters.

## The jobs report (`clinic jobs --json`)

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Currently 1 |
| `generated_at_unix`, `generated_at` | integer, string | As above |
| `verdict` | string | One-line summary: `All quiet`, `Worth a look`, or `No schedule data`. Display text; use `summary.attention` and `notes[].level` for logic |
| `notes` | array | Plain-language read. Each note: `level` (`good`, `watch`, or `look`) and prose `text` |
| `summary` | object | The inventory in numbers, see below |
| `timers` | array | Systemd timers, soonest next run first; timers without a next run last, by unit name. At most 40 examined per scope |
| `hidden_timers` | integer | Timers beyond the per-scope examination cap |
| `cron` | array | Cron entries by source, then path, then line. At most 100 listed |
| `hidden_cron` | integer | Cron entries beyond the listing cap |
| `anacron` | array | Anacron entries by line. At most 50 listed |
| `hidden_anacron` | integer | Anacron entries beyond the listing cap |
| `problems` | array | Schedule lines cron or anacron will skip, by source, then path, then line. At most 50 listed |
| `hidden_problems` | integer | Problems beyond the listing cap |
| `dead_jobs` | array | Scheduled jobs that will never run: commands whose absolute program path does not exist, and schedule lines cron or anacron will skip, by source, then path, then line. At most 50 listed |
| `hidden_dead_jobs` | integer | Dead jobs beyond the listing cap |
| `at_queue` | object or null | The one-off `at` queue; null when `atq` is not installed or could not be read |
| `attention` | array | Jobs worth a look: timer items first in timer order, then skipped lines, then missing programs. At most 50 listed |
| `hidden_attention` | integer | Attention items beyond the listing cap |
| `unavailable` | array of strings | What could not be read, and why (prose) |

`summary`: `timers` (found, both scopes, listed plus
hidden), `timers_system`, `timers_user`, `timers_waiting`
(timers waiting for their next run now), `cron_entries`,
`anacron_entries`, `problems`, `dead_jobs` (scheduled
jobs that will never run), and `attention` (all
totals, listed plus hidden), and `skipped_files` (files
in the cron folders that schedule nothing because cron
ignores them: names it does not accept, and run-parts
files that are not executable programs).

Nested objects:

- `timers[]`: `unit`, `scope` (`system` or `user`),
  `description` (systemd's description; null when systemd
  reports none), `triggers` (the unit the timer activates;
  null when systemd reports none), `trigger_load_state`
  (load state of the triggered unit, such as `loaded`,
  `not-found`, or `masked`; null when it could not be
  read), `load_state`, `active_state`, `sub_state`,
  `unit_file_state` (systemd's state words; null when the
  timer could not be detailed), `enabled` (true when the
  timer starts at boot or login), `schedule_words` (the
  schedule in plain words from systemd's calendar and
  monotonic timer properties; null when systemd reports
  no schedule), `next_run_unix` and `next_run_at` (RFC
  3339 UTC; null when no next run is scheduled or the
  printed local time could not be converted), and
  `last_run_unix` and `last_run_at` (null when the timer
  has never fired or the time could not be converted).
- `cron[]`: `source` (`system-crontab`, `cron-d`,
  `user-crontab`, or `run-parts`), `source_path` (the
  file, or `crontab -l` for the user crontab), `line`
  (line number from 1; null for run-parts entries, which
  are whole files), `user` (the user the job runs as;
  null for the user crontab when the current user name
  could not be read), `schedule` (as written: five cron
  fields, an `@`-shortcut, or the run-parts period),
  `schedule_words` (the schedule in plain words), and
  `command`.
- `anacron[]`: `line`, `period` (as written),
  `period_days` (the period in days; null when the period
  word does not name a plain day count), `period_words`,
  `delay_minutes`, `job_id`, and `command`.
- `problems[]`: `source` (as `cron[]`, plus `anacron`),
  `source_path`, `line`, `text` (the line as written), and
  `reason` (why cron or anacron will skip it, in plain
  words).
- `dead_jobs[]`: `kind` (`missing-program` or
  `skipped-line`), `source` (as `problems[]`), `source_path`,
  `line`, `user` (the account the job runs as; null for
  skipped lines and when it could not be read),
  `schedule_words` (the schedule in plain words; null for
  skipped lines, whose schedule could not be read), `text`
  (the command as written for `missing-program`, the line
  as written for `skipped-line`), `program` (the missing
  absolute program path; null for skipped lines), and
  `reason` (why cron or anacron will skip the line; null
  for missing programs). The checkup's dead-jobs check
  scores this same list.
- `at_queue`: `queued` (jobs waiting), `earliest_unix`
  and `earliest_at` (the earliest queued run; null when
  the queue is empty or the printed times could not be
  converted).
- `attention[]`: `kind` (`timer-enabled-not-running`,
  `timer-broken-unit-file`, `timer-missing-target`,
  `timer-masked-target`, `cron-line-skipped`, or
  `missing-program`), `subject` (a timer unit, a
  `path:line` reference, or a missing program path), and
  `text` (prose).

The verdict is `Worth a look` when `summary.attention`
is above zero, `All quiet` when it is zero, and `No
schedule data` when no schedule source could be read at
all. Cron next-run times are not computed: cron runs on
local time, so cron schedules are translated into words
instead, while systemd timers carry exact next runs.
Other users' crontabs need administrator access and are
not read. Scripts should key on `summary`, `timers[].scope`,
`cron[].source`, `attention[].kind`, and the unix times,
never on the prose or the schedule words.

## The env report (`clinic env --json`)

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Currently 1 |
| `generated_at_unix`, `generated_at` | integer, string | As above |
| `verdict` | string | One-line summary: `All quiet` or `Worth a look`. Display text; use `summary.path_risks` and `notes[].level` for logic |
| `notes` | array | Plain-language read. Each note: `level` (`good`, `watch`, or `look`) and prose `text` |
| `summary` | object | The environment in numbers, see below |
| `shell` | object | SHELL against the login shell, see below |
| `path_entries` | array | PATH entries in search order. At most 64 listed; at most 1024 analyzed |
| `hidden_path_entries` | integer | Entries beyond the listing and analysis caps |
| `shadowed` | array | Commands found in more than one PATH folder, by name. At most `--top` listed (default 15) |
| `hidden_shadowed` | integer | Shadowed commands beyond the listing cap |
| `startup_files` | array | Startup files examined, home files first in the fixed candidate order, then system files. At most 24 listed |
| `variables` | array | The standard variables, in the fixed allowlist order below |
| `xdg_dirs` | array | XDG folders in the order config, data, cache, state, runtime |
| `unavailable` | array of strings | What could not be read, and why (prose) |

`summary`: `path_state` (`unset`, `empty`, or
`present`), `path_entries` (entries analyzed),
`path_missing` (absolute entries that are missing or not
folders), `path_duplicates` (entries repeating an earlier
entry's folder text, trailing slashes ignored),
`path_risks` (entries the checkup scores: empty,
relative, or writable by everyone), `shadowed_commands`
(commands found in more than one folder, listed plus
hidden), `startup_files_present`, `umask` (octal string
such as `0022`; null when unreadable),
`default_file_mode` and `default_dir_mode` (permissions
new files and folders start with under the umask, octal
strings; null like `umask`).

Nested objects:

- `shell`: `shell_env` (the SHELL value; null when
  unset), `shell_name` (its program name; null when
  unset or nameless), `shell_exists` (true when the SHELL
  program exists; null when SHELL is unset or relative),
  `login_shell` (from the account record; null when
  unreadable), `login_shell_name`, and `matches` (true
  when both name the same program; null when either side
  is unknown).
- `path_entries[]`: `position` (1-based, in search
  order), `entry` (as written; empty for an empty entry),
  `kind` (`absolute`, `empty`, or `relative`), `exists`
  and `is_directory` (null for empty and relative
  entries, whose target depends on the current folder and
  is not judged), `mode` (octal string such as `0755`;
  null when missing, unreadable, or unjudged),
  `world_writable` and `group_writable` (null like
  `mode`), `symlink` (the entry itself is a link; judged
  for absolute entries only), `duplicate_of` (position of
  the first entry with the same folder text; null when
  not a repeat), `canonical` (the folder with links
  resolved; null when missing, unresolvable, or
  unjudged), `executable_count` (commands found; null
  when the folder was not scanned: missing, not a
  folder, unreadable, or unjudged), and `truncated`
  (true when the folder listing hit the scan cap, so the
  count is a floor).
- `shadowed[]`: `name`, `winner` (the folder whose copy
  runs), `winner_position`, `shadowed_in` (folders whose
  copies never run under this name, in PATH order), and
  `shadowed_positions`. Folders are deduplicated by
  canonical target before shadowing is computed, so a
  merged /bin and /usr/bin never shadow themselves.
- `startup_files[]`: `path` (home files in the ~ form,
  system files as real paths), `scope` (`home` or
  `system`), `exists`, `size_bytes` (null when missing
  or unreadable; contents are never read), and `symlink`.
- `variables[]`: `name`, `value` (sanitized, capped at
  512 characters with a trailing `...` when longer; null
  when unset, empty string when set but empty), and
  `meaning` (prose). Only these names ever appear, in
  this order: `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`,
  `LC_ALL`, `TERM`, `EDITOR`, `VISUAL`, `TMPDIR`,
  `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME`,
  `XDG_STATE_HOME`, `XDG_RUNTIME_DIR`, `ZDOTDIR`. The
  full environment is never dumped.
- `xdg_dirs[]`: `name` (`config`, `data`, `cache`,
  `state`, or `runtime`), `variable`, `path` (resolved
  folder, home folders in the ~ form; null when the
  runtime folder is unset or the home folder is
  unknown), `source` (`environment` for an absolute
  variable value, `default` for the standard location
  including when a relative value is ignored as the XDG
  specification requires, `unset` for the runtime folder
  without a session value), `exists`, and `mode` (octal
  string; null when missing or unreadable).

The verdict is `Worth a look` when any note is a `look`,
and `All quiet` otherwise. The report judges the
environment the clinic was started from; sudo and cron
use their own PATH and variables, and the report says
so. Non-UTF8 bytes in values are replaced while reading.
Scripts should key on `summary`, `path_entries[].kind`,
`path_entries[].world_writable`, `shadowed[].name`, and
`xdg_dirs[].source`, never on the prose.

## The startup report (`clinic startup --json`)

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Currently 1 |
| `generated_at_unix`, `generated_at` | integer, string | As above |
| `verdict` | string | One-line summary: `All quiet` or `Worth a look`. Display text; use `summary.broken`, `summary.invalid`, and `notes[].level` for logic |
| `notes` | array | Plain-language read. Each note: `level` (`good`, `watch`, or `look`) and prose `text` |
| `current_desktops` | array of strings | Desktop names from `XDG_CURRENT_DESKTOP`, in order. Empty when the session names no desktop |
| `summary` | object | The autostart read in numbers, see below |
| `directories` | array | Folders searched, in precedence order (your folder first) |
| `entries` | array | Autostart entries by status group (starting, broken, invalid, switched off, other desktop, replaced), then by name. At most 200 listed; at most 500 files examined per folder |
| `hidden_entries` | integer | Entries beyond the listing and per-folder caps |
| `unavailable` | array of strings | What could not be read, and why (prose) |

`summary`: `directories` (folders searched), `files`
(autostart files found across all folders), `starts`
(entries that start a program at login), `broken`
(entries whose program is missing), `disabled` (entries
switched off), `other_desktop` (entries limited to
another desktop), `shadowed` (files replaced by a
same-named file that wins), and `invalid` (files that
cannot be autostart entries).

Nested objects:

- `directories[]`: `path` (home folders in the ~ form),
  `scope` (`user` or `system`), `present` (true when the
  folder exists; a missing autostart folder is a normal
  state and holds no entries), `readable` (true when the
  folder exists and could be listed), and `files`
  (autostart files found there).
- `entries[]`: `id` (file name without the `.desktop`
  ending; same-id files are one entry and the first
  folder in precedence order wins), `name` (display name,
  sanitized; the id when the entry names nothing),
  `file` (home folders in the ~ form), `scope` (`user`
  or `system`), `status` (`starts`, `broken`, `disabled`,
  `other_desktop`, `shadowed`, or `invalid`), `exec` (the
  command the entry runs, sanitized, capped at 512
  characters with a trailing `...` when longer; null when
  the entry carries no Exec line or is a replaced copy),
  `program` (the program the command starts, after the
  `env` wrapper and field codes are set aside; null when
  no program could be read), `program_found` (true when
  the program exists and can run; null when the entry
  does not reach the program question: switched off, for
  another desktop, replaced, or invalid, and when a
  relative program path cannot be judged without a home
  folder), `hidden` (the `Hidden=true` switch-off
  marker), `gnome_enabled` (the GNOME enabled flag; null
  when absent), `only_show_in` and `not_show_in` (desktop
  name lists from the entry), `delay_seconds` (login
  delay from `X-GNOME-Autostart-Delay`; null when the
  entry starts right away), `shadowed_by` (the winning
  file; set only for shadowed entries), and `reason`
  (what the entry does at login, in plain words; prose).

The verdict is `Worth a look` when any note is a `look`,
and `All quiet` otherwise. Broken and invalid entries
raise `look` notes. Program existence is judged the way
a login desktop would find the program: an absolute path
as itself, a bare name through the absolute folders of
the starting PATH, a relative path against the home
folder. An entry whose `TryExec` program is missing is
`broken`, because desktops skip it silently. When
`current_desktops` is empty, desktop-limited entries are
judged as starting and the report says so. Scripts
should key on `summary`, `entries[].status`, and
`entries[].program_found`, never on the prose.

## The support bundle (`clinic bundle --json`)

The bundle summarizes the checkup and the read-only tools
into one document made to be shared. It follows the null
rule: fields are always present, and "no value" is null.
Private details are excluded by construction (see
`privacy` below); scripts can rely on that exclusion as
part of the contract: no field carries an account name,
a process command line, log message text, or a network
address.

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Currently 1 |
| `generated_at_unix`, `generated_at` | integer, string | As above |
| `clinic_version` | string | The clinic version that assembled the bundle |
| `verdict` | string | `Ready to share`. Display text; use `health.score` and `notes[].level` for logic |
| `notes` | array | Plain-language read. Each note: `level` (`good`, `watch`, or `look`) and prose `text` |
| `distro` | object | `name`, `id`, `version_id`, `family` (as in the checkup report) |
| `health` | object | The checkup summary, see below |
| `machine` | object | The hardware summary, see below |
| `now` | object | The vitals summary, see below |
| `boot` | object | The boot summary, see below |
| `services` | object | The services summary, see below |
| `packages` | object | The packages summary, see below |
| `accounts` | object | Accounts in aggregate only, see below |
| `scheduled` | object | The scheduled-jobs summary, see below |
| `errors` | object | The recent-error summary, see below |
| `trend` | object or null | The score trend across recorded checkups; null with fewer than two recorded checkups |
| `privacy` | object | `excluded` and `redactions`: what never enters the bundle and what is rewritten in the text that remains (prose lists) |
| `unavailable` | array of strings | Gaps from the source reports, each prefixed with its section (`vitals: `, `boot: `, ...). At most 30 listed |
| `unavailable_total` | integer | Unavailable lines in total, listed plus hidden |

Nested objects:

- `health`: `score`, `mood` (as in the checkup report),
  `findings_total`, `findings_by_severity` (`info`,
  `low`, `medium`, `high`, `critical` counts),
  `reclaimable_bytes`, `flagged_bytes`, `flagged_seconds`,
  `categories` (the six score categories in fixed order;
  each `category`, `weight`, `deducted`), `top_findings`
  (checkup order, at most the `--top` count),
  `hidden_findings`, `skipped` (checks that could not
  run, at most 10; each `check_id` and prose `reason`),
  `skipped_total`, `hidden_skipped`, and `changes`
  (change lines from the checkup; bundle runs record no
  snapshot, so this is usually empty).
- `health.top_findings[]`: `id`, `title` (prose),
  `severity` and `family` (as in the checkup report),
  `points` and `reason` (the deduction after the
  category cap; null when the finding deducts nothing),
  `fixable` (true when `clinic fix <id>` offers a
  treatment), `bytes` and `seconds` (the finding's
  impact; null when absent).
- `machine`: `system` (null when no firmware identity
  could be read; `vendor`, `product`, `board`,
  `chassis`, `firmware_version`, `firmware_date`,
  `virtual_machine`, each null when unknown),
  `cpu_model`, `physical_cores`, `threads`, `max_mhz`,
  `memory_total_bytes`, `swap_total_bytes`,
  `kernel_version`, `architecture` (each null when
  unreadable), `disks` (system disk first, at most 8;
  each `name`, `model`, `size_bytes`, `kind` as in the
  hardware report, `holds_system`), `disks_total`,
  `hidden_disks`, `graphics` (at most 4; each `name`,
  `vendor`, `driver`), `hidden_graphics`.
  Additive in schema version 1, the machine object also
  carries the hardware health summary: `drive_health`
  (array of `name`, `verdict` (`healthy`, `watch`, or
  `replace-soon`), `percentage_used`,
  `wear_remaining_percent`, `power_on_hours`,
  `temperature_c`; nulls as in the hardware report),
  `battery_health` (array of `name`, `health_percent`,
  `cycles`, `verdict`), `hottest_sensor` (`label` and
  `celsius`, or null when no sensor read),
  `ecc_corrected` and `ecc_uncorrected` (memory error
  counters, or null when the machine exposes none), and
  `secure_boot` (the Secure Boot state in plain words:
  `on`, `off`, `setup mode (not enforcing)`,
  `not a UEFI machine`, or `could not be verified`; null
  when the state was not collected), and
  `disk_encryption` (the disk encryption state in plain
  words: `encrypted`, `not encrypted`,
  `partially encrypted`, or `could not be verified`;
  null when the state was not collected),
  `udev_rules_problems` (integer; admin-written
  device rule faults, counted only, helper paths
  and rule file paths stay out), and
  `udev_rules_broken` (boolean; admin-written
  device rules quietly never take effect).
  Reports written before these fields existed load
  with zero and false.
- `now`: `verdict` (the vitals verdict, prose),
  `cpu_busy_percent`, `cpu_cores` (null when the
  processor figures could not be read), `load` (`one`,
  `five`, `fifteen`, `running`, `total_tasks`; null
  when unreadable), `memory` (`total_bytes`,
  `available_bytes`, `used_bytes`, `swap_total_bytes`,
  `swap_used_bytes`; null when unreadable),
  `uptime_seconds`, `hottest_temperature` (`label`,
  `celsius`; null when no sensor could be read),
  `top_cpu` and `top_memory` (at most 3 each; each
  `name`, `cpu_percent`, `cpu_share_percent`,
  `rss_bytes`. Names only: command lines never enter
  the bundle).
- `boot`: `verdict` (prose), `total_seconds` (null when
  systemd reported no total), `partial` (true when
  phases were reported without a total), `phases` (each
  `phase`, `seconds`, `percent_of_total` as in the boot
  report), `slowest` (at most 3; each `unit`,
  `seconds`), `failed_units` (at most 10),
  `failed_total`, `system_state` (null when unreadable),
  `mount_problems` (integer; startup mount list problems,
  counted only, device identifiers stay out), `mount_broken`
  (boolean; a drive the boot mounts is missing),
  `boot_entry_problems` (integer; firmware boot entry
  faults, counted only, entry labels and loader paths stay
  out), `boot_entries_broken` (boolean; no boot entry
  points at a loader that exists), `initramfs_problems`
  (integer; early-boot image faults, counted only, kernel
  versions stay out), `initramfs_broken` (boolean; the
  running or newest kernel has no working early-boot image),
  `sysctl_problems` (integer; kernel setting faults,
  counted only, setting names and file paths stay
  out), `sysctl_broken` (boolean; kernel settings
  written for boot never take effect),
  `modules_load_problems` (integer; boot module
  request faults, counted only, module names and file
  paths stay out), `modules_load_broken` (boolean;
  kernel modules requested at boot never load),
  `crypttab_problems` (integer; encrypted-drive
  unlock faults, counted only, target names, device
  identifiers, and key paths stay out),
  `crypttab_broken` (boolean; an encrypted drive set
  to unlock at boot will not unlock as written),
  `tmpfiles_problems` (integer; temporary file rule
  faults, counted only, paths, account names, and
  file paths stay out), `tmpfiles_broken` (boolean;
  temporary file rules systemd should apply at boot
  or on its cleanup timer never run).
  Reports written before these fields existed load
  with zero and false.
- `services`: `verdict` (prose), `installed`,
  `running`, `running_system`, `running_user`,
  `finished`, `enabled_at_boot`, `enabled_not_running`,
  `failed` (failed unit names, at most 10),
  `failed_total`, `masked`, `unit_programs_state` (the
  services report's enabled-program state; reports
  written before the field existed load as `unknown`),
  `unit_programs_faults` (proven enabled-service faults,
  counted only, unit names and program paths stay out;
  older reports load as zero).
- `packages`: `verdict` (prose), `package_manager`,
  `installed`, `size_known`, `total_size_bytes`,
  `manual_count`, `dependency_count`, `foreign_count`,
  `held_count`, `orphan_count`, `orphan_size_bytes`,
  `pending_updates`, `security_updates`, `cache_bytes`,
  `snap_packages`, `flatpak_apps`, `flatpak_runtimes`
  (null rules as in the packages report), `trust_state`
  (the packages report's trust state; reports written
  before the field existed load as `unknown`),
  `unsigned_sources` (sources that accept unsigned
  packages, counted only, settings and file paths stay
  out; older reports load as zero), `package_state`
  (the packages report's state; reports written before
  the field existed load as `unknown`),
  `package_state_issues` (bad states in the package
  database, counted only; older reports load as zero),
  and `biggest`
  (at most 3; each `name`, `version`, `size_bytes`).
- `accounts`: `verdict` (prose), `accounts_total`,
  `human_accounts`, `system_accounts`, `root_accounts`,
  `administrators` and `can_log_in` (counts over listed
  accounts; floors when `hidden_users` is above zero),
  `hidden_users`, `empty_passwords`,
  `extra_root_accounts`, `account_faults` (provable
  account-file faults by kind, count only; reports
  written before the field existed load with zero),
  `passwordless_root`,
  `root_equivalent_members`, `system_login_shells`,
  `failed_logins_sampled` (null when the records could
  not be read), `shadow_readable`, `sudoers_readable`,
  `sudo_config_state` (`healthy`, `broken`, or
  `unknown`; reports written before the field existed
  load as `unknown`), `sudo_config_errors` (proven
  sudo rule faults, count only; older reports load
  as 0), `pam_config_state` (`healthy`, `broken`, or
  `unknown`; reports written before the field existed
  load as `unknown`), `pam_config_faults` (proven PAM
  faults, count only; older reports load as 0),
  `sysusers_problems` (proven sysusers faults, count
  only; older reports load as 0), `sysusers_broken`
  (boolean; older reports load as false),
  `login_config_problems` (proven account setting
  faults, count only; older reports load as 0),
  `login_config_broken` (boolean; older reports load
  as false).
  Counts only: no account name appears anywhere in the
  bundle.
- `scheduled`: `verdict` (prose), `timers`,
  `timers_waiting`, `cron_entries`, `anacron_entries`,
  `problems`, `dead_jobs` (scheduled jobs that will
  never run), `attention` (at most 10; each `kind` as
  in the jobs report and `subject`), `attention_total`,
  `hidden_attention`, `next_job` (the soonest timer
  run; `unit`, `schedule_words`, `next_run_unix`,
  `next_run_at`; null when no timer has a next run),
  `at_queued` (null when `atq` could not be read).
- `errors`: `source` (as in the log digest), `window`,
  `scanned`, `total_errors`, `groups` (at most 5; each
  `unit`, `count`, `worst_priority`, `first_seen_unix`,
  `last_seen_unix`, `hint`. No message text: the log
  digest's `sample` and `signature` never enter the
  bundle), `hidden_groups`, `busiest` (`unit`, `count`;
  null when no errors were grouped),
  `logrotate_problems` (integer; log rotation faults,
  counted only, log paths and rule file paths stay
  out), `logrotate_broken` (boolean; logs named by
  the rotation rules are not rotating as written).
  Reports written before these fields existed load
  with zero and false.
- `trend`: `verdict` (prose), `checkups`,
  `first_score`, `latest_score`, `score_change`,
  `best_score`, `worst_score`, `average_score`,
  `span_days`, `sparkline` (as in the history report).

Text copied from the source reports (finding titles and
reasons, hints, unit names, model names) is redacted
before it enters the bundle: the home path becomes `~`
(`/var/home` paths included), other home folders
become `/home/user`, and personal user names standing
as words become `user`. A user name standing inside a
finding `id` is replaced the same way, so a bundle id
can differ from the checkup report's id for the same
finding. Scripts should key on ids, enums, and
numbers, never on the prose, and should not expect a
finding title to match the checkup report's title
byte for byte.

## Files that are not part of this contract

The clinic keeps two JSON files of its own:
`~/.local/share/clinic/snapshots.json` (checkup snapshots for
change tracking and `clinic history`) and
`~/.local/share/clinic/undo.jsonl` (the undo
log, one record per line). These are internal storage, not a
public API: their shape may change between releases. The clinic
treats them defensively: an unreadable snapshot file starts change
tracking fresh, and undo log lines that do not parse are skipped
and preserved verbatim across rewrites, so a torn line from a
crash mid-append never bricks undo. Scripts should read the
`--json` documents, not these files.

## Changing the JSON output

For contributors, the checklist that keeps this contract:

1. Adding a field is fine. Give it a serde default so older JSON
   still loads, follow the document's missing-or-null rule, and
   add it to the key-set assertions in `json_contract.rs` and to
   this page in the same commit.
2. Adding an enum value or a fix step kind is fine; consumers are
   required to tolerate unknowns. Document the new value here.
3. Removing, renaming, retyping, or changing the meaning of
   anything is breaking: bump that document's `schema_version`,
   and say so in the changelog.
4. Never let a non-finite float reach serialization. Sanitize at
   construction or reject at parse time; JSON has no NaN.
5. Prose may change freely. Machine fields (ids, enums, numbers,
   timestamps) may not change meaning silently.
