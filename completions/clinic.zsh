#compdef clinic

autoload -U is-at-least

_clinic() {
    typeset -A opt_args
    typeset -a _arguments_options
    local ret=1

    if is-at-least 5.2; then
        _arguments_options=(-s -S -C)
    else
        _arguments_options=(-s -C)
    fi

    local context curcontext="$curcontext" state line
    _arguments "${_arguments_options[@]}" : \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
'-V[Print version]' \
'--version[Print version]' \
":: :_clinic_commands" \
"*::: :->clinic" \
&& ret=0
    case $state in
    (clinic)
        words=($line[1] "${words[@]}")
        (( CURRENT += 1 ))
        curcontext="${curcontext%:*:*}:clinic-command-$line[1]:"
        case $line[1] in
            (check)
_arguments "${_arguments_options[@]}" : \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'(--flex)--json[Print the report as JSON (for scripts and CI)]' \
'--flex[Print a one-line score summary to share]' \
'--demo[Use demo data instead of scanning this machine (changes nothing)]' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(fix)
_arguments "${_arguments_options[@]}" : \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'()--all-safe[Apply every fix marked safe]' \
'--yes[Skip confirmation prompts (previews are still printed)]' \
'--dry-run[Print the exact commands and change nothing]' \
'-h[Print help]' \
'--help[Print help]' \
'::id -- Finding id from `clinic check` output:_default' \
&& ret=0
;;
(undo)
_arguments "${_arguments_options[@]}" : \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(card)
_arguments "${_arguments_options[@]}" : \
'--out=[Output file (default\: clinic-card.svg, clinic-badge.svg with --badge, or stdout with --term)]:PATH:_files' \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'(--badge)--term[Print a compact text card for terminals and chat instead of writing an SVG file (color on a TTY, plain when piped)]' \
'--badge[Write a small SVG badge for a README or dotfiles repo (score and mood, colored by mood; rerun to refresh it)]' \
'--demo[Use demo data instead of scanning this machine (changes nothing)]' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(demo)
_arguments "${_arguments_options[@]}" : \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(vitals)
_arguments "${_arguments_options[@]}" : \
'--top=[How many processes to list in each top list]:TOP:_default' \
'--sample-ms=[Milliseconds between the two CPU samples]:SAMPLE_MS:_default' \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'--json[Print the report as JSON (for scripts and CI)]' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(logs)
_arguments "${_arguments_options[@]}" : \
'--since=[Time window for journalctl, for example "24 hours ago" or "yesterday"]:SINCE:_default' \
'--lines=[Maximum journal entries to scan]:LINES:_default' \
'--limit=[Maximum error groups to show]:LIMIT:_default' \
'--unit=[Only this unit (for example sshd.service)]:UNIT:_default' \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'--json[Print the digest as JSON (for scripts and CI)]' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(net)
_arguments "${_arguments_options[@]}" : \
'--limit=[Maximum active connections to list]:LIMIT:_default' \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'--json[Print the report as JSON (for scripts and CI)]' \
'--all[Also list transitional connection states (TIME_WAIT and friends)]' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(space)
_arguments "${_arguments_options[@]}" : \
'--top=[How many entries to list in each list]:TOP:_default' \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'--json[Print the report as JSON (for scripts and CI)]' \
'--cross-filesystems[Also scan mounted filesystems inside the folder]' \
'-h[Print help]' \
'--help[Print help]' \
'::path -- Folder to scan (default\: your home folder):_files' \
&& ret=0
;;
(boot)
_arguments "${_arguments_options[@]}" : \
'--top=[How many slowest units to list]:TOP:_default' \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'--json[Print the report as JSON (for scripts and CI)]' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(services)
_arguments "${_arguments_options[@]}" : \
'--top=[How many running services to list]:TOP:_default' \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'--json[Print the report as JSON (for scripts and CI)]' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(packages)
_arguments "${_arguments_options[@]}" : \
'--top=[How many of the biggest packages to list]:TOP:_default' \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'--json[Print the report as JSON (for scripts and CI)]' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(users)
_arguments "${_arguments_options[@]}" : \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'--json[Print the report as JSON (for scripts and CI)]' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(hardware)
_arguments "${_arguments_options[@]}" : \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'--json[Print the report as JSON (for scripts and CI)]' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(history)
_arguments "${_arguments_options[@]}" : \
'--top=[How many home-folder movers to list]:TOP:_default' \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'(--flex)--json[Print the report as JSON (for scripts and CI)]' \
'--flex[Print a one-line trend summary to share]' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(jobs)
_arguments "${_arguments_options[@]}" : \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'--json[Print the report as JSON (for scripts and CI)]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
&& ret=0
;;
(env)
_arguments "${_arguments_options[@]}" : \
'--top=[How many shadowed commands to list]:TOP:_default' \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'--json[Print the report as JSON (for scripts and CI)]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
&& ret=0
;;
(startup)
_arguments "${_arguments_options[@]}" : \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'--json[Print the report as JSON (for scripts and CI)]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
&& ret=0
;;
(bundle)
_arguments "${_arguments_options[@]}" : \
'--out=[Write the bundle to this file instead of printing it]:PATH:_files' \
'--top=[How many top findings to list]:TOP:_default' \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'--json[Print the bundle as JSON (for scripts and CI)]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
&& ret=0
;;
(config)
_arguments "${_arguments_options[@]}" : \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'--init[Write a starter config file with every option explained (refuses to overwrite an existing file)]' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(completions)
_arguments "${_arguments_options[@]}" : \
'--config=[Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)]:PATH:_files' \
'-h[Print help]' \
'--help[Print help]' \
':shell -- Shell to generate the completion script for:(bash zsh fish)' \
&& ret=0
;;
(help)
_arguments "${_arguments_options[@]}" : \
":: :_clinic__subcmd__help_commands" \
"*::: :->help" \
&& ret=0

    case $state in
    (help)
        words=($line[1] "${words[@]}")
        (( CURRENT += 1 ))
        curcontext="${curcontext%:*:*}:clinic-help-command-$line[1]:"
        case $line[1] in
            (check)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(fix)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(undo)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(card)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(demo)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(vitals)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(logs)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(net)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(space)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(boot)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(services)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(packages)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(users)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(hardware)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(history)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(jobs)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(env)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(startup)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(bundle)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(config)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(completions)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(help)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
        esac
    ;;
esac
;;
        esac
    ;;
esac
}

(( $+functions[_clinic_commands] )) ||
_clinic_commands() {
    local commands; commands=(
'check:Run a checkup and print the report (no changes made)' \
'fix:Apply a fix\: \`clinic fix <id>\` or \`clinic fix --all-safe\`' \
'undo:Undo the last applied fix' \
'card:Share your score\: SVG card file, a README badge with --badge, or a text card with --term' \
'demo:Run the TUI with demo data (nothing on disk changes)' \
'vitals:Show how the machine is doing right now\: processor, memory, load, temperatures, and top processes, explained in plain language' \
'logs:Digest recent system errors from the journal (or log files), grouped so repeats count once, each with a hint' \
'net:List listening ports and active connections, explained by process with an expected or worth-a-look read. Sends no network traffic' \
'space:Show where the disk space went\: biggest folders and files, grouped and explained. Read-only; changes nothing' \
'boot:Explain this boot\: how long it took, where the time went, the slowest units, and whether it finished cleanly. Read-only' \
'services:Explain what is running\: every service in plain language, what starts at boot, and what failed. Read-only' \
'packages:Explain what is installed\: package count and sizes, the biggest packages, orphans, pending updates, and whether package sources still verify signatures. Read-only' \
'users:Explain who can log in\: accounts, administrator rights, password status, and last logins. Read-only' \
'hardware:Explain what this machine is made of and how its parts are holding up\: system model, processor, memory, storage, graphics, drive wear, battery health, temperatures, and memory errors. Read-only' \
'history:Show how this machine'\''s health has moved across recorded checkups\: score trend, areas that moved, and home growth. Read-only' \
'jobs:Explain what runs on a schedule\: systemd timers, cron entries, anacron jobs, and the at queue, each schedule in plain words. Read-only' \
'env:Explain your shell and search path\: PATH folders in order, shadowed commands, startup files, and the standard environment variables. Read-only' \
'startup:Explain what starts when you log in\: autostart entries, what each one runs, and the entries whose program is gone. Read-only' \
'bundle:Assemble a support bundle\: one paste-ready report with the health score, machine, boot, services, packages, accounts, scheduled jobs, recent errors, and trend, with private details left out. Read-only' \
'config:Show the effective configuration, or create a starter config file' \
'completions:Print a shell completion script for bash, zsh, or fish' \
'help:Print this message or the help of the given subcommand(s)' \
    )
    _describe -t commands 'clinic commands' commands "$@"
}
(( $+functions[_clinic__subcmd__boot_commands] )) ||
_clinic__subcmd__boot_commands() {
    local commands; commands=()
    _describe -t commands 'clinic boot commands' commands "$@"
}
(( $+functions[_clinic__subcmd__bundle_commands] )) ||
_clinic__subcmd__bundle_commands() {
    local commands; commands=()
    _describe -t commands 'clinic bundle commands' commands "$@"
}
(( $+functions[_clinic__subcmd__card_commands] )) ||
_clinic__subcmd__card_commands() {
    local commands; commands=()
    _describe -t commands 'clinic card commands' commands "$@"
}
(( $+functions[_clinic__subcmd__check_commands] )) ||
_clinic__subcmd__check_commands() {
    local commands; commands=()
    _describe -t commands 'clinic check commands' commands "$@"
}
(( $+functions[_clinic__subcmd__completions_commands] )) ||
_clinic__subcmd__completions_commands() {
    local commands; commands=()
    _describe -t commands 'clinic completions commands' commands "$@"
}
(( $+functions[_clinic__subcmd__config_commands] )) ||
_clinic__subcmd__config_commands() {
    local commands; commands=()
    _describe -t commands 'clinic config commands' commands "$@"
}
(( $+functions[_clinic__subcmd__demo_commands] )) ||
_clinic__subcmd__demo_commands() {
    local commands; commands=()
    _describe -t commands 'clinic demo commands' commands "$@"
}
(( $+functions[_clinic__subcmd__env_commands] )) ||
_clinic__subcmd__env_commands() {
    local commands; commands=()
    _describe -t commands 'clinic env commands' commands "$@"
}
(( $+functions[_clinic__subcmd__fix_commands] )) ||
_clinic__subcmd__fix_commands() {
    local commands; commands=()
    _describe -t commands 'clinic fix commands' commands "$@"
}
(( $+functions[_clinic__subcmd__hardware_commands] )) ||
_clinic__subcmd__hardware_commands() {
    local commands; commands=()
    _describe -t commands 'clinic hardware commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help_commands] )) ||
_clinic__subcmd__help_commands() {
    local commands; commands=(
'check:Run a checkup and print the report (no changes made)' \
'fix:Apply a fix\: \`clinic fix <id>\` or \`clinic fix --all-safe\`' \
'undo:Undo the last applied fix' \
'card:Share your score\: SVG card file, a README badge with --badge, or a text card with --term' \
'demo:Run the TUI with demo data (nothing on disk changes)' \
'vitals:Show how the machine is doing right now\: processor, memory, load, temperatures, and top processes, explained in plain language' \
'logs:Digest recent system errors from the journal (or log files), grouped so repeats count once, each with a hint' \
'net:List listening ports and active connections, explained by process with an expected or worth-a-look read. Sends no network traffic' \
'space:Show where the disk space went\: biggest folders and files, grouped and explained. Read-only; changes nothing' \
'boot:Explain this boot\: how long it took, where the time went, the slowest units, and whether it finished cleanly. Read-only' \
'services:Explain what is running\: every service in plain language, what starts at boot, and what failed. Read-only' \
'packages:Explain what is installed\: package count and sizes, the biggest packages, orphans, pending updates, and whether package sources still verify signatures. Read-only' \
'users:Explain who can log in\: accounts, administrator rights, password status, and last logins. Read-only' \
'hardware:Explain what this machine is made of and how its parts are holding up\: system model, processor, memory, storage, graphics, drive wear, battery health, temperatures, and memory errors. Read-only' \
'history:Show how this machine'\''s health has moved across recorded checkups\: score trend, areas that moved, and home growth. Read-only' \
'jobs:Explain what runs on a schedule\: systemd timers, cron entries, anacron jobs, and the at queue, each schedule in plain words. Read-only' \
'env:Explain your shell and search path\: PATH folders in order, shadowed commands, startup files, and the standard environment variables. Read-only' \
'startup:Explain what starts when you log in\: autostart entries, what each one runs, and the entries whose program is gone. Read-only' \
'bundle:Assemble a support bundle\: one paste-ready report with the health score, machine, boot, services, packages, accounts, scheduled jobs, recent errors, and trend, with private details left out. Read-only' \
'config:Show the effective configuration, or create a starter config file' \
'completions:Print a shell completion script for bash, zsh, or fish' \
'help:Print this message or the help of the given subcommand(s)' \
    )
    _describe -t commands 'clinic help commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__boot_commands] )) ||
_clinic__subcmd__help__subcmd__boot_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help boot commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__bundle_commands] )) ||
_clinic__subcmd__help__subcmd__bundle_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help bundle commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__card_commands] )) ||
_clinic__subcmd__help__subcmd__card_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help card commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__check_commands] )) ||
_clinic__subcmd__help__subcmd__check_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help check commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__completions_commands] )) ||
_clinic__subcmd__help__subcmd__completions_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help completions commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__config_commands] )) ||
_clinic__subcmd__help__subcmd__config_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help config commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__demo_commands] )) ||
_clinic__subcmd__help__subcmd__demo_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help demo commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__env_commands] )) ||
_clinic__subcmd__help__subcmd__env_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help env commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__fix_commands] )) ||
_clinic__subcmd__help__subcmd__fix_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help fix commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__hardware_commands] )) ||
_clinic__subcmd__help__subcmd__hardware_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help hardware commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__help_commands] )) ||
_clinic__subcmd__help__subcmd__help_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help help commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__history_commands] )) ||
_clinic__subcmd__help__subcmd__history_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help history commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__jobs_commands] )) ||
_clinic__subcmd__help__subcmd__jobs_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help jobs commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__logs_commands] )) ||
_clinic__subcmd__help__subcmd__logs_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help logs commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__net_commands] )) ||
_clinic__subcmd__help__subcmd__net_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help net commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__packages_commands] )) ||
_clinic__subcmd__help__subcmd__packages_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help packages commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__services_commands] )) ||
_clinic__subcmd__help__subcmd__services_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help services commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__space_commands] )) ||
_clinic__subcmd__help__subcmd__space_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help space commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__startup_commands] )) ||
_clinic__subcmd__help__subcmd__startup_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help startup commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__undo_commands] )) ||
_clinic__subcmd__help__subcmd__undo_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help undo commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__users_commands] )) ||
_clinic__subcmd__help__subcmd__users_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help users commands' commands "$@"
}
(( $+functions[_clinic__subcmd__help__subcmd__vitals_commands] )) ||
_clinic__subcmd__help__subcmd__vitals_commands() {
    local commands; commands=()
    _describe -t commands 'clinic help vitals commands' commands "$@"
}
(( $+functions[_clinic__subcmd__history_commands] )) ||
_clinic__subcmd__history_commands() {
    local commands; commands=()
    _describe -t commands 'clinic history commands' commands "$@"
}
(( $+functions[_clinic__subcmd__jobs_commands] )) ||
_clinic__subcmd__jobs_commands() {
    local commands; commands=()
    _describe -t commands 'clinic jobs commands' commands "$@"
}
(( $+functions[_clinic__subcmd__logs_commands] )) ||
_clinic__subcmd__logs_commands() {
    local commands; commands=()
    _describe -t commands 'clinic logs commands' commands "$@"
}
(( $+functions[_clinic__subcmd__net_commands] )) ||
_clinic__subcmd__net_commands() {
    local commands; commands=()
    _describe -t commands 'clinic net commands' commands "$@"
}
(( $+functions[_clinic__subcmd__packages_commands] )) ||
_clinic__subcmd__packages_commands() {
    local commands; commands=()
    _describe -t commands 'clinic packages commands' commands "$@"
}
(( $+functions[_clinic__subcmd__services_commands] )) ||
_clinic__subcmd__services_commands() {
    local commands; commands=()
    _describe -t commands 'clinic services commands' commands "$@"
}
(( $+functions[_clinic__subcmd__space_commands] )) ||
_clinic__subcmd__space_commands() {
    local commands; commands=()
    _describe -t commands 'clinic space commands' commands "$@"
}
(( $+functions[_clinic__subcmd__startup_commands] )) ||
_clinic__subcmd__startup_commands() {
    local commands; commands=()
    _describe -t commands 'clinic startup commands' commands "$@"
}
(( $+functions[_clinic__subcmd__undo_commands] )) ||
_clinic__subcmd__undo_commands() {
    local commands; commands=()
    _describe -t commands 'clinic undo commands' commands "$@"
}
(( $+functions[_clinic__subcmd__users_commands] )) ||
_clinic__subcmd__users_commands() {
    local commands; commands=()
    _describe -t commands 'clinic users commands' commands "$@"
}
(( $+functions[_clinic__subcmd__vitals_commands] )) ||
_clinic__subcmd__vitals_commands() {
    local commands; commands=()
    _describe -t commands 'clinic vitals commands' commands "$@"
}

if [ "$funcstack[1]" = "_clinic" ]; then
    _clinic "$@"
else
    compdef _clinic clinic
fi
