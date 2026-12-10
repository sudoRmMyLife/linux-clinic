# Print an optspec for argparse to handle cmd's options that are independent of any subcommand.
function __fish_clinic_global_optspecs
    string join \n config= h/help V/version
end

function __fish_clinic_needs_command
    # Figure out if the current invocation already has a command.
    set -l cmd (commandline -opc)
    set -e cmd[1]
    argparse -s (__fish_clinic_global_optspecs) -- $cmd 2>/dev/null
    or return
    if set -q argv[1]
        # Also print the command, so this can be used to figure out what it is.
        echo $argv[1]
        return 1
    end
    return 0
end

function __fish_clinic_using_subcommand
    set -l cmd (__fish_clinic_needs_command)
    test -z "$cmd"
    and return 1
    contains -- $cmd[1] $argv
end

complete -c clinic -n "__fish_clinic_needs_command" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_needs_command" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c clinic -n "__fish_clinic_needs_command" -s V -l version -d 'Print version'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "check" -d 'Run a checkup and print the report (no changes made)'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "fix" -d 'Apply a fix: `clinic fix <id>` or `clinic fix --all-safe`'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "undo" -d 'Undo the last applied fix'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "card" -d 'Share your score: SVG card file, a README badge with --badge, or a text card with --term'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "demo" -d 'Run the TUI with demo data (nothing on disk changes)'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "vitals" -d 'Show how the machine is doing right now: processor, memory, load, temperatures, and top processes, explained in plain language'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "logs" -d 'Digest recent system errors from the journal (or log files), grouped so repeats count once, each with a hint'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "net" -d 'List listening ports and active connections, explained by process with an expected or worth-a-look read. Sends no network traffic'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "space" -d 'Show where the disk space went: biggest folders and files, grouped and explained. Read-only; changes nothing'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "boot" -d 'Explain this boot: how long it took, where the time went, the slowest units, and whether it finished cleanly. Read-only'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "services" -d 'Explain what is running: every service in plain language, what starts at boot, and what failed. Read-only'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "packages" -d 'Explain what is installed: package count and sizes, the biggest packages, orphans, pending updates, and whether package sources still verify signatures. Read-only'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "users" -d 'Explain who can log in: accounts, administrator rights, password status, and last logins. Read-only'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "hardware" -d 'Explain what this machine is made of and how its parts are holding up: system model, processor, memory, storage, graphics, drive wear, battery health, temperatures, and memory errors. Read-only'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "history" -d 'Show how this machine\'s health has moved across recorded checkups: score trend, areas that moved, and home growth. Read-only'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "jobs" -d 'Explain what runs on a schedule: systemd timers, cron entries, anacron jobs, and the at queue, each schedule in plain words. Read-only'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "env" -d 'Explain your shell and search path: PATH folders in order, shadowed commands, startup files, and the standard environment variables. Read-only'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "startup" -d 'Explain what starts when you log in: autostart entries, what each one runs, and the entries whose program is gone. Read-only'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "bundle" -d 'Assemble a support bundle: one paste-ready report with the health score, machine, boot, services, packages, accounts, scheduled jobs, recent errors, and trend, with private details left out. Read-only'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "config" -d 'Show the effective configuration, or create a starter config file'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "completions" -d 'Print a shell completion script for bash, zsh, or fish'
complete -c clinic -n "__fish_clinic_needs_command" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c clinic -n "__fish_clinic_using_subcommand check" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand check" -l json -d 'Print the report as JSON (for scripts and CI)'
complete -c clinic -n "__fish_clinic_using_subcommand check" -l flex -d 'Print a one-line score summary to share'
complete -c clinic -n "__fish_clinic_using_subcommand check" -l demo -d 'Use demo data instead of scanning this machine (changes nothing)'
complete -c clinic -n "__fish_clinic_using_subcommand check" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand fix" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand fix" -l all-safe -d 'Apply every fix marked safe'
complete -c clinic -n "__fish_clinic_using_subcommand fix" -l yes -d 'Skip confirmation prompts (previews are still printed)'
complete -c clinic -n "__fish_clinic_using_subcommand fix" -l dry-run -d 'Print the exact commands and change nothing'
complete -c clinic -n "__fish_clinic_using_subcommand fix" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand undo" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand undo" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand card" -l out -d 'Output file (default: clinic-card.svg, clinic-badge.svg with --badge, or stdout with --term)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand card" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand card" -l term -d 'Print a compact text card for terminals and chat instead of writing an SVG file (color on a TTY, plain when piped)'
complete -c clinic -n "__fish_clinic_using_subcommand card" -l badge -d 'Write a small SVG badge for a README or dotfiles repo (score and mood, colored by mood; rerun to refresh it)'
complete -c clinic -n "__fish_clinic_using_subcommand card" -l demo -d 'Use demo data instead of scanning this machine (changes nothing)'
complete -c clinic -n "__fish_clinic_using_subcommand card" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand demo" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand demo" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand vitals" -l top -d 'How many processes to list in each top list' -r
complete -c clinic -n "__fish_clinic_using_subcommand vitals" -l sample-ms -d 'Milliseconds between the two CPU samples' -r
complete -c clinic -n "__fish_clinic_using_subcommand vitals" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand vitals" -l json -d 'Print the report as JSON (for scripts and CI)'
complete -c clinic -n "__fish_clinic_using_subcommand vitals" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand logs" -l since -d 'Time window for journalctl, for example "24 hours ago" or "yesterday"' -r
complete -c clinic -n "__fish_clinic_using_subcommand logs" -l lines -d 'Maximum journal entries to scan' -r
complete -c clinic -n "__fish_clinic_using_subcommand logs" -l limit -d 'Maximum error groups to show' -r
complete -c clinic -n "__fish_clinic_using_subcommand logs" -l unit -d 'Only this unit (for example sshd.service)' -r
complete -c clinic -n "__fish_clinic_using_subcommand logs" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand logs" -l json -d 'Print the digest as JSON (for scripts and CI)'
complete -c clinic -n "__fish_clinic_using_subcommand logs" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand net" -l limit -d 'Maximum active connections to list' -r
complete -c clinic -n "__fish_clinic_using_subcommand net" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand net" -l json -d 'Print the report as JSON (for scripts and CI)'
complete -c clinic -n "__fish_clinic_using_subcommand net" -l all -d 'Also list transitional connection states (TIME_WAIT and friends)'
complete -c clinic -n "__fish_clinic_using_subcommand net" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand space" -l top -d 'How many entries to list in each list' -r
complete -c clinic -n "__fish_clinic_using_subcommand space" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand space" -l json -d 'Print the report as JSON (for scripts and CI)'
complete -c clinic -n "__fish_clinic_using_subcommand space" -l cross-filesystems -d 'Also scan mounted filesystems inside the folder'
complete -c clinic -n "__fish_clinic_using_subcommand space" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand boot" -l top -d 'How many slowest units to list' -r
complete -c clinic -n "__fish_clinic_using_subcommand boot" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand boot" -l json -d 'Print the report as JSON (for scripts and CI)'
complete -c clinic -n "__fish_clinic_using_subcommand boot" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand services" -l top -d 'How many running services to list' -r
complete -c clinic -n "__fish_clinic_using_subcommand services" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand services" -l json -d 'Print the report as JSON (for scripts and CI)'
complete -c clinic -n "__fish_clinic_using_subcommand services" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand packages" -l top -d 'How many of the biggest packages to list' -r
complete -c clinic -n "__fish_clinic_using_subcommand packages" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand packages" -l json -d 'Print the report as JSON (for scripts and CI)'
complete -c clinic -n "__fish_clinic_using_subcommand packages" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand users" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand users" -l json -d 'Print the report as JSON (for scripts and CI)'
complete -c clinic -n "__fish_clinic_using_subcommand users" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand hardware" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand hardware" -l json -d 'Print the report as JSON (for scripts and CI)'
complete -c clinic -n "__fish_clinic_using_subcommand hardware" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand history" -l top -d 'How many home-folder movers to list' -r
complete -c clinic -n "__fish_clinic_using_subcommand history" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand history" -l json -d 'Print the report as JSON (for scripts and CI)'
complete -c clinic -n "__fish_clinic_using_subcommand history" -l flex -d 'Print a one-line trend summary to share'
complete -c clinic -n "__fish_clinic_using_subcommand history" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand jobs" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand jobs" -l json -d 'Print the report as JSON (for scripts and CI)'
complete -c clinic -n "__fish_clinic_using_subcommand jobs" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c clinic -n "__fish_clinic_using_subcommand env" -l top -d 'How many shadowed commands to list' -r
complete -c clinic -n "__fish_clinic_using_subcommand env" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand env" -l json -d 'Print the report as JSON (for scripts and CI)'
complete -c clinic -n "__fish_clinic_using_subcommand env" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c clinic -n "__fish_clinic_using_subcommand startup" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand startup" -l json -d 'Print the report as JSON (for scripts and CI)'
complete -c clinic -n "__fish_clinic_using_subcommand startup" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c clinic -n "__fish_clinic_using_subcommand bundle" -l out -d 'Write the bundle to this file instead of printing it' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand bundle" -l top -d 'How many top findings to list' -r
complete -c clinic -n "__fish_clinic_using_subcommand bundle" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand bundle" -l json -d 'Print the bundle as JSON (for scripts and CI)'
complete -c clinic -n "__fish_clinic_using_subcommand bundle" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c clinic -n "__fish_clinic_using_subcommand config" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand config" -l init -d 'Write a starter config file with every option explained (refuses to overwrite an existing file)'
complete -c clinic -n "__fish_clinic_using_subcommand config" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand completions" -l config -d 'Use this config file instead of the default locations (~/.config/linux-clinic/config.toml, with the legacy ~/.config/clinic/config.toml layered under it)' -r -F
complete -c clinic -n "__fish_clinic_using_subcommand completions" -s h -l help -d 'Print help'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "check" -d 'Run a checkup and print the report (no changes made)'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "fix" -d 'Apply a fix: `clinic fix <id>` or `clinic fix --all-safe`'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "undo" -d 'Undo the last applied fix'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "card" -d 'Share your score: SVG card file, a README badge with --badge, or a text card with --term'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "demo" -d 'Run the TUI with demo data (nothing on disk changes)'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "vitals" -d 'Show how the machine is doing right now: processor, memory, load, temperatures, and top processes, explained in plain language'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "logs" -d 'Digest recent system errors from the journal (or log files), grouped so repeats count once, each with a hint'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "net" -d 'List listening ports and active connections, explained by process with an expected or worth-a-look read. Sends no network traffic'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "space" -d 'Show where the disk space went: biggest folders and files, grouped and explained. Read-only; changes nothing'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "boot" -d 'Explain this boot: how long it took, where the time went, the slowest units, and whether it finished cleanly. Read-only'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "services" -d 'Explain what is running: every service in plain language, what starts at boot, and what failed. Read-only'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "packages" -d 'Explain what is installed: package count and sizes, the biggest packages, orphans, pending updates, and whether package sources still verify signatures. Read-only'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "users" -d 'Explain who can log in: accounts, administrator rights, password status, and last logins. Read-only'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "hardware" -d 'Explain what this machine is made of and how its parts are holding up: system model, processor, memory, storage, graphics, drive wear, battery health, temperatures, and memory errors. Read-only'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "history" -d 'Show how this machine\'s health has moved across recorded checkups: score trend, areas that moved, and home growth. Read-only'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "jobs" -d 'Explain what runs on a schedule: systemd timers, cron entries, anacron jobs, and the at queue, each schedule in plain words. Read-only'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "env" -d 'Explain your shell and search path: PATH folders in order, shadowed commands, startup files, and the standard environment variables. Read-only'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "startup" -d 'Explain what starts when you log in: autostart entries, what each one runs, and the entries whose program is gone. Read-only'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "bundle" -d 'Assemble a support bundle: one paste-ready report with the health score, machine, boot, services, packages, accounts, scheduled jobs, recent errors, and trend, with private details left out. Read-only'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "config" -d 'Show the effective configuration, or create a starter config file'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "completions" -d 'Print a shell completion script for bash, zsh, or fish'
complete -c clinic -n "__fish_clinic_using_subcommand help; and not __fish_seen_subcommand_from check fix undo card demo vitals logs net space boot services packages users hardware history jobs env startup bundle config completions help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
