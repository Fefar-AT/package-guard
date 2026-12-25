---
name: setup
description: >-
  Set up Package Guard's project state after the plugin is installed:
  /package-guard:setup. Seeds the vetted/declined records and the .gitignore
  lines, and migrates an older file-based install. Run once per project. Use only when the user asks to set up Package Guard.
disable-model-invocation: true
---

# Package Guard project setup

The plugin already guards every project it is turned on for. Without setup, nothing is
pre-approved and every new package needs your approval; setup adds the
per-project files that make the guard useful to a team.

## What it writes

In the project root, nothing else, nothing outside it:

- `.claude/package-guard/vetted.json` and `declined.json`, empty, only if absent.
  Existing approvals are never touched.
- `.claude/package-guard/reports/.gitignore`.
- machine-local state lines in `.gitignore`.
- with the sandbox only (step 2, or an older install that had it): the sandbox block in
  `.claude/settings.json`, which you commit, and the plugin's own entries in
  `.claude/settings.local.json`, which is yours alone and is added to `.gitignore`.

It writes nothing into `CLAUDE.md` or `AGENTS.md`. If an earlier version left a
`## Packages` section in `CLAUDE.md`, setup removes it, unless someone has
edited it; then it stays and the output says so.

It copies no hooks. If the project has the older file-based install
(`.claude/hooks/package_guard/` or guard hook entries in `.claude/settings.json`),
setup removes those entries and the copied code so the hooks do not run twice,
and keeps `vetted.json` and `declined.json`.

## Steps

The installer must run through the plugin's own runner, on Python 3.11, and the
guard refuses a guard-installer command that Claude runs itself. So the user runs
it, with Claude Code's `!` prefix (bash mode). Claude Code substitutes the plugin
path below; `<project>` is the absolute path of the project root, which is the
directory Claude Code was started in. Write it out in full before showing a command.

1. Tell the user, in two or three lines, what the section above says. If unsure
   whether the project has the file-based install, ask them to run this (it
   changes nothing) and read the output:

   ```
   ! sh "${CLAUDE_PLUGIN_ROOT}/scripts/pg-run" "${CLAUDE_PLUGIN_ROOT}/install.py" 1 --plugin --check "<project>"
   ```

   Ask whether to go ahead. Do not suggest the setup command before they say yes.
2. On yes, ask once whether they also want Claude Code's sandbox in this project (off unless
   they say yes): it makes the operating system refuse any write to the guard's files and
   approvals by any Bash command, and keeps every website reachable. It also confines every
   other Bash command: git over SSH fails on macOS, Docker does not run in it, and Linux or
   WSL2 needs `bubblewrap` and `socat`, or Claude Code will not start in the project. Then show
   them exactly this one command to run themselves, with ` --sandbox` after `--plugin` only if
   they said yes:

   ```
   ! sh "${CLAUDE_PLUGIN_ROOT}/scripts/pg-run" "${CLAUDE_PLUGIN_ROOT}/install.py" 1 --plugin "<project>"
   ```

3. When they paste its output back, tell them to run the `git add` and
   `git commit` it printed, as printed. They commit exactly what setup changed,
   and after a migration that includes the removed old install: a teammate who
   pulls only part of it keeps the old hooks beside the plugin. If it removed an
   old install, they also restart Claude Code so the old hooks unload.
4. If the output says this project's settings do not turn the plugin on,
   show them the `claude plugin install … --scope project` command it
   printed and say what it does: it turns the plugin on in the project's
   `.claude/settings.json`, which they then commit, and each teammate runs the
   same command once. It is their choice; do not run it for them.

If it says no runner was found, the user needs uv once and then a restart; the
SessionStart message already says how. Do not run the installer from the Bash
tool, do not use the system `python3` (on macOS it is 3.9), and do not edit
these files by hand instead.
