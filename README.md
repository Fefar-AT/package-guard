# Package Guard

Package Guard stops Claude Code from installing an npm or PyPI package you have
not approved.

Say Claude runs `npm install express`. A hook stops the command before it runs.
It finds the exact version and checks it against the registry and the OSV
vulnerability database. If the package is well known, you get one permission
prompt with the evidence. If it is not, a read-only subagent researches it
first. You say yes once, and only then does the install run, pinned to the exact
version you saw.

It works in Auto Mode too. Auto Mode does not answer the guard's prompt for
you: the prompt still appears, and nothing new installs until you say yes. On a
Frappe bench, Frappe's own packages are the one exception (see
[Frappe projects](#frappe-projects)).

Your approval is for one `name@version`. It is saved in the project, in
`.claude/package-guard/vetted.json`. Commit that file after you approve
packages: teammates who pull it install the same versions without being asked
again.

Blocked, and need to get on? See [Turning it off](#turning-it-off).

---

## Install

1. Install `uv`, once, from <https://docs.astral.sh/uv/>. You do not need to
   install Python. If it is missing, the plugin installs Python 3.11 by itself
   at the start of a session. Until `uv` is there, the guard blocks Bash
   commands and file edits, and tells you what to run.
2. Install the plugin. You need Claude Code v2.1.292 or newer. The repository
   is public, so you do not need a GitHub login:

   ```bash
   claude plugin install package-guard --marketplace Fefar-AT/package-guard
   ```

3. In each project, run `/package-guard:setup`. Claude shows you a command.
   Run it yourself by typing it with a `!` in front.

Are you in an organization? Your Owner may have synced the plugin to you
already. If so, skip step 2. See [Team members](DETAILS.md#team-members).

Other ways to install (Owner setup, Windows, Docker Sandboxes, a machine
without the plugin) are in [DETAILS.md](DETAILS.md#install).

To try it, ask Claude to add a package, for example "add date-fns". You should
see one permission prompt that shows the package's evidence.

---

## What you will see

Claude runs one install command for everything it needs. The guard stops it,
checks each package, and Claude asks you once:

```
Package Guard — approve 2 recommended packages for this project
  pypi:pandas@3.0.6
  pypi:numpy@2.5.3

Why: from the official PyPI registry, first published over a year ago, widely used (10,000+
downloads a week), no known vulnerabilities or malware reports for these versions (checked today),
nothing runs while installing, published from its own source repository.
Approve these exact versions? To skip one or see details, reject and tell Claude.
```

Say yes, and the guard saves those exact versions in
`.claude/package-guard/vetted.json`. Then Claude installs them. Say no, and
nothing is installed. Packages you approved before install with no prompt. If
the guard cannot vouch for a package, you get a second prompt for that one.
More in [What you will see](DETAILS.md#what-you-will-see).

Sometimes you see one line that starts with `Package Guard:` and names a
package in a shared cache such as `~/.npm/_npx`. Another project or your own
terminal put it there, so this project is not blocked. The line says how to
remove it if you do not recognise it.

---

## Supported

| | Supported | Refused |
|---|---|---|
| OS | macOS, Linux, WSL2, native Windows (needs Git for Windows) | |
| JavaScript | `npm`, `npx`, `pnpm`, `bun` (and `bun create`), Yarn Berry 4.14+, Yarn Classic (in a Frappe bench) | `corepack`, Plug'n'Play, `bun init` |
| Python | `pip`, `uv` | `pipx`, `poetry`, `conda` |
| Frappe / ERPNext bench | v15 run on a real bench with this release (Linux x86_64); v11 to v16 run on a real bench with earlier releases (v15 and v16 also on x86_64); see [DETAILS](DETAILS.md#frappe--erpnext) for the notes on old versions | `bench init`, `get-app`, `update` (except `--requirements`), `switch-to-branch`, `setup env` |

**Frappe on this release.** Only v15 was run with this release, on Linux
x86_64, with Frappe, ERPNext, HRMS and one custom app, and the guard installed
from files. The other versions were last run with earlier releases. The plugin
on a bench was not run with this release.

If your project uses a refused tool, you cannot use the guard on it yet.
Details and lockfile rules:
[Supported package managers](DETAILS.md#supported-package-managers).

---

## Turning it off

You usually only want to get past one block. For that, do not turn the guard
off. Approve the package at the prompt.

To turn the guard off for a while, you run the command yourself, in a separate
terminal window, in the project folder. Do not type it with `!` inside Claude
Code: it asks you questions, and `!` has no way to show them. Claude is refused
on purpose when it tries to turn the guard off or switch it to `warn`.

**With the plugin (most people).** Ask Claude, for example "turn Package Guard
off for 8 hours". Claude is refused, and it shows you the exact command. Paste
that command into your own terminal window, in the project folder. Claude can
run `status` and `on` itself, so "is the guard on?" and "turn the guard back
on" just work.

**Installed from files** (`install.sh` or `install.py`). You have a short
command, `pg`:

```bash
sh .claude/hooks/package_guard/pg status          # is it on, warning, or off, and why
sh .claude/hooks/package_guard/pg on              # back on
sh .claude/hooks/package_guard/pg warn            # installs go through with a warning, for 24 hours
sh .claude/hooks/package_guard/pg off             # installs are not checked, for 24 hours
sh .claude/hooks/package_guard/pg off 8h          # any length: 90m, 8h, 7d
sh .claude/hooks/package_guard/pg off forever     # no end
sh .claude/hooks/package_guard/pg warn --team     # for everyone on the project (commit mode.json)
sh .claude/hooks/package_guard/pg on --team       # clear the team setting
```

- **`warn` or `off`?** With `warn`, packages go through with a warning, and
  your normal permission prompt still shows. With `off`, installs are not
  checked at all.
- **It asks two things.** First "Why are you turning it off?", one line that is
  kept in the log. Then you type `off` (or `warn`) to confirm. Add
  `--reason "..."` to skip the first question.
- **It turns itself back on.** After 24 hours, unless you chose another length.
- **While it is off or warning, the guard still records what lands on disk.**
  When it is back on, anything installed in the meantime must be reviewed or
  removed.
- **The older `pg mode ...` forms still work.** The layers, the rules and a
  table from old names to new are in
  [Turning it off: modes](DETAILS.md#turning-it-off-modes).

---

## Frappe projects

### Getting started

1. Check that `uv --version` prints 0.12.5 or newer. bench installs with `uv`,
   and the settings the guard writes for it need that version. An older `uv`
   stops with "Required uv version `>=0.12.5` does not match the running
   version".
2. Create the bench yourself, once: `bench init --frappe-branch version-15
   frappe-bench`. Claude does not run `bench init`.
3. Set up the guard in the bench folder (`/package-guard:setup`, as in
   [Install](#install)).
4. If the bench is yours alone, declare it `dev` (see below). Then Claude can
   run `migrate`, `build` and the rest. On a `test` bench, Claude runs no
   `bench` command: it writes code and gives you each command to run.
5. On a `dev` bench, ask Claude for what you want, for example "add ERPNext".
   Claude does not use `bench get-app`, which the guard refuses. It clones the
   app with `git` at the exact commit of a release, plans its packages (you
   approve them yourself for an app from outside Frappe), and after your
   `bench-config apply` prompt installs them into the bench.
6. Adding an app to a site (`bench --site <site> install-app erpnext`) is
   always yours to run, as are the other commands that change a site's data
   (listed below).

What you see on the way: one prompt for `bench-config apply`, which writes the
files bench's installs read. Answer yes. Run `apply` again after you add an app.

The `pg` commands below are for a guard installed from files. With the plugin
there is no `pg` in your project: ask Claude. For the ones only you may run,
such as declaring a bench `dev`, Claude is refused and shows you the full
command to run in your own terminal.

### Frappe's own packages are trusted

The packages of Frappe, ERPNext, HRMS and any other app of the `frappe`
organisation on GitHub are approved by the guard, without asking you. When
Claude needs them, it plans the app's package list, and the guard approves it
when:

- the app is in your bench's `apps/` folder, cloned from `github.com/frappe`;
- its code is a Frappe release (a tag, or a `version-N`, `version-N-hotfix`,
  `develop` or `main` branch), with its package files unchanged;
- no package in it is known malware.

Claude tells you in one line which app and release was approved.

**Updates cost one prompt.** After you update your apps (`git pull`, `bench
update`, a new tag), ask Claude for `bench setup requirements`. It plans the apps
that changed, the plans replace the old ones by themselves, and you answer one
`bench-config apply` prompt. The same goes for adding or removing an app, going
back to an older release, and a bench that carries your own commits on top of a
Frappe release (as long as they change no package file). Coming back the next
day asks nothing.

What is still checked:

- **Your own apps.** Every package your app adds is reviewed one by one, as in
  any project. A typo such as `reqeusts` never goes straight in: a name that
  does not exist is refused, and a real look-alike goes to review. Claude adds
  the package to the app's own `pyproject.toml` (bench has no add command),
  then `bench setup requirements` asks you once to approve it. With an exact
  version (`tabulate==0.9.0`) that is the only prompt. A version range costs a
  second one, for `bench-config apply`. A package Frappe already ships
  (`requests`) is not asked again; a version range that rules out Frappe's
  version is refused before anything installs.
- **Fakes.** The `frappe` or `erpnext` on PyPI is refused: those names are apps
  in your bench, never downloads.
- **Malware.** A Frappe package that turns out to be malware is blocked, even
  after it was approved.

To approve Frappe's packages yourself instead, turn this off. To see the
setting or turn it back on:

```bash
sh .claude/hooks/package_guard/pg baseline trust        # on or off
sh .claude/hooks/package_guard/pg baseline trust off    # you approve every Frappe release yourself
sh .claude/hooks/package_guard/pg baseline trust on     # asks you to type on
```

The setting is saved in the project and committed, so it applies to your whole
team. Turning it off keeps what was already approved; `pg baseline list` shows
those as `approved (owner trust)`, and `pg baseline revoke <id>` takes one
back. A release you revoke is not approved again by the guard: the next plan
of it asks you, once, about the app, never package by package.

More in [Frappe / ERPNext](DETAILS.md#frappe--erpnext).

### Benches: dev and test

On a Frappe bench, the guard also decides which `bench` commands Claude may run.

- **`test` is the default.** It is for a bench several developers share, such as
  a test server. Claude runs no `bench` or frappe command there, not even
  `bench version`. When it needs one, it tells you the exact command, and you run
  it yourself (with `!` in Claude Code, or in your terminal).
- **`dev` is for a bench that is yours alone,** such as an sbx VM. Claude runs
  `migrate`, `restart`, `build`, `console`, your apps' own bench commands and the
  rest, so it can build without stopping to ask. `bench get-app`, `bench update`
  (except `--requirements`) and `switch-to-branch` stay refused: Claude adds an
  app with `git` instead (see [Getting started](#getting-started)). Package
  installs are still checked as before.
- **Some commands are always yours,** in both: `drop-site`, `uninstall-app`,
  `install-app`, `trim-database`, `trim-tables`, `reinstall`, `restore`,
  `partial-restore`, `remove-from-installed-apps`, `bench drop`,
  `bench remove-app` (or `rm`) and `new-site --force`.

Declare your own bench `dev` once, in your own terminal, in the bench folder:

```bash
sh .claude/hooks/package_guard/pg env          # which one is this bench, and how to change it
sh .claude/hooks/package_guard/pg env dev      # this bench is mine alone (it asks you to type dev)
sh .claude/hooks/package_guard/pg env test     # this bench is shared again
```

It stays on this machine (it is never committed) and does not expire. Never
declare `dev` on a bench other people use: Claude would run `migrate` and
`restart` there for everyone. `pg off` does not change any of this. More in
[A bench's environment](DETAILS.md#a-benchs-environment-dev-and-test).

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Every Bash command or file edit is blocked and the message names `uv` | Install `uv` from <https://docs.astral.sh/uv/>, then start a new session |
| Every command is denied with "no runner found", and `uv` is installed | Run `uv python install 3.11` in a terminal, then start a new session |
| Two guards run, and approvals never complete | The project still has the old file-based hooks. Run `/package-guard:setup` in the project once |
| Claude cannot use PowerShell | The guard refuses PowerShell. Set `CLAUDE_CODE_USE_POWERSHELL_TOOL=0` under `env` in your user settings |
| A package installs with no prompt | The hooks are not loaded. Restart Claude Code in the project root |
| A guard command fails with one line, `error: could not use <file>` | It usually ran inside Claude Code's sandbox. Type the `! ...` command the line ends with |

More rows: [Troubleshooting](DETAILS.md#troubleshooting).

---

## More

All on one page, [DETAILS.md](DETAILS.md):

- [Install: every way](DETAILS.md#install), including [Windows](DETAILS.md#windows)
  and [Docker Sandboxes](DETAILS.md#docker-sandboxes-sbx)
- [Requirements](DETAILS.md#requirements) and
  [what gets added to your project](DETAILS.md#what-gets-added-to-your-project)
- [Commands](DETAILS.md#commands) and [limits](DETAILS.md#limits)
- [Feedback](DETAILS.md#feedback): open an issue at
  https://github.com/Fefar-AT/package-guard/issues
