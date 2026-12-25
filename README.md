# Package Guard

Package Guard stops Claude Code from installing an npm or PyPI package you have
not approved. A hook stops each install before it runs, finds the exact version
and checks it against the registry and the OSV vulnerability database. You get
one permission prompt with the evidence, and only after your yes does the install
run, pinned to the exact version you saw. Auto Mode does not answer that prompt
for you. The one exception is Frappe's own packages on a bench, which the guard
approves itself.

<a id="frappe-projects"></a>
<a id="getting-started"></a>
<a id="frappes-own-packages-are-trusted"></a>
<a id="benches-dev-and-test"></a>
<a id="troubleshooting"></a>

- **On a Frappe bench:** [FRAPPE.md](FRAPPE.md)
- **Claude was stopped, or something does not work:** [BLOCKED.md](BLOCKED.md)
- **One page for your team:** [TEAM.md](TEAM.md)
- **Everything else** (other installs, commands, limits): [DETAILS.md](DETAILS.md)
- **What changed:** [CHANGELOG.md](CHANGELOG.md)

---

## Install

On a Frappe bench, the plugin is recommended too: read [FRAPPE.md](FRAPPE.md)
first, install without `--scope project`, then run setup at the bench root and
start Claude there.

1. Install `uv`, once, from <https://docs.astral.sh/uv/>. You do not need to
   install Python: if it is missing, the plugin installs Python 3.11 by itself at
   the start of a session. Until `uv` is there, the guard blocks Bash commands and
   file edits, and tells you what to run.
2. Use Claude Code v2.1.295 or newer. The plugin installs from v2.1.292, but before
   v2.1.295 a command goes through when the guard's own check cannot run.
3. Install the plugin for your project. Run this inside the project folder. The
   repository is public, so you do not need a GitHub login:

   ```bash
   claude plugin install package-guard --marketplace Fefar-AT/package-guard --scope project
   ```

   `--scope project` turns the plugin on in the project's own
   `.claude/settings.json`, so the guard belongs to the project and stays out of
   your other projects. Commit that file. Each teammate then runs the same
   command once in their copy; until they do, their Claude Code has no guard
   there, and it does not warn them. To guard every project on your machine
   instead, leave `--scope project` out.

4. In each project, run `/package-guard:setup`. Claude shows you a command. Run it
   yourself by typing it with a `!` in front. It adds the approval records
   and a few `.gitignore` lines. It writes nothing into your `CLAUDE.md` or
   `AGENTS.md`.

Are you in an organization? Your Owner may have synced the plugin to you already.
If so, skip step 3. See [Team members](DETAILS.md#team-members).

Other ways to install (Owner setup, Windows, Docker Sandboxes, a machine without
the plugin) are in [DETAILS.md](DETAILS.md#install). A guard installed from files
is active only for a Claude session started in the folder where it was installed:
a session started in a subfolder has no guard at all, and nothing warns you.

To try it, ask Claude to add a package, for example "add date-fns". You should see
one permission prompt that shows the package's evidence.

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
`.claude/package-guard/vetted.json`; then Claude installs them. Say no, and
nothing is installed. A package the guard cannot vouch for is researched first by
a read-only subagent, and you get a second prompt for it.

Your approval is for one `name@version` in this project. Commit `vetted.json`:
teammates who pull it install the same versions without being asked again.
Packages you approved before install with no prompt. More in
[What you will see](DETAILS.md#what-you-will-see).

---

## Supported

| | Supported | Refused |
|---|---|---|
| OS | macOS, Linux, WSL2, native Windows (needs Git for Windows; not re-tested on this release) | |
| JavaScript | `npm`, `npx`, `pnpm`, `bun` (and `bun create`), Yarn Berry 4.14+, Yarn Classic (in a Frappe bench) | `corepack`, Plug'n'Play, `bun init` |
| Python | `pip`, `uv` | `pipx`, `poetry`, `conda` |
| Frappe / ERPNext bench | v15 (Linux x86_64): live Claude sessions with the plugin on a real bench, in `test` and in `dev`, and the guard's decisions checked command by command for both installs. v11 to v16 run with earlier releases. The plugin is recommended: see [FRAPPE.md](FRAPPE.md) | `bench init`, `get-app`, `update` (except `--requirements`), `switch-to-branch`, `setup env` |

If your project uses a refused tool, you cannot use the guard on it yet. Details
and lockfile rules: [Supported package managers](DETAILS.md#supported-package-managers).

---

## Turning it off

You usually only want to get past one block. For that, do not turn the guard off:
approve the package at the prompt.

To turn the guard off for a while, you run the command yourself, in a separate
terminal window, in the project folder. Do not type it with `!` inside Claude
Code: it asks you questions, and `!` has no way to show them. Claude is refused on
purpose when it tries to turn the guard off or switch it to `warn`.

**With the plugin (most people).** Ask Claude, for example "turn Package Guard off
for 8 hours". Claude is refused, and it shows you the exact command. Paste that
command into your own terminal window, in the project folder. Claude can run
`status` and `on` itself, so "is the guard on?" and "turn the guard back on" just
work.

**Installed from files** (`install.sh` or `install.py`). You have a short command,
`pg`:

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

- **`warn` or `off`?** With `warn`, packages go through with a warning, and your
  normal permission prompt still shows. With `off`, installs are not checked.
- **It asks two things.** First "Why are you turning it off?", one line that is
  kept in the log. Then you type `off` (or `warn`) to confirm. Add
  `--reason "..."` to skip the first question.
- **It turns itself back on** after 24 hours, unless you chose another length.
- **While it is off or warning, the guard still records what lands on disk.** When
  it is back on, anything installed in the meantime must be reviewed or removed.
- More, including the older `pg mode ...` forms:
  [Turning it off: modes](DETAILS.md#turning-it-off-modes).

---

## More

- [Install: every way](DETAILS.md#install), including [Windows](DETAILS.md#windows)
  and [Docker Sandboxes](DETAILS.md#docker-sandboxes-sbx)
- [Requirements](DETAILS.md#requirements) and
  [what gets added to your project](DETAILS.md#what-gets-added-to-your-project)
- [Commands](DETAILS.md#commands), [troubleshooting](DETAILS.md#troubleshooting)
  and [limits](DETAILS.md#limits)
- [Feedback](DETAILS.md#feedback): open an issue at
  https://github.com/Fefar-AT/package-guard/issues
