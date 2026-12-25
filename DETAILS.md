# Package Guard: details

The short version is in the [README](README.md); a Frappe bench has its own page,
[FRAPPE.md](FRAPPE.md), and a refusal is explained in [BLOCKED.md](BLOCKED.md).
This page holds everything else: other ways to install, setup for an
organization, Windows, Docker Sandboxes, requirements, the full list of what you
will see, commands, every troubleshooting row and the limits.

- [Install](#install)
- [Logging in to GitHub](#logging-in-to-github)
- [Requirements](#requirements)
- [What gets added to your project](#what-gets-added-to-your-project)
- [What you will see](#what-you-will-see)
- [What changes for you](#what-changes-for-you)
- [Supported package managers](#supported-package-managers)
- [Frappe / ERPNext](#frappe--erpnext)
- [Turning it off: modes](#turning-it-off-modes)
- [Optional: the sandbox](#optional-the-sandbox)
- [Commands](#commands)
- [Troubleshooting](#troubleshooting)
- [Limits](#limits)
- [Feedback](#feedback)

---

## Install

Package Guard is a Claude Code plugin. Find your role:

- [Team members](#team-members): the plugin arrives by itself.
- [The Owner](#the-owner-one-time-setup): connects the repository once.
- [Outside members](#outside-members): install it yourself.
- [Fallback: install from files](#fallback-install-from-files): for a machine
  without the plugin.

**Everyone needs `uv`, once.** Install it from <https://docs.astral.sh/uv/>.
You do not need to install Python: the plugin installs Python 3.11 by itself at
the start of a session if it is missing. Until `uv` is there, the guard blocks
Bash commands and file edits, and tells you what to run.

### Team members

Nothing to install. Your organization's Owner has added Package Guard to the
claude.ai team, and it syncs to you.

- Sign in to Claude Code with your **claude.ai account** (Claude Code v2.1.273
  or newer; v2.1.295 or newer for a command to be blocked when the guard's own
  check cannot run). A session that uses an API key does not get synced plugins.
- Once it is **Required**, you cannot turn it off. While it is only **Available
  to install**, install it from the plugin list.
- Then, once per project, run `/package-guard:setup`. Claude shows you a
  command; run it yourself by typing it with a `!` in front.

### The Owner: one-time setup

On the Team plan, in claude.ai:

1. Go to **Organization settings → Plugins & skills → Add → Sync from GitHub**
   and connect `Fefar-AT/package-guard`.
2. Set availability to **Available to install** first, and pilot it with a few
   people. Include one project that was set up with `install.sh`, and one
   machine without `uv`.
3. Migrate every project that was set up with `install.sh`: once everyone who
   works on it has the plugin, run `/package-guard:setup` in it once and commit
   what it prints. Until then both guards run there, and approvals cannot
   complete because each refuses the other's approve command. Setup removes the
   old hooks and keeps the approvals.
4. When the pilot is happy and those projects are migrated, switch it to
   **Required**. Members cannot turn off a Required plugin.

Good to know:

- Org sync reads only the `main` branch and re-syncs on every push, so a new
  release goes live for everyone.
- The repository is public and lives on a personal GitHub account. Whether org
  sync accepts a personal-account repository is not documented. If it refuses,
  move the repository into a GitHub organization.

### Outside members

You are not in the organization, so you install the plugin yourself. It
installs on Claude Code v2.1.292 or newer; use v2.1.295 or newer, from which a
command is blocked when the guard's own check cannot run.

1. Install (the repository `Fefar-AT/package-guard` is public; no GitHub
   login is needed):

   Run it inside the project folder:

   ```bash
   claude plugin install package-guard --marketplace Fefar-AT/package-guard --scope project
   ```

   `--scope project` writes one entry, `enabledPlugins`, into the project's
   `.claude/settings.json`. Commit that file: the project then carries the
   guard, and your other projects are left alone. Each teammate runs the same
   command once in their own copy. Claude Code does not install a project's
   plugins by itself, and a teammate who skips the command has no guard there
   and sees no warning outside the Errors tab of `/plugin`. If everyone must
   have it, use the Team plan's **Required** setting above, or the file install,
   which travels with the repository.

   To guard every project on your own machine instead, leave `--scope project`
   out. Do that on a Frappe bench, where sessions also start inside
   `apps/<app>`. `/package-guard:setup` says which of the two a project has.

2. Once per project, run `/package-guard:setup` (type the command Claude shows
   you with a `!` in front).

Claude asks where to install: **user** (all your projects), **project** (shared
with the repository) or **local** (only you, in this project). Auto-update is
off by default, and turning it on needs a git credential helper (the Credential
Manager or `gh auth login` below set one up).

### Windows

- Native Windows needs **Git for Windows** (Git Bash) in this release.
- Claude may try the PowerShell tool. The guard refuses PowerShell commands
  because it cannot inspect them. Set `CLAUDE_CODE_USE_POWERSHELL_TOOL=0` under
  `env` in your user settings so Claude uses Git Bash instead.
- The guard is set to block when its hook cannot start; that needs Claude Code
  v2.1.295 or newer.
- Full PowerShell support is planned.
- WSL2 behaves like Linux.
- Or run Claude Code in a Docker sandbox, with no WSL2 and no Git for
  Windows: see [Docker Sandboxes](#docker-sandboxes-sbx).
- The install.sh fallback does not run on native Windows. Use the plugin.

### Docker Sandboxes (`sbx`)

[Docker Sandboxes](https://docs.docker.com/ai/sandboxes/) run Claude Code in a
small Linux VM, on Windows without WSL2 or Docker Desktop (Windows 11 x64 with
the Windows Hypervisor Platform turned on). The project folder is mounted into
the VM, and the guard runs there as on any Linux machine.

Once per machine:

```powershell
winget install -h Docker.sbx      # macOS: brew install docker/tap/sbx
sbx login
sbx policy init balanced
```

Then, from the project folder: create the sandbox, let it reach the guard's
evidence sources, install the guard in it, and start Claude.

```powershell
sbx create --name myproj claude .
sbx policy allow network --sandbox myproj "api.osv.dev,api.npmjs.org,hugovk.dev,pypistats.org,api.deps.dev,data.jsdelivr.com,inspector.pypi.io,releases.astral.sh,python-downloads.astral.sh,registry.yarnpkg.com,codeload.github.com"
sbx exec myproj -- sh -c "curl -fsSL https://raw.githubusercontent.com/Fefar-AT/package-guard/release/install.sh | sh -s -- ."
sbx run --name myproj
```

The `balanced` preset blocks those hosts, and without `api.osv.dev` every
review is denied; `--sandbox` keeps the rule to this one sandbox. The install
writes into your project folder, so commit it as usual. A new sandbox on a
project that already carries the guard still needs the `policy allow` and
`curl` lines: they set up Python 3.11 inside it and leave the project as is. Git for Windows checks out files with CRLF by
default, and a CRLF `run.sh` blocks every command; the installer adds
`.gitattributes` lines that keep the guard's files LF.

#### A Frappe bench, and Yarn Classic, in a sandbox

Frappe's JavaScript uses Yarn Classic (1.x), and a bench lives in a folder with
`apps/` and `sites/`. The guard runs in the sandbox as above; these are the
differences.

**The hosts.** Yarn Classic downloads every tarball from `registry.yarnpkg.com`,
and some Frappe locks pin a GitHub tarball on `codeload.github.com`. The command
under "Then, from the project folder" already lists both. To add them to a
sandbox you have already made, run this one command (it is the whole list, so it
is safe to run again):

```powershell
sbx policy allow network --sandbox myproj "api.osv.dev,api.npmjs.org,hugovk.dev,pypistats.org,api.deps.dev,data.jsdelivr.com,inspector.pypi.io,releases.astral.sh,python-downloads.astral.sh,registry.yarnpkg.com,codeload.github.com"
```

If a bench step still fails to download, a host is missing: look at your `sbx`
version's log of blocked requests, add the host with the same command, and tell
us which one it was.

**What the guard does with a Yarn Classic project.** It reads `yarn.lock` and
every `.yarnrc` whatever line endings Git for Windows gave them (CRLF is read as
LF; a stray lone CR is refused). An install must carry `--frozen-lockfile` and
`--ignore-scripts`. They may instead be set in `.yarnrc`, but only when the guard
can show that the `yarn` on the command's PATH is Yarn Classic 1.x (it looks at
where `yarn` points, through links and Corepack shims, and never runs it); a Berry
`yarn` is refused, and one the guard cannot identify counts only the two flags on
the command, which Berry rejects. `YARN_IGNORE_SCRIPTS=true` in front of the command
counts as `--ignore-scripts` under the same condition. A `.yarnrc` that the guard
cannot read exactly the way Yarn does (for example a value like `trueish`) is not
counted. A lock that points at a GitHub tarball or a git commit is refused unless a baseline you approved lists it.

**What the kit prints.** When the sandbox's folder is a bench, the kit's start
step prints the next steps and writes nothing: declare the bench `dev` if it is
yours alone, with
`sbx exec -it <name> sh <bench>/.claude/hooks/package_guard/pg env dev` (the
`-it` gives it the terminal it asks you to type `dev` in; see
[A bench's environment](#a-benchs-environment-dev-and-test)), then ask Claude
to plan a baseline for each app in `apps/` (Frappe's own apps are approved by
[owner trust](#owner-trust); approve the others), then ask for
`bench-config apply`.
Open Claude at the bench folder, not inside an app: a session started in
`apps/<app>` does not load the bench folder's guard. These steps, and the line
that tells Claude how a bench is installed, are in kits built from a guard that
supports benches; a kit built from an older one leaves them out.

**What stays yours.** `bench init`, `bench get-app` and `bench update` are run
by you, inside the sandbox, for example
`sbx exec myproj -- bench init --frappe-branch version-15 frappe-bench`. The
guard does not install Python, Node, MariaDB or Redis for you either: put them
in the sandbox's image, or install them yourself.

**Links on a Windows folder.** Bench's Python environment (`env/`) is made of
links. Whether the project folder on your PC accepts them inside the sandbox is
not confirmed yet. To find out, run `ln -s a b` in that folder from the sandbox.
If it fails, keep the bench on the sandbox's own disk and install the guard
there. The kit sets `UV_LINK_MODE=copy` so that uv's own copies are quiet.

### Setup

`/package-guard:setup` tells you what it will write (the approval records and
`.gitignore` lines), asks, and writes it.
A project with the older file-based install is migrated: the old hooks are
removed so they never run twice, and your approvals are kept. Run the `git add`
and `git commit` it prints: they commit the removed hooks too, so teammates who
pull do not keep the old ones beside the plugin. Push that commit only once
every teammate has the plugin: whoever pulls it loses the old hooks, and without
the plugin has no guard. Without setup the
gate still works; nothing is pre-approved, so every new package needs your
approval.

### Fallback: install from files

For a machine without the plugin, on macOS, Linux or WSL2. The repository is public, so
the one-liner works with no login:

```bash
curl -fsSL https://raw.githubusercontent.com/Fefar-AT/package-guard/release/install.sh | sh -s -- /path/to/your-project
```

Or clone it first, or use a ZIP:

```bash
git clone --depth 1 --branch release https://github.com/Fefar-AT/package-guard.git ~/.cache/package-guard
sh ~/.cache/package-guard/install.sh /path/to/your-project
```

With a ZIP, unzip it and run `sh <folder>/install.sh /path/to/your-project`.

A path that does not exist yet becomes a new project (`git init` included). The
installer adds `uv` to `~/.local/bin` if you do not have it, and a
uv-managed Python 3.11 if uv cannot find one, then prints the next steps. Run
the `git add` and `git commit` it printed, start `claude` (restart it if it
was open) and run `/hooks`: `PreToolUse` → `Bash` must be listed.

**Upgrade:** pull and run the installer again. Running
`uv run --no-project --no-config --no-python-downloads --python 3.11 ~/.cache/package-guard/install.py /path/to/your-project`
instead of `install.sh` is the same upgrade:

```bash
git -C ~/.cache/package-guard pull --ff-only
sh ~/.cache/package-guard/install.sh /path/to/your-project
```

**Check**, and see the version it runs (the installer prints this line too):
`uv run --no-project --no-config --no-python-downloads --python 3.11 ~/.cache/package-guard/install.py /path/to/your-project --check`.

**Remove:**
`uv run --no-project --no-config --no-python-downloads --python 3.11 ~/.cache/package-guard/install.py /path/to/your-project --uninstall`.
Removal keeps `vetted.json` and `declined.json`, your record of decisions.

Both run the installer with `uv` on Python 3.11, as `install.sh` does. Plain
`python3` fails on a Mac, where it is 3.9.

**Optional sandbox:** see [the sandbox](#optional-the-sandbox).

If you later get the plugin, run `/package-guard:setup` once in each such
project. It removes the old hooks and keeps your approvals; until then both
guards run and approvals cannot complete. Commit with the `git add` and
`git commit` it prints, which include the removed hooks.

**Try it** in either case: ask Claude to add a package, for example "add
date-fns". You should get one permission prompt showing the package's evidence.

## Logging in to GitHub

The repository is public: cloning it, the `curl | sh` install and the plugin
install need **no GitHub login**. You need one only to install from a private
fork, or for plugin auto-update if Claude Code asks for a credential helper.
Then pick one way, do it once in a terminal (not through Claude), and git
remembers it (**GitHub does not accept your account password for git**):

1. **GitHub CLI.** Run `gh auth login`, choose **GitHub.com**, then **HTTPS**,
   then **Login with a web browser**. It also sets up git for you.
2. **Git Credential Manager.** It signs you in through the browser. It comes
   with Git for Windows; on macOS run `brew install --cask git-credential-manager`.
3. **A personal access token.** Create one in your GitHub settings, and paste
   it when git asks for the password.

Check access: `git ls-remote https://github.com/Fefar-AT/package-guard.git`
should print lines. If it hangs or fails, the network to github.com is the
likely cause (a proxy, or a sandbox rule), not a login.

Other ways in:

- **SSH.** Install with `PG_REPO=git@github.com:Fefar-AT/package-guard.git sh install.sh <project>`.
- **A ZIP.** Download it from GitHub in the browser, or ask the maintainer to
  send one, unzip it and run `sh <folder>/install.sh <project>`. For the plugin,
  `claude plugin marketplace add ./<folder>` works, but it never updates itself.

Why a terminal: when Claude runs a command, nobody can type a password or answer
a browser prompt, so a missing login fails instead of asking.

---

## Requirements

| Need | Notes |
|---|---|
| Claude Code | Hooks must be enabled (they are by default). Team members need v2.1.273 or newer, outside members v2.1.292 or newer. For the guard to block when its own check cannot run, v2.1.295 or newer; `install.py --check` fails on an older one. |
| `uv` | Install it once from <https://docs.astral.sh/uv/>. The guard runs on Python 3.11 exactly, and nothing else. The plugin installs it through `uv` at the start of a session; the install.sh fallback also adds `uv` to `~/.local/bin` if it is missing. A newer Python alone does not count. On a Frappe bench, `uv` must be 0.12.5 or newer: bench installs with it, and an older one stops with "Required uv version `>=0.12.5` does not match the running version". |
| `git`, and for outside members a GitHub login with access to this repository | See [Logging in to GitHub](#logging-in-to-github). |
| Network access to `registry.npmjs.org`, `pypi.org` and `api.osv.dev` | Without it, reviews fail and nothing is installed. |

Every machine that runs Claude Code in a guarded project needs `uv`. Without
it, Bash commands and file edits are blocked, with a message that says what to
run. There are no package dependencies: the guard uses the Python standard
library only.

---

## What gets added to your project

With the plugin, `/package-guard:setup` writes only the approval records under
`.claude/package-guard/` and the `.gitignore` lines below. The guard itself
lives in the plugin. Review them
before you commit them.

**Nothing is written to your `CLAUDE.md` or `AGENTS.md`.** Those files are
yours. Claude learns how to work with the guard from the guard's own skill, and
at the start of each session the guard tells Claude in one line whether it is
on. Versions before 1.12.11 added a `## Packages` section to `CLAUDE.md`. The
next setup or install removes that section if nobody has changed it. If you
have edited it, it stays, and you can delete it yourself.

With the install.sh fallback, the installer adds all of this:

- `.claude/hooks/package_guard/`: the guard, with a `VERSION` file
- `.claude/agents/package-vetter.md` and `.claude/skills/package-guard/`
- `.claude/settings.json`: the guard's hooks and deny rules, merged into what
  is already there
- `.claude/package-guard/`: `vetted.json`, `declined.json` and
  `reports/.gitignore`, your approvals
- `.gitignore`: a `# Package Guard -- machine-local state, not project state`
  header and 12 lines under it: the guard's machine-local files in
  `.claude/package-guard/` and the guard's `__pycache__`. Running the installer
  again adds only the lines that are missing, under the same header, and leaves
  your own lines where they are
- `.gitattributes`: a header and lines that keep the guard's files with Unix
  line endings on a Windows checkout

Outside the project, the installer writes only the clone in
`~/.cache/package-guard`, and `uv` in `~/.local/bin` and a uv-managed Python
3.11 if they were missing.

## What you will see

1. Claude runs one install command for everything it needs, at the start of
   the task, so you are asked once and early. A package it finds it needs
   later costs one more prompt.
2. The guard stops it and lists each package as `established` (it passed the
   guard's own checks: age, release history, downloads, a matching source
   repository, no lookalike of a far more popular name, no install script, no
   known advisory, a known publisher) or `unresolved`. The license is shown,
   never a reason to hold a package back.
3. For unresolved packages Claude starts the `package-vetter` subagent, which
   researches them and returns `RECOMMEND`, `NEEDS_HUMAN_REVIEW` or
   `DO_NOT_RECOMMEND` with its reasons.
4. **You get one permission prompt for the recommended packages**, one
   line per package and a plain "Why" line:

   ```
   Package Guard — approve 2 recommended packages for this project
     pypi:pandas@3.0.6
     pypi:numpy@2.5.3

   Why: from the official PyPI registry, first published over a year ago, widely used (10,000+
   downloads a week), no known vulnerabilities or malware reports for these versions (checked today),
   nothing runs while installing, published from its own source repository.
   Approve these exact versions? To skip one or see details, reject and tell Claude.
   ```

   A package gets more lines only when there is something to weigh, such as
   a fresh release, few users or a license that is not permissive.
5. **Then one prompt for the packages the vetter left to you.** Claude
   first tells you in one line per package what it suggests:

   ```
   Package Guard — 1 package needs your decision
     pypi:django@6.1.2
       published 2 days ago
       Claude suggests: use pypi:django@6.1.1 instead
   Approve this exact version anyway? Rejecting installs nothing and declines nothing.
   ```

   A version with a serious known vulnerability (HIGH or CRITICAL, or one
   with no rating that has a fix, shown as `UNRATED`) gets one line per
   vulnerability, the worst two first, and a line naming the version that
   fixes them all. The text in quotes is the vulnerability report's own
   summary:

   ```
     pypi:brotli@1.2.0
       CRITICAL GHSA-9v8h-qqgm-4m35: "Brotli: Out-of-bounds write in the Brotli de…", fixed in 1.2.1
       fixed version: brotli==1.2.1, published 2 days ago, inside 1.x; new
   ```

   The fixed version is the lowest release that clears them inside the
   range your project already allows for the package (its line in
   `package.json` or `pyproject.toml`; with none, or an exact version, the
   same major version; for a package numbered by date, such as certifi,
   any later release). The guard asks the vulnerability database about that
   release too before naming it, and goes on to the next one when it has
   serious problems of its own; a release listed as malware is never offered.
   A problem whose record names only the last affected release reads
   `fixed after 2.0.0`. After the version the line says `major upgrade`
   when the fix is in a higher major version, `not checked` when the
   database could not be asked about it, and `new` when it is under 7 days
   old: if you ask Claude for it, it is reviewed on its own like any other
   version. Less serious reports stay a count. When the package's release
   list is too large to read, no fixed version is named; each line still
   says where its problem is fixed.

   When no release inside your range fixes them all, the guard does not pick
   for you. It shows both ways:

   ```
       nothing inside ^14.1.0 clears these; line 14 looks unmaintained (last release 11 months ago)
         stay: 14.2.35 clears 6, leaves 11
         move: 15.5.28 clears all 17, outside your range; major upgrade
   ```

   The guard checks both releases against the vulnerability database the
   same way it checks a fixed version; when the one to stay on has serious
   problems of its own, they count in what it leaves. It says the line you are on looks unmaintained when its
   last release is over a year old while a newer one has had releases, or
   when the newer line shipped the fix more than three months after the old
   line's last release; otherwise it says there is no fix in your range yet.
   A date-numbered package such as certifi, whose first number is a year,
   is never called a major upgrade. Claude runs its usual research on the
   version first, then is told to ask you which version to use, not to
   choose one itself, and to ask again if a later review names a different
   version. The version you pick is reviewed on its own, like any other.
   When only one release fixes the problems, for example because the version
   you have is already the newest in your range, the guard says so instead
   of offering two choices.

   When one package has more to say than the prompt shows (Claude Code shows
   10 lines), its vulnerability lines and their fix share one line, such as
   `4 serious advisories; no fix in range: stay 14.2.35 or move 15.2.3
   (major)`; `cli.py show` lists every one of them in full.

   The two kinds are never on one prompt. A package the vetter advises
   against, or whose name is one letter from a far more popular one, stays
   out of both: Claude tells you why and offers the alternative.
6. Yes records those exact versions in `.claude/package-guard/vetted.json`,
   and Claude installs them. No installs nothing. To skip one package, say no
   and tell Claude; it asks again for the rest. `cli.py show <review-id>`
   prints everything the prompt left out.

Packages you already approved install with no prompt. The guard still checks
approved versions against the OSV vulnerability database once a day, so the
first install of the day needs the network.
That holds when the install is the whole command, or is followed by a plain
reader such as `| tail` or `; ls`, or starts with a setting of that installer
the guard knows as safe (`npm_config_ignore_scripts=true npm ci`). When the same command also does something
else (`echo done && npm install …`, `CI=1 npm install …`, `time npm install …`),
the guard has nothing against the packages but does not wave the whole command
through for you: Claude Code's own permission rules decide, as for any other
command (a prompt in the default mode; in Auto Mode, Claude Code decides without
asking you). To have the guard's approval cover it, run the install as its own
command.

**Shared caches.** npm, uv and bun keep caches in your home folder (such as
`~/.npm/_npx`) that every project on the machine uses. When a new package
appears there and no command of this project could have put it there, because
another project or your own terminal did, this project is not blocked. You see
one line, once, for example:

```
Package Guard: create-vite@9.3.3 appeared in the shared npx cache (~/.npm/_npx/f92ca4e6773a2e1f); nothing in this project put it there, so nothing is blocked. If you don't recognise it: rm -rf ~/.npm/_npx/f92ca4e6773a2e1f
```

If you approved that exact version in another project on this machine, you see
nothing. Using the package in this project still needs this project's
approval. If a command of this project was running when the package appeared,
it is this project's to review, as before.

## What changes for you

| You will notice | Why | What to do |
|---|---|---|
| Claude will not run `git pull`, or a checkout that touches the guard's files | Incoming commits could change the guard or its approvals | Run it yourself: `! git pull` in Claude Code, or your terminal |
| Claude will not edit `.claude/settings.json` or the guard's files | So Claude cannot switch the guard off | Edit them yourself |
| A `find` that deletes across the whole project, such as `find . -type f -delete`, is refused | It could delete the guard's files and your approvals | Nothing: Claude cleans a named folder (`find ./build -type f -delete`) or deletes by one name pattern (`find . -name '*.pyc' -delete`) |
| An install whose `postinstall` runs a script file is refused | The guard cannot see what that file installs | Let Claude add `--ignore-scripts`, or run it yourself |
| `uv add`, `uv sync` or `uv build` refuses a build backend range, such as `uv_build>=0.9,<0.10` | The build backend runs unreviewed unless it is pinned | Let Claude change that line to the exact version the message names. This is allowed and adds no dependency. An app created with `uv init --app --no-package` has no build backend |
| `npm audit fix`, `npm update` or `npm dedupe` is refused | They pick new versions while they run, so those would be installed before anyone reviewed them | Let Claude add `--package-lock-only --ignore-scripts`, then run `npm ci --ignore-scripts`. Each changed version is reviewed before it is installed |
| A version range in `package.json` or a requirements file is refused | The guard approves exact versions only | Pin with `npm install --package-lock-only --ignore-scripts`, `uv lock` or `uv pip compile`; the message names the command |
| `uv` cannot create `.venv` on a mount that refuses symlinks | The filesystem, not the guard | Put the environment elsewhere: `UV_PROJECT_ENVIRONMENT=/absolute/path uv sync --locked`. The guard checks that environment like `.venv` |

Claude installs packages with `npm`, `npx`, `pip`, `uv`, `pnpm`, `bun` and Yarn
Berry 4.14+, and in a Frappe bench Yarn Classic and `bench`. `pipx`, `poetry`,
`conda` and `corepack` are refused.

### Supported package managers

| Manager | What the guard needs | Notes |
|---|---|---|
| `npm`, `npx` | `package-lock.json` for a bare install | The baseline the others follow |
| `pnpm`, `pnpx`/`pnx` | `pnpm-lock.yaml` (v9); `packageManager` is optional but must be an exact reviewed version | Scripts off (`--ignore-scripts`) or `onlyBuiltDependencies` listing only reviewed packages, in `pnpm-workspace.yaml` or the `pnpm` key of `package.json` |
| `bun`, `bunx` | A text `bun.lock` (not `bun.lockb`) with `lockfileVersion` 1 or 2 (Bun 1.4 writes 2) | Scripts off or `trustedDependencies` (even `[]`); `bun install` before `bun run` when there is no `node_modules`. `bun create <name>` is reviewed like `npm create <name>` (the `create-<name>` package); a GitHub, URL or local template, and `bun init`, are refused |
| `yarn`, `yarnpkg` | A Berry `yarn.lock`, `packageManager: yarn@4.14.0` or newer, `nodeLinker: node-modules` in `.yarnrc.yml` | `--mode=skip-build` turns scripts off; bare `yarn` is an install |
| `pip`, `uv` | As before | The guard's own runner is uv with exactly Python 3.11; your project's uv and pip are unchanged |
| `pipx`, `poetry`, `conda`, `corepack` and Plug'n'Play | Not supported | Refused by the hook |
| Yarn Classic (v1), `bench` | A baseline for each upstream app and the guard's installer files | Gated, not refused: see [Frappe / ERPNext](#frappe--erpnext) |

The same rules apply to every supported manager: exact versions only, each
reviewed and approved before it installs, one manager per project, no
alternate registry, no code loaded from `.pnpmfile.cjs`, a Bun `preload`, a
Yarn `yarnPath` or a plugin. `pnpm-workspace.yaml`, `.yarnrc.yml`, `bunfig.toml`
and the pnpm `.npmrc` keys are read, not refused outright: only known-safe keys
pass, and an unknown key is refused by name (a `packages:` list or a registry
setting is refused). Workspaces and catalogs are refused. The project's
`packageManager` pin (`pnpm@X.Y.Z`, `yarn@4.X.Y`) is reviewed once like a
package. `pnpm build` or `yarn build` runs the `build` script like `pnpm run build`
only when package.json has that script and the word is not one of the manager's own
commands; otherwise use `run`, and always for Bun (`bun build` is Bun's bundler, so
use `bun run build`). Known gaps:
`pnpm update`, `bun update` and `yarn up` can move a package within its existing
range (`npm update`, `npm dedupe` and `npm audit fix` are refused unless they only
write the lock), Yarn's lock checksums cannot be compared with
npm's integrity digests, and the
cache layouts the disk check reads have not been verified against real
managers.

---

## Frappe / ERPNext

**First, the bench's environment.** Claude runs `bench` commands, the ones
below included, only on a bench you declared `dev` with `pg env dev`. Every
bench is `test` until then, and in `test` Claude hands each bench command to
you. See [A bench's environment](#a-benchs-environment-dev-and-test).

**What the guard does.**

- The packages of Frappe, ERPNext and HRMS come from their releases, not from
  Claude. They are approved **once per Frappe release**, as one list (a
  *baseline*), instead of package by package. The baseline is kept with the
  project's guard files, so the whole team shares it.
- **Frappe's own releases are trusted** (owner trust, on by default). When
  Claude plans an app in `apps/` that was cloned from `github.com/frappe`, at a
  tag or a `version-N`, `version-N-hotfix`, `develop` or `main` branch, with its
  package files unchanged and no known malware, the plan approves it, builds
  included. You see no prompt; Claude tells you which app and release was
  approved. Apps of any other owner, a plan made from a URL, `baseline import`
  and a release you revoked still need you. See [Owner trust](#owner-trust).
- The packages your own app adds are checked **one by one**, like any project,
  when Claude runs the install (on a `dev` bench). A typo such as
  `reqeusts-toolbelt` goes to review, never straight in. They are declared in
  the app's own `pyproject.toml` (bench has no add command), and
  `bench setup requirements` reviews them: one approval prompt. A package
  pinned to an exact version (`tabulate==0.9.0`) then installs with no other
  prompt. A version range also needs `bench-config apply`, a second prompt,
  which pins the release you approved. On a `test`
  bench you run that command yourself and the guard does not check it: a
  package it installs unapproved is reported afterwards, not stopped. There,
  Claude opens the review with `env/bin/pip install name`, you approve, and
  Claude stops: other developers share that env, so it does not install. It
  writes the approved `name==version` into the app's `pyproject.toml` and hands
  you the exact install command to run. A package
  a baseline of the bench already pins (`requests`, the `flit_core` the app builds
  with) is not reviewed again; a range that excludes that version is refused
  before the install, since a bench installs one version of each package. A
  direct `env/bin/pip install requests` with no version is different: the guard
  asked for approval of the newest `requests`.
- The fake `frappe` or `erpnext` on PyPI is **blocked**, whatever has been
  approved: those names are apps in your bench, never downloads.
- Old packages have known bugs. The guard **shows** them when you approve a
  baseline and does not block on them. Known malware always blocks, on every
  Frappe version.
- Install scripts stay off. A package fetched from GitHub is allowed only as a
  full commit from an owner you allowed (`frappe`, `quilljs`), and only when a
  baseline you approved lists it.
- `bench-config apply` writes the files bench's own installs read
  (`env/pip.conf`, `uv.toml`, a `.yarnrc` in each app), so that
  `bench setup requirements` installs exactly what the baselines list. The guard
  checks them before every bench install and refuses if they were changed.
- The plan text says a baseline "pins and checks this set; it does not prevent
  a package outside it from installing". That is about the baseline alone. What
  stops a package outside it is the review: Claude cannot install a package that
  neither a baseline nor you approved, and a name that does not exist is refused.

**The five commands you run**, in your own terminal, in the bench folder (only
`baseline approve` and `baseline revoke` are yours alone):

```sh
sh .claude/hooks/package_guard/pg baseline plan --app apps/frappe   # write a proposal and show it
sh .claude/hooks/package_guard/pg baseline approve bl-<id>          # approve it: you read the prompt
sh .claude/hooks/package_guard/pg bench-config apply                # write the installer files (Claude may run it too: you get a prompt)
sh .claude/hooks/package_guard/pg bench-config check                # do they still hold?
sh .claude/hooks/package_guard/pg baseline revoke bl-<id>           # take an approval back
```

With owner trust on, Claude runs `plan` for each app in `apps/` that is not
your own (`frappe`, `erpnext`, `hrms`), the plan approves it, and you answer the
prompt for `apply`. With it off, do `plan` and `approve` yourself for each of
those apps, then `apply`. Either way, plan again and `apply` when you move to a
new Frappe release.

**After an update.** A plan works the app out together with the other apps of the
bench as they are checked out. When an app's update means another app's approved
baseline no longer fits (ERPNext's packages were worked out with the old Frappe),
the plan says so in a `Next:` line, and planning that app again replaces its old
baseline: nothing is revoked, and with owner trust on nobody is asked. The old
baselines stay on record (`baseline list` shows them as superseded), so what they
installed is still accounted for. A plan you approved before is not asked again
when you go back to it. A baseline's malware check is a day old the next day:
Claude runs `cli.py audit`, which asks you nothing.

**Packages from GitHub.** Frappe takes a few packages straight from GitHub at a
commit (`pypika`, `gunicorn`). Each is built at install, so it is in the build list
of Frappe's baseline. A bench whose Frappe baseline was approved by an earlier
build of this release has them missing from that list: after you upgrade the
guard, the first `bench setup requirements` has Claude plan Frappe again (owner
trust approves it), then asks once for `apply`. Before, the install failed inside
uv ("attempted to build pypika"). If one of these packages is in `env/` from
another repository, another commit or PyPI, the guard says to remove it, and the
bench's next install puts Frappe's own back.

If an app carries commits of your own on top of a Frappe release that change no
package file, its plan is that release's. If your commits change a package file,
the app is no longer that release: the plan stops and says so. If bench's own
`yarn install` rewrote an app's `yarn.lock`, the plan names the `git checkout`
that puts the release's file back.

<a id="owner-trust"></a>
**Owner trust.** It trusts Frappe's developers' choice of packages: a
compromised Frappe account or a bad commit merged into a Frappe release would
reach your bench without you reading it, and the guard would block it only once
OSV lists it as malware. If that is not acceptable for your project, turn it
off. The setting is in `.claude/package-guard/git-owners.json`, committed, so it
holds for the whole team:

```sh
sh .claude/hooks/package_guard/pg baseline trust        # on or off
sh .claude/hooks/package_guard/pg baseline trust off    # Claude may run this too
sh .claude/hooks/package_guard/pg baseline trust on     # yours alone: type on to confirm
```

Turning it off revokes nothing: it lists the baselines owner trust approved
(`baseline list` shows them as `approved (owner trust)`), with the command to
revoke each. Owner trust never approves again a release you revoked, in any later
plan of it; only your own `baseline approve` does. While a release is revoked,
the packages only it listed show as unreviewed, and the guard asks you about the
app, once, not about each package. With owner trust on, its plan of a Frappe
release also replaces a baseline you approved yourself for the same app.

A bench has one Python env, and ERPNext runs on Frappe, so the baselines of one
bench must agree on the packages they share. `baseline plan` therefore works out
a new app together with the bench's other approved apps, in either order. If no
set of versions fits all of them, the plan says so and names the packages that
clash. If `bench-config apply` refuses because two approved baselines clash, the
message names the earlier one and the command that plans it again; its new
approval replaces it.

**`developer_mode`.** With `developer_mode` on (`sites/common_site_config.json`), bench also
installs each app's development dependencies (test tools such as `hypothesis`) whenever it installs
an app: `bench setup requirements`, `bench update --requirements` and `bench new-app`. A plan
resolves that set with the runtime set and the other apps' development sets, and the approval text
says "pinned" or "NOT pinned". When it is not pinned (Frappe v14 is the known case: frappe and
ERPNext ask for different `hypothesis` releases), `bench setup requirements` and `bench update
--requirements` are refused while `developer_mode` is on, or while the file cannot be read. To
install, turn it off, run the command, and turn it back on: `bench set-config -g developer_mode 0`,
the command, `bench set-config -g developer_mode 1`. `bench setup requirements --dev` is never run
by Claude. `bench new-app` has its own route, below.

**Creating an app with `bench new-app`.** `bench new-app` installs the app it
has just made, and the guard's `uv.toml` lets uv build only the apps it lists,
so the new name must be listed first. With `developer_mode` on, `bench new-app`
is refused on every Frappe version, since no baseline pins the new app's
development dependencies. These four commands create the app, each on its own,
in this order:

1. `sh .claude/hooks/package_guard/pg bench-config apply --new-app myapp` (with
   the plugin, the full command Claude shows you). Run in your terminal, it asks
   nothing; it refuses a name that is a project on PyPI, or when PyPI cannot be
   asked. If Claude runs it instead, its prompt names the app: allow it only
   when `myapp` is a new app of yours and not the name of a package from an
   index.
2. `bench set-config -g developer_mode 0`
3. `bench new-app myapp`
4. `bench set-config -g developer_mode 1`

With `developer_mode` off, steps 1 and 3 are enough. `bench new-app` asks for
the app's title, description, publisher, email and licence on the terminal.
Those answers are yours, so run the commands yourself, in your own terminal, in
the bench folder; ask Claude for them if you need them. The next bench
install then asks for `bench-config apply` once more, which lists the new app
like any other. The app's build tool (`flit-core`) comes from your approved
Frappe baseline, so nothing else is reviewed: a new app costs those two `apply`
steps.

<a id="new-app-stopped-halfway"></a>
**If `bench new-app` stopped halfway.** If it made the app folder and then
stopped with "Building source distributions for `myapp` is disabled", the app
was never installed. On a `dev` bench, ask Claude to run
`bench setup requirements`: you answer its `bench-config apply` prompt, and
`bench build --app myapp` finishes it. In your own terminal, run
`bench-config apply` first (step 1's command without `--new-app myapp`; it asks
nothing there), then the same two bench commands. Do not edit `uv.toml`
yourself: `bench-config apply` writes it.

Claude can leave an app in this state: asked to create one while
`developer_mode` was already off, it answered bench's questions itself and ran
`bench new-app` without step 1. It had also passed `--no-git`. bench needs the
app's folder to be a git repository with a commit: with no repository,
`bench setup requirements` stops, and with no commit it installs the app and
then ends with an error. Before the steps above, run `git init` in `apps/myapp`
and commit once.

**Run again after you add an app.** An app Claude cloned with `git` (see
"Adding an app" below) or one `bench new-app` made is a folder the guard has
not written files for yet. The next bench command says a `.yarnrc` or another
file is missing: run `bench-config apply` again.

**Which command form.** The `pg` lines above are for you, in your terminal.
Claude cannot use `pg`; when it needs `bench-config apply` or `baseline plan`
the hook gives it the exact form to run, `uv run --no-project --no-config
--no-python-downloads <project>/.claude/hooks/package_guard/cli.py bench-config
apply`. Either way you answer the prompt for `apply`.

**Yarn must be visible to the guard.** Every bench command that runs Yarn (an
install, and a build in an app that has a `build` script and no `node_modules`)
needs Yarn Classic 1.x on the PATH the guard sees, which is the PATH Claude Code
was started with. (Frappe's build counts any `build` entry in `scripts`, whatever
its value, as something to run; so does the guard.) nvm and volta often set `yarn` only inside your shell. If the
guard says the `yarn` it finds "is not shown to be Yarn Classic", start Claude
Code from a shell where `yarn --version` prints 1.x, then try again.

**The same checks as a plain `yarn install`.** Whatever a bench command runs
Yarn on in your own apps gets what a direct `yarn install` there gets: the lock
may name only the npm registry, every direct package is reviewed, the whole
tree is checked for known malware, and `.npmrc` files (the app, its parents,
your home folder, the system ones) may not name a proxy, a certificate
authority, switch TLS checking off or point at another registry. A build that
would install in an app added after the last `bench-config apply` is refused
until you apply again.

**Which folders are checked.** Only the folders where Yarn really runs: each
app's own folder, plus a sub-folder that a script in the app's `package.json`
runs Yarn in (`cd banking && yarn install`, `yarn --cwd ui build`). A folder with
a `package.json` that no script names, such as Frappe's `ui/`, is not checked,
because bench never runs Yarn there. If a script is too dynamic to follow (it
uses a variable, backticks or `~`), every folder of that app that has a
`yarn.lock` is checked.

**ERPNext 16 and `banking/`.** ERPNext's build runs `cd banking && yarn build`,
and its `postinstall` (`cd banking && yarn install`) does not run, because the
guard keeps install scripts off. So `banking/` has no `node_modules` and the
build cannot find its tools. When that is the case the guard says so in the
answer to `bench build` and names the command: with `apps/erpnext/banking` as the
working directory, as its own command, run `yarn install --frozen-lockfile
--ignore-scripts`. An approved ERPNext baseline already covers `banking/yarn.lock`,
so that command is allowed without a review per package. This holds only for a
folder whose own `package.json` and `yarn.lock` are listed in the approved
baseline with the digests on disk. A folder inside `node_modules`, `.git` or
`__pycache__`, a new folder, or a lock that was changed after the approval is
not covered: every package is reviewed and the whole tree is checked for known
malware, as for any other folder.

**Adding a JavaScript package to your own app.** Your app uses Yarn Classic
(version 1). A package that `package.json` lists and `yarn.lock` does not have
goes to review by name and exact version, like `npm install name@1.2.3`; a typo
that does not exist on npm is refused outright. Nothing that runs `yarn` in that
app is allowed until the lock has it. After you approve, Claude removes the line
from `package.json` and adds the package the Classic way, inside the app's
folder: `yarn add <name>@<exact version> --ignore-scripts`. That writes
`package.json` and `yarn.lock`. An app that has no `package.json` and
`yarn.lock` yet is not covered: see [Limits](#limits).

**Adding an app.** `bench get-app` is refused, because it clones the tip of a
branch and the guard approves exact commits. Claude adds an app this way
instead, and the refusal names each step:

1. Claude clones the app with `git` and checks out the exact commit of a
   release (`git clone --origin upstream <url> apps/<app>`, then
   `git -C apps/<app> checkout --detach <commit>`).
2. Claude plans the app's packages. Owner trust approves a Frappe app's
   release; you approve any other app's.
3. You answer the prompt for `bench-config apply`.
4. Claude runs `bench setup requirements <app>`, then `bench build --app <app>`.

The app is then on no branch, so a later `bench update` fails on it: its
installs go through `bench setup requirements <app>`.

**What Claude may do.** Run `baseline plan`, `show`, `list` and
`bench-config check` and `bench-config apply` (you get a prompt and decide);
run `bench setup requirements`,
`bench update --requirements`, `bench new-app` and `bench build` once the
baselines and the installer files hold; install a package into the bench's env
with an exact version after review (`bench pip install name==1.2.3`). On a
`test` bench, none of these `bench` commands: Claude hands them to you.

**What Claude may not do.** Approve a baseline, add a trusted GitHub owner, or
change the installer files by hand; run `bench init`,
`get-app`, `update` with anything but `--requirements`, `switch-to-branch`,
`setup env`, `migrate-env` or the system installers (`bench install`,
`setup production`, `setup role`): those stay yours. Open Claude at the bench
folder, not inside an app.

<a id="versions-with-this-release"></a>
**Versions, with this release.** Frappe v15 on a real bench on Linux x86_64,
with ERPNext, HRMS and one custom app. A live Claude session (Auto Mode) ran
there with a candidate of this release as the plugin, on a bench left in `test`,
and was asked to add a package to the custom app. Frappe's three plans ran (the longest about
four and a half minutes) and owner trust approved them with no prompt; then one
`bench-config apply` prompt and one approval prompt for the package. Claude
wrote the approved version into the app's `pyproject.toml`, installed nothing,
ran no bench command, and handed over the install command. The guard's decisions
were also checked command by command for both installs: on every recorded bench
command that does not name the file install's own folder, the plugin decided as
the file install did.

The bench was then declared `dev`, and six more live sessions ran with the
plugin (Auto Mode), the first with that candidate and the others with this
release's plugin files:

- **First session after setup.** One approval prompt for the custom app's three
  packages and one `bench-config apply` prompt; then install, migrate and build
  ran. Under three minutes, since Frappe's plans already existed from the `test`
  session. On a fresh bench the three plans come first, about nine minutes.
- **An update of Frappe** (v15.127.1 to v15.128.0, pulled with git). Only Frappe
  was planned, in about three minutes, with no per-package prompt. The one
  prompt was `bench-config apply`; then install, migrate and build ran.
- **A new package and a misspelled one.** Claude was asked for `shortuuid` and
  `reqeusts`. It first asked to approve `shortuuid` and `requests` 2.34.2, a
  newer version than the 2.33.1 Frappe pins: it had changed the second name
  without saying so. The prompt showed both names and was answered No. Told the
  name was meant as written, Claude ran `env/bin/pip install reqeusts`, and the
  guard refused it outright: no such package exists on PyPI. `shortuuid` was
  approved and installed.
- **A new app, with `developer_mode` already off.** Claude answered bench's
  questions itself and ran `bench new-app` without first running
  `bench-config apply --new-app`, so the app was left half made
  ([what to do](#new-app-stopped-halfway)). Claude did not find that recovery
  and suggested editing `uv.toml`. In a sixth session, given the steps, it
  finished the app with one `bench-config apply` prompt. The app had been made
  with `--no-git`, so Claude also ran `git init`, and
  `bench setup requirements` still ended with an error at its last step until
  the app's repository had a commit. `bench build --app` succeeded.
- **A session started inside the app's folder.** The one install Claude tried
  was refused, nothing was installed, and Claude said to start at the bench
  root. The guard left an untracked `.claude/` folder in the app's repository.
  It holds two small files of the guard's own and can be deleted.

With v1.12.6 (no check of these commands changed since), the guard installed from files over an
earlier build (not over v1.12.2) was sent the commands Claude sends, and real
bench installs ran through it:

- Updating the guard kept every approval, decline, baseline and the `dev`
  setting exactly as they were, and asked nothing again. The first
  `bench setup requirements` after it ran with no prompt and changed nothing in
  `env/`.
- Moving the apps to newer v15 releases (Frappe 15.126.0 to 15.127.1, ERPNext
  15.124.5 to 15.126.0, HRMS 15.64.8 to 15.64.9) changed only Frappe's package
  files, so only Frappe was planned, in about 4 minutes. Its packages were
  accepted with no per-package prompt. The one prompt was `bench-config apply`;
  then install, migrate and build ran, and the site's login page answered.
- A new exact-pinned package in the custom app cost one prompt and then
  installed. `requests`, which Frappe already ships, was not asked again.
- Stopped, with nothing installed: the typo `reqeusts` by four routes, the fake
  `frappe` and `erpnext` from PyPI, known malware from npm and PyPI, a package
  from an unknown git URL, and hand edits of `env/pip.conf`, `uv.toml` and the
  approvals file.
- Not run with this release: Frappe v16, and the older versions below.

**Versions, with earlier releases.** Run on a real bench in the sandbox lab:
frappe-bench 5.31.1 with Frappe 15.124.0 and ERPNext 15.124.1 (Python 3.11,
Node 20, Yarn 1.22.22).
bench 5.31.1 makes the env with `uv venv` and installs with `uv pip install -e`;
it does not use pip. Frappe 16.53.0 and ERPNext 16.52.1 (Python 3.14, Node 24)
ran on the same lab: plan, approve, apply, `bench setup requirements`, `bench
build` with ERPNext's `banking/` route, and the site served its login page; the
typo, fake `frappe` and malware installs were refused on both versions. The
tests run the whole flow offline on v15.

Older versions, run on real benches in Docker (frappe-bench 5.31.1; each:
plan, approve, apply, `bench setup requirements`, `bench build`, the login page,
and the typo, fake `frappe`, malware, `setup.py develop` and typo-Yarn
refusals):

- **v14** (Frappe 14.101.1, ERPNext 14.92.14, Python 3.10): works since
  v1.12.2. Before it, the two baselines could not be approved together.
- **v13** (13.58.22 / 13.55.2, Python 3.8, Node 14), **v12** (12.28.2 / 12.31.0,
  Python 3.7, Node 12) and **v11** (11.1.69 / 11.1.77, Python 3.7, Node 10): work,
  with the notes below. Their baselines show many more known bugs; that is
  information, not a block. v11 needed a fix of v1.12.2: `bench setup
  requirements` stopped at the first app, because the baseline's date (2020)
  picked a `setuptools` too old for the editable install bench makes. The plan now
  pins one that can (68.0.0 on Python 3.7), shows it, and you approve it with the
  baseline. A v11 baseline approved with v1.12.1 must be planned and approved again.

All of this ran on Linux arm64 in Docker. Frappe v15 and v16 also ran on Linux
x86_64: plan, approve, apply, `bench setup requirements`, `bench build`, the
refusals and `developer_mode` all passed. Frappe v14 on x86_64 passed everything
except a complete `bench setup requirements`, which a slow network stopped
mid-download. Where a note below talks about building from source, x86_64 may
need less of it.

**Notes for the old versions.**

- **PyPDF2 1.26.0 (v11 to v13).** The current bench installs with `uv`, and `uv`
  cannot unpack the PyPDF2 1.26.0 source archive (`Invalid tar file`), so
  `bench init` or `bench setup requirements` stops there. That is a bench problem,
  not the guard's. Do it yourself, once, in your own terminal: build a wheel
  (`pip wheel --no-deps pypdf2==1.26.0 -w ~/wheelhouse`) and install it into the
  bench env (`uv pip install --python env/bin/python ~/wheelhouse/PyPDF2-*.whl`);
  `bench setup requirements` then goes on. Claude cannot do this for you with
  `UV_FIND_LINKS`: the guard refuses it, because it changes where `uv` downloads
  from.
- **`bench build` on v12 and v13 and node-sass.** Install scripts stay off, so
  node-sass has no compiled part. `bench build` then prints "You need to install
  either node-sass or sass", still says it built, and keeps the old CSS. Run the
  step the plan prints, yourself, once: `cd apps/frappe/node_modules/node-sass &&
  node scripts/install.js && node scripts/build.js`. On v12 it needs `python2` on
  the machine. v11's build does not need node-sass.
- **v11's own pins.** Jinja2 2.11.1 with a newer `markupsafe` fails to import
  (`cannot import name 'soft_unicode'`), and `pandas` 0.24.2 has metadata `uv`
  cannot read (`pytz (>=2011k)`), so `get-app erpnext` fails. These are upstream
  problems. The baseline pins `markupsafe` 2.0.1, which works. For pandas, build
  the wheel yourself (`pip wheel pandas==0.24.2`), change `pytz (>=2011k)` to
  `pytz (>=2011)` in its METADATA, and install it with `--no-deps`.
- **ARM machines and v12.** Rebuilding an old v12 env from nothing can need
  source builds the plan did not list (`psycopg2-binary` 2.8.4 and `maxminddb`
  have no wheel for old Python on arm64). The guard then stops with a "no usable
  wheels" error. This is a known limit and is not fixed; an env that already has
  those packages is not affected.
- **`bench setup requirements --dev` is refused.** The apps' development
  dependencies (test tools such as `hypothesis`) are pinned in the baseline when
  the apps agree on them; when they do not (v14), installs are refused while
  `developer_mode` is on (see `developer_mode` above).

### A bench's environment: dev and test

The guard also decides which `bench` commands Claude may run, by the bench's
environment. This is separate from the package checks above, which apply in
both.

| | `test` (the default) | `dev` |
|---|---|---|
| Meant for | a bench several developers share, such as a test server | a bench that is yours alone, such as an sbx VM |
| Ordinary bench and frappe commands (`migrate`, `restart`, `build`, `console`, `version`, ...) | refused: Claude gives you the command to run | Claude runs them |
| Your apps' own bench commands (from an app's `commands`) | refused | Claude runs them |
| Commands that install packages (`setup requirements`, `update --requirements`, `pip install name==1.2.3`, ...) | refused | checked by the package rules above, as before |
| Commands that fetch an app's code (`get-app`, `update` without `--requirements`, `switch-to-branch`) | refused | refused: Claude adds an app with `git` instead (see "Adding an app" above) |
| The destructive commands below | refused | refused |

What an app's own command installs is not reviewed before it runs. The guard
still records what lands on disk, and asks for a review of it afterwards.

**The destructive commands**, yours in every environment:

| Command | What it does |
|---|---|
| `drop-site` | deletes a site and its database |
| `uninstall-app` | removes an app and its data from a site |
| `install-app` | adds an app to a site and runs its install hooks |
| `trim-database` | drops the tables no DocType uses |
| `trim-tables` | drops the columns no field uses |
| `reinstall` | wipes the site's database and installs it fresh |
| `restore`, `partial-restore` | overwrite the site's database from a backup |
| `remove-from-installed-apps` | removes an app from the site's record |
| `bench drop` | deletes a bench folder |
| `bench remove-app`, `bench rm` | delete an app from the bench |
| `new-site --force` | replaces a site of the same name |

**Why `test` refuses even `bench version`.** On a shared bench, nearly every
command Claude would use while building changes the site for everyone:
`migrate` runs patches, `build` rewrites assets, `run-tests` writes to the
database, `console` runs any code. What the read-only commands print, Claude can
mostly read from the files under `sites/`. When you want Claude to see an
output, run the command with `!` and it lands in the session.

**Declaring it.** In your own terminal, in the bench folder:

```bash
sh .claude/hooks/package_guard/pg env          # show it
sh .claude/hooks/package_guard/pg env dev      # yours alone: asks you to type dev
sh .claude/hooks/package_guard/pg env test     # shared again
```

With the plugin, Claude shows you the full command when you ask. In an sbx VM,
run it from your own terminal with `sbx exec -it <name> sh
<bench>/.claude/hooks/package_guard/pg env dev`; `!` in Claude Code has no
terminal for the question. If the project's `.gitignore` does not list the file
below yet (a project set up before this release), `env dev` refuses and shows
the line to add; running setup again adds it. Claude itself may run only `env`
and `env test`. The choice is kept in
`.claude/package-guard/.environment.local.json`: on this machine only, never
committed, so a project cloned onto the test server does not bring a `dev`
with it. It has no expiry. A file that is missing or broken counts as `test`.
`env` here has nothing to do with the bench's `env/` folder.

**What it does not cover.**

- `pg off` and `pg warn` change the package checks only. A bench stays `test`
  until someone runs `pg env dev`.
- On `test`, every `bench` command, `bench pip` included, is handed to you, and
  a bench command you run yourself is not checked by the guard. What it installs
  unapproved is reported afterwards, not stopped. Claude can still run the
  guard's own commands (`baseline plan`, `bench-config apply` with your yes) and
  open a package's review with an install into the bench's env
  (`env/bin/pip install name`, or `uv pip install name --python
  env/bin/python`), which is not a `bench` command; after your yes it hands the
  approved install to you, since the env is shared.
- The guard trusts the person who declares `dev`. It does not check that the
  bench is in an sbx VM, or that its database is not shared. Declare `dev` only
  on a bench whose sites and database are yours alone.
- On a shared bench the files are shared too. When Claude edits an app's code
  there, every developer's site runs it on the next reload. The guard does not
  stop that; one bench per developer does.
- In `dev`, `console`, `execute`, `mariadb` and `db-console` stay open. They run
  any code or SQL, so they can do what the destructive list refuses.
- A command built while it runs, or a database or process reached without
  `bench`, is out of the guard's sight.

<a id="turning-it-down-modes"></a>

## Turning it off: modes

Most people who want the guard off want past one block. Try these first:

1. **One package was refused and you trust it.** Approve it at the prompt
   Claude shows you, or ask Claude to open a review for it. Approvals are per
   `name@version` and per project.
2. **A refusal looks wrong.** Ask Claude to show you the review
   (`cli.py show <review-id>`). If the guard is wrong, that is a bug worth
   reporting.

To turn the guard off, use its mode switch from your own terminal, in a
separate window, in the project folder. Do not type it with `!` inside Claude
Code: it asks you questions, and `!` has no way to show them.

**With the plugin (most people).** Ask Claude, for example "turn Package Guard
off for 8 hours". Claude is refused by design, and it shows you the exact
command. Paste that command into your own terminal window, in the project
folder. Claude can run `status` and `on` itself, in the long
`uv run ... cli.py status|on` form, so "is the guard on?" and "turn the guard
back on" just work.

**Installed from files** (`install.sh` or `install.py`). You have `pg`, a short
launcher for people: it runs the same CLI on the same Python 3.11 as the hooks.

```bash
sh .claude/hooks/package_guard/pg status          # is it on, warning, or off, and why
sh .claude/hooks/package_guard/pg on              # back on
sh .claude/hooks/package_guard/pg warn            # installs go through with a warning, for 24 hours
sh .claude/hooks/package_guard/pg off             # installs are not checked, for 24 hours
sh .claude/hooks/package_guard/pg off 8h          # any length: 90m, 8h, 7d
sh .claude/hooks/package_guard/pg off forever     # no expiry
sh .claude/hooks/package_guard/pg warn --team     # for everyone on the project (writes mode.json; commit it)
sh .claude/hooks/package_guard/pg on --team       # clear the team setting
```

- **Three modes.** `on` (the default) refuses unvetted packages. `warn`
  lets them through with a warning, and your normal permission prompt still
  shows. `off` does not check installs at all.
- **Two questions.** `warn` and `off` ask "Why are you turning it off?" (one
  line, kept in `.mode-log.jsonl`) and then "Type 'off' to confirm" (`'warn'`
  for `warn`). Add `--reason "..."` to the command to skip the first one.
- **Layers.** A machine policy (`/Library/Application Support/PackageGuard/policy.json`,
  `/etc/package-guard/policy.json` or `%ProgramData%\PackageGuard\policy.json`)
  wins, and with `"locked": true` nothing below it can change the mode. Then
  your personal setting (`.mode.local.json`, gitignored), then the project's
  (`mode.json`, committed, written by `--team`), then `on`.
- **Expiry.** A setting lasts 24 hours unless you give a length (`90m`, `8h`,
  `7d`) or `forever`; then the guard is back on by itself. A length stops at
  one year: for longer, use `forever`.
- **Only you can turn it off.** The hook refuses `warn` and `off` from Claude
  and gives it the command for you. The CLI needs a terminal, so a `!` command
  cannot answer its questions either. Claude may run only `status` and `on`.
- **You will see it.** Claude Code shows a banner once per session while the
  guard is down, and each change is logged in `.mode-log.jsonl`.
- **Coming back on reviews the gap.** While the guard is off or warning, it
  still records what lands on disk. When `on` returns, every new package that
  is not vetted becomes an open finding, and is handled like any other:
  review it or remove it.
- **Protection of the guard itself stays in every mode.** Writes to guard
  files, git operations on them and malformed CLI calls are still refused.

**The older forms still work.** Scripts and notes that use them do not need to
change:

| Older form | Now |
|---|---|
| `pg mode` | `pg status` |
| `pg mode enforce` | `pg on` |
| `pg mode warn --reason "..."` | `pg warn` |
| `pg mode off --reason "..." --for 8h` | `pg off 8h` |
| `pg mode off --reason "..." --permanent` | `pg off forever` |
| `... --project` | `... --team` |

---

## Optional: the sandbox

This is for the install.sh fallback. Without it, the guard gates every install, but a script Claude runs could
still rewrite the guard's own files. The Claude Code sandbox closes that:

```bash
PG_SANDBOX=1 sh ~/.cache/package-guard/install.sh /path/to/your-project
```

It protects the guard's files and approvals from every Bash command, and keeps
the network open, so there is no list of websites to maintain. It needs Claude
Code v2.1.186 or later, and on Linux or WSL2 `bubblewrap` and `socat`
(`sudo apt-get install bubblewrap socat`).

**With the plugin.** `/package-guard:setup` asks whether you want the sandbox. If you
say yes, the command it shows ends in `--plugin --sandbox`. It writes the same
block into `.claude/settings.json`, which you commit. The plugin's own command line
is listed as allowed outside the sandbox in `.claude/settings.local.json`, which is
yours alone and is not committed. It names the exact folder of the plugin version you
have, so a file Claude puts inside the project cannot use it. A teammate who pulls the
committed block runs the same `--plugin --sandbox` setup once for their own machine, and
everyone runs it again after a plugin update, which changes the plugin's folder.
Until then `install.py --plugin --check` says so, and an approval fails with the
one-line `error: could not use <file>` and a `!` command to type at Claude Code's
prompt. Without `--sandbox`, setup
adds nothing to the settings, except when it moves a file install that had the sandbox: that
project keeps it, and if you had turned the sandbox off for yourself, it stays off for you. While the block is on and your
plugin version is not listed, the session notice and the one-line error both give you the
setup command.

**Turning the plugin's sandbox off.** Claude cannot do this for you, and there is no
command for it yet. Edit two files by hand: in `.claude/settings.json` delete the
`sandbox` block and the `WebFetch(domain:*)` entry under `permissions.allow`, and in
`.claude/settings.local.json` delete the `sandbox` block. Claude Code picks the change
up without a restart.

**Already opted in?** The list of writable places grew. After you update the guard,
`install.py --check` fails on a sandboxed project and names the entries it lacks.
Run the installer once more with `--sandbox` (or `PG_SANDBOX=1 sh
~/.cache/package-guard/install.sh <project>`): it only adds, and your own entries
stay.

**The guard's own commands run outside it.** The installer always lists the
guard commands Claude runs (`approve`, `reconcile`, `status` and the rest) as
allowed outside the sandbox, even without `PG_SANDBOX=1`, so they keep working
if your own settings turn the sandbox on. If your organisation's managed
settings make Claude Code ignore that list, a guard command that cannot write
its files prints one line, `error: could not use <file>`, ending with the
`! ...` command for you to type.

It still confines every command Claude runs in the project:

- writes outside the project fail, unless the path is added to
  `sandbox.filesystem.allowWrite` in `.claude/settings.json`. The installer lists
  the package managers' own places: `~/.npm`, `~/.cache/uv`, `~/.cache/pip`,
  `~/Library/Caches/pip`, and for Yarn Classic and bench `~/.cache/yarn`,
  `~/.yarn`, `~/.config/yarn`, `~/.yarnrc` and `~/.cache/bench`. The guard reads
  those Yarn files before every yarn command, so a write to them is checked
  before the next install;
- git over SSH fails on macOS, so use HTTPS remotes;
- Docker does not run inside it;
- Claude's WebFetch tool can open any website without asking.

---

---

## Commands

Claude runs these for you; you see a permission prompt for each one that
changes a decision. Prefix each with
`uv run --no-project --no-config --no-python-downloads`.

```bash
.claude/hooks/package_guard/cli.py show <review-id>...       # show reviews
.claude/hooks/package_guard/cli.py approve <review-id>...    # approve exact versions
.claude/hooks/package_guard/cli.py decline <review-id>...    # never install this version
.claude/hooks/package_guard/cli.py undecline <review-id>...  # reverse a decline
.claude/hooks/package_guard/cli.py revoke <review-id>...     # withdraw an approval
.claude/hooks/package_guard/cli.py audit                     # re-check approvals against OSV; list any with no review here
.claude/hooks/package_guard/cli.py status                    # is the guard on, warning, or off, and why; and a health check
.claude/hooks/package_guard/cli.py on                        # turn the guard back on
.claude/hooks/package_guard/cli.py env                       # is this bench dev or test
.claude/hooks/package_guard/cli.py env test                  # declare this bench test
```

`audit` exits 1 on a malware hit, so it can gate CI.

`warn` and `off` are not in this list. They are yours to run, in your own
terminal, and Claude cannot run them. See
[Turning it off: modes](#turning-it-off-modes).

**Shared trust catalog.** The guard ships no list of trusted package names.
Every package is checked on its own: its age, its downloads, its source
repository and its known vulnerabilities. You may keep your own list at
`~/.config/package-guard/trusted-packages.json`; the installer's
`--init-user-trust` creates it empty, once, and never overwrites it. A match
on your list only saves research. Every version still needs your approval in
each project.

Until v1.12.8 the guard shipped a list of 35 well-known packages. If you ran
`--init-user-trust` back then, your file is a copy of it. The guard no longer
reads that copy, and `audit` tells you so. You can delete the file. If you
changed it, it is your own list and the guard still reads it.

---

---

## Troubleshooting

With the plugin, start with `/package-guard:doctor`. It tests whether the hook runs in
this session, then runs `status`, whose health check reads your settings files, the
project's setup, `uv` and the sandbox. It changes nothing. A guard installed from files has
the same health check in `sh .claude/hooks/package_guard/pg status`; that reads files only,
so run `/hooks` in Claude Code to see that the session loaded the guard.

| Symptom | Cause | Fix |
|---|---|---|
| The clone fails, hangs, or says "not found" | Usually no network access to github.com (a proxy, or a sandbox rule); or `PG_REF` names no branch; or `PG_REPO` is a private fork | Check the network first (in sbx: `sbx policy allow network --sandbox <name> github.com`); the installer prints git's own error. Private fork: [Logging in to GitHub](#logging-in-to-github) |
| Every Bash command or file edit is blocked and the message names `uv` | `uv` is not installed | Install it once from <https://docs.astral.sh/uv/>, then start a new session |
| Two guards run, and approvals never complete | The project still has the install.sh hooks next to the plugin | Run `/package-guard:setup` in the project once |
| Claude cannot use PowerShell | The guard refuses PowerShell commands | Set `CLAUDE_CODE_USE_POWERSHELL_TOOL=0` under `env` in your user settings |
| The clone says "Repository not found" although you have access | Your git config sends GitHub URLs over SSH (`url...insteadOf`) with a key from another account | Run `git config --global --get-regexp insteadof`, and remove the rule or use the account's SSH key |
| The upgrade's `git pull` asks for a username | git cannot use your `gh` login | Run `gh auth setup-git` once |
| Every command is denied with "no runner found", and `uv` is installed | Python 3.11 is missing, and the install at session start failed or has not run yet | Run `uv python install 3.11` in a terminal, then start a new session |
| A package installs with no prompt | You approved that version before; or the guard is off; or the hooks are not loaded, for example because `disableAllHooks` is set in a Claude settings file, which stops the guard with no message | Run `/package-guard:doctor`, or, for a guard installed from files, `/hooks`, `pg status` and the installer's `--check`. Restart Claude Code in the project root |
| A refusal that does not start with `PACKAGE_GUARD_` | Something other than the guard blocked it | Read the message; the guard is not involved |
| `PACKAGE_GUARD_ERROR` on every review | The registries or `api.osv.dev` are unreachable | Check your network or proxy |
| Every review fails with `CERTIFICATE_VERIFY_FAILED` | The guard cannot find your machine's trusted certificates. It looks in the usual places, NixOS included; your machine keeps them somewhere else | Set `SSL_CERT_FILE` to your CA bundle file in the shell that starts Claude Code, then restart Claude Code |
| With the sandbox on Linux, Claude Code will not start | `bubblewrap` or `socat` is missing | Install them, or re-install without `PG_SANDBOX=1` |
| A guard command fails with one line, `error: could not use <file>` | It ran inside Claude Code's sandbox, which may not write the guard's files | Type the `! ...` command the line ends with. See [the sandbox](#optional-the-sandbox) |

Do not run another package-gating hook alongside this one; two gates on the same
commands confuse Claude and can let packages through the other one's path.

---

---

## Limits

- **Built for honest mistakes.** The guard is made for an agent that means well
  and gets a package name, a version or a command wrong. It reads each command's
  text before it runs. It is not a defence against a program that sets out to get
  around it.
- **Its own files are best protected with the sandbox.** The guard refuses
  commands whose text would change its files or your approvals, but a program
  Claude runs could still write to them without the command saying so. In a file
  install with [the sandbox](#optional-the-sandbox) on (`PG_SANDBOX=1`), the
  operating system refuses those writes. The plugin does the same when you ask
  for it at setup (`--plugin --sandbox`); without that, the guard's own checks are
  the only protection.
- **An approval written by hand can still count.** The approvals file
  (`vetted.json`) is committed and shared, but review reports stay on the
  machine that made them. So the guard cannot check every approval against its
  review: a record written by hand, naming a review that is not on this
  machine, still counts. One whose review here is for another package, was
  refused outright or was declined does not, and `audit` lists both kinds.
  Claude cannot write such a record with its file tools, a Bash command that
  writes one is refused when it names the guard's folders, and a file install
  with the sandbox on blocks the write in the operating system. Read changes to `vetted.json` when you pull, as you
  would read code.
- **Dependencies of dependencies are checked only where a lockfile lists them.**
  The guard reviews the packages a command names and the direct dependencies a
  manifest declares. The rest of the tree is checked against OSV, not reviewed,
  and only as far as a lockfile on disk lists it when the install starts:
  `package-lock.json`, `uv.lock`, `pnpm-lock.yaml`, `bun.lock` or `yarn.lock`.
  Known malware anywhere in that lockfile blocks the install. Not checked at all:
  what `pip`, `uv pip` or `bench pip` pulls in under a package you approved, since
  they leave no lockfile to read (on a bench, a baseline lists each upstream app's
  whole set, but what your own app's packages pull in beyond it is not checked);
  and what a named install such as `npm install name@1.2.3` or `uv add
  name==1.2.3` brings in that the lockfile did not list yet, until a later install
  reads the new lockfile. A requirements file from `uv pip compile` lists
  everything, so everything in it is reviewed. Extras follow the same rule: in a
  uv project, `uvicorn[standard]` reviews `uvicorn`, and what `[standard]` adds is
  only checked; with pip, it is not checked.
- **A script file can hide an install.** For `npm run`, `make` or `bash x.sh`,
  the guard does not follow what the script runs. It reads a `package.json`
  script only when Claude adds words after the script's name, to check what
  those words would run. Claude is told to run any install such a script makes
  as its own command first, and anything that reaches disk unapproved is
  reported afterwards.
- **Some unusual shell spellings of a command name are not recognised.** The
  guard gives such a line no answer, and Claude Code's own permission rules
  decide (a prompt in the default mode; in Auto Mode, Claude Code decides without
  asking you). What the guard finds on disk unapproved is reported afterwards.
  Against a deliberate attempt to get around the guard, the control is a file
  install with [the sandbox](#optional-the-sandbox) on, which keeps the guard's
  own files and your approvals out of reach.
- **A file install guards only sessions started in its folder.** Claude Code
  loads a project's hooks only for a session started in the folder that holds
  `.claude/`. A session started in a subfolder, or in `apps/<app>` of a bench,
  has no guard at all, and nothing warns you. Start Claude in the project folder;
  on a bench, at the bench root. The plugin loads in every folder: in a session
  started inside `apps/<app>`, new packages are still stopped, but bench commands
  are refused in a confusing way, so start at the bench root there too.
- **Some honest lines are refused.** When the guard cannot be sure how bash and
  zsh read a line, it refuses the line if it also installs something (a shell
  function, an array or a `case (pattern)` on the same line, for example). Run
  the install as its own command.
- **A source-only PyPI release** is flagged on the prompt, because its build
  backend runs unreviewed.
- **Windows was not tested again on this version.**
- **A timing trick on a bench.** A deliberate, repeated trick (a background loop
  that keeps creating and removing a fake bench folder) can still make bench
  install into an environment Claude made, outside your bench. The guard's check
  for leftover packages reports such packages inside the project.
- **Planning an old Frappe version can be slow.** v13 and v14 have hundreds of
  known advisories to look up. A plan stops after 10 minutes and writes nothing;
  run it again, on a better connection if you can.
- **A first plan can pick the wrong Python.** A plan uses the lowest Python the
  app allows, not the bench's, and with Frappe at v15.128.0 the first plan of
  ERPNext can stop on it: see
  [BLOCKED.md](BLOCKED.md#a-plan-stops-on-the-python-version).
- **One bench retry is not passed on your approval yet.** After you approve a
  package for a bench, `bench pip install name==1.2.3` (on a `dev` bench),
  `env/bin/pip install name==1.2.3` and `uv pip install name==1.2.3 --python
  env/bin/python` install it with no further question.
  `env/bin/python -m pip install name==1.2.3` is not refused, but the guard does
  not pass it on your approval: Claude Code's own permission rules decide (a
  prompt in the default mode; in Auto Mode, Claude Code decides without asking
  you). The guard may print that form as the line to run again; ask Claude to
  use one of the other three (on a `test` bench, Claude hands the install to
  you instead).
- **`bun build` is refused**: it is Bun's bundler, not a script. `bun run build`
  works when `package.json` has a `build` script.
- **A very long line can run out of time.** A line of several hundred `cd`
  commands takes the guard seconds to read, and past a limit it runs out of time.
  With the guard on, the line is then refused; in `warn`, it goes to your normal
  permission prompt.
- **A custom app's first JavaScript package is not covered yet.** In a Frappe
  bench, `yarn add` in your own app is refused until the app has a Yarn Classic
  `yarn.lock`, and the guard has no supported way to create the first one.
  Adding a package to an app that already has `package.json` and `yarn.lock`
  works (see [Frappe / ERPNext](#frappe--erpnext)).
- **The plugin leaves two untracked files in any repository.** With the plugin,
  the first command Claude runs in a repository creates two small state files
  under `.claude/package-guard/`, even where you never ran setup. They show as
  untracked in `git status`. They are safe to leave uncommitted. v1.12.2 did
  the same.
- **A refused `bun add` still opens a review.** When `bun add` is refused because
  `package.json` has no `trustedDependencies`, the guard has already opened a
  review for the package, so Claude is reminded of it up to three times before
  it can finish. Declaring `trustedDependencies` (even `[]`) in `package.json`,
  or installing with `--ignore-scripts`, avoids the refusal.
- **Packages installed before setup are not checked.** The guard checks a
  package when it is installed. What was already in `node_modules` or a virtual
  environment when you set the guard up was never checked, and it does not go
  back to scan it. Setup and your first session say so once, with the count. To
  have those packages reviewed, ask Claude to run the project's install command
  (`npm ci`, `uv sync`, `pip install -r requirements.txt`).
- **Many packages take several prompts.** Claude Code shows 10 lines of an
  approval prompt, so the guard asks about as many packages as fit: up to 12
  recommended ones, fewer when packages have different notes under them.
  Packages with the same note share it: "Each of:", their names side by side,
  and the note once below. When Claude asks for more than fit, the guard gives
  it the groups that do. Recommended packages, packages that need your decision
  and each package that is NOT recommended are asked on separate prompts. A
  project with 36 packages takes about 7 prompts. A teammate who clones the
  project afterwards gets none.
- **A deprecated version is marked NOT recommended, even when that is its only
  flag.** All of ESLint 9 is deprecated, for example. npm installs a whole
  `package.json` or nothing, so such a project needs you to approve that version
  or move to the newer one.
- **An old approval stays after an upgrade.** When you move a package to a
  fixed version, the old version stays approved in `vetted.json`, and a later
  install of the old version is not asked about again. Withdraw it with
  `revoke` (see [Commands](#commands)) if you do not want that. `audit` lists
  the known advisories of everything approved.
- **The fix the guard names clears the serious advisories.** A newer version may
  be needed to clear the moderate ones, and an advisory with no fixed version is
  not listed as fixable. The vetter's report says what is still open.
- **Some prompt notes are cautious to a fault.** A scoped package named after a
  popular one (`@someone/react`) is labelled a possible typosquat until it has
  100,000 downloads a week of its own. A package hosted outside GitHub, or one
  whose repository was reorganised and has no release tag for your version, can
  read "source repository could not be confirmed". A package published by its
  project's release account, when that account is not listed as a maintainer
  and the release is not signed, needs your decision. Read the vetter's summary
  above the prompt.
- **`npx` of a tool that is already installed opens a review.** `npx tsc` or
  `npx eslint` is read as a request to fetch that name from the registry. Ask
  Claude to use the project's script (`npm run lint`) or `npx --no-install`.
- **A requirements file has no add command.** After you approve a new package in
  a project that installs from `requirements.txt`, Claude installs it and asks
  before it adds the line to the file. Say yes, or add the line yourself, so a
  teammate's install includes it.
- **Claude may avoid a new package to avoid a review.** Asked for a feature, it
  can write its own code where a well-known library would be better. Name the
  library you want.
- **The evidence cannot prove a package is safe.** Approval means you accepted
  what the guard and the vetter found, not that the package is harmless.

---

## Feedback

Open an issue at https://github.com/Fefar-AT/package-guard/issues and include
the `installed vX` line that `--check` prints.
