# Release notes

## v1.12.14

You can ask whether the guard is working, and the plugin can run inside Claude Code's
sandbox if you want it to.

**New.** `/package-guard:setup` now asks whether you want the sandbox. With it,
the operating system refuses any write to the guard's files and your approvals
from Claude's commands, whatever the command says. It is off unless you say yes,
because it confines every command Claude runs: git over SSH fails inside it (and
so does an https remote that your git settings rewrite to SSH), and Linux needs
`bubblewrap` and `socat`.

**What you do.** Run the setup with the sandbox once per machine, and again after a
plugin update, which changes the plugin's folder. Until you do, an approval fails
after your Yes with one line that ends in a command for you to type, and the session
notice says the same. To turn the sandbox off, see [the sandbox](DETAILS.md#optional-the-sandbox).

**Also.** When a guard command fails because it ran inside the sandbox, the message
now says to type the `!` command at Claude Code's prompt. It said "in your own
terminal", which was wrong.

**New: `/package-guard:doctor`.** It says in one sentence whether the guard is checking
installs in this session, and names the fix for anything that is wrong: hooks turned
off in a settings file, setup not done, approval records that cannot be read, an old
copy of the guard beside the plugin. It changes nothing. `status` prints the same health check.

**New: [a one-page guide for your team](TEAM.md).**

**Fixed.** `install.sh` ignored every option. `install.sh <project> --check` ran a
full install, and `install.sh <project> --sandbox` left the sandbox off without
saying so. `--sandbox` now works, and any other option is refused before anything
changes.

**Fixed.** Moving a project from the file install to the plugin could stop halfway and
leave it with no guard, for example when `.gitignore` could not be read. The old install
is now removed last, so if something goes wrong it still guards the project, and the
message names what to fix.

## v1.12.13

Claude can no longer delete the guard's own files with a cleanup command.

**Fixed.** Claude could delete the guard's files, your approvals among them,
with a cleanup command that named none of them, such as
`find . -name '*.json' -delete`. The guard now refuses a `find` that deletes
unless it can tell that its files are left out. Ordinary cleanups still run: a
named folder (`find ./build -type f -delete`) or one name pattern
(`find . -name '*.pyc' -delete`).

**What you may meet.** The guard refuses when it cannot read the whole line, so
it also refuses a few lines that would have been harmless:

- A line that only mentions `-delete` or `-rm` as a word of its own, such as
  `echo -delete`, `grep -- -delete file`, or a commit message or `ssh host '…'`
  text that holds a deleting `find`. (`--delete` and `--rm` are not affected.)
- A folder worked out on the spot, such as `find $(pwd) -name x` or
  `find "$DIR" ${X:-.}`, even when nothing is deleted.
- A `find` run after a program the guard does not know, or after a directory
  change it cannot follow exactly.

When it refuses, it says so and nothing runs: name the folder or the pattern.

**Limits.** The guard reads the text of the line. A command decoded when it
runs (text piped through `base64 -d` into a shell, or a script file written
earlier and run in another command) is outside what it can see, and so is a
variable set outside the line that holds a deleting option.

## v1.12.12

Fewer approval prompts in a project that already has many packages.

**Changed.** Setting the guard up in an existing project meant answering a long
run of prompts: 14 for a project with 36 packages. The same project now takes
6. Every package is still shown to you before it installs, and nothing
installs without your yes.

- Packages with the same note share one block: "Each of:", their names side by
  side, and the note once below. Three packages published by the same
  release account are one prompt, not three.
- A note that was written three ways under one package is written once.
- Twelve packages with long names now fit one prompt. They were split in two.

**Fixed.** Three checks marked well-known packages as needing your decision.

- A version you pinned a while ago could read "source repository could not be
  confirmed" because the project has since reorganised its repository
  (TypeScript, react-router-dom). The guard now also looks at the repository as
  it was when that version was released.
- A scoped package named after its framework (`@iconify/react`) was called a
  possible typosquat of the framework (`react`). It no longer is when it has
  100,000 downloads a week of its own. A little-used one still is.
- In a project with many npm packages, most of them could read "weekly
  downloads unavailable" or "near-name check unavailable" and were sent for
  research. The npm registry answers only so many requests a minute, and the
  guard asked faster than that. It now keeps to npm's limits and asks again
  when npm tells it to wait. A large project takes longer to review for it: a
  command that follows another at once can take about a minute. If npm still
  has not answered when you approve, Claude is told to run the same approve
  again a minute later. Nothing is approved until the checks have been made.

## v1.12.11

Package Guard no longer writes into your `CLAUDE.md`.

**Changed.** Earlier versions added a `## Packages` section to your project's
`CLAUDE.md`. That file is yours, so the guard now leaves it alone, and it never
writes `AGENTS.md` either. Claude learns how to work with the guard from the
guard's own skill. When you next run the installer or `/package-guard:setup`,
it removes the old section if nobody has changed it. If you have edited the
section, it stays, and the output tells you so. The gate itself is unchanged.

**Changed.** The install command now ends with `--scope project` and is run
inside your project. It turns the plugin on for that project only, in the
project's `.claude/settings.json`, which you commit. Each teammate runs the same
command once. If you already installed the plugin for your whole machine, it
keeps working, and nothing changes for you. `/package-guard:setup` tells you
which of the two a project has.

**Added.** At the start of each session, the guard tells Claude in one line
whether it is on, warning only, or off.

**Fixed.** On NixOS every review failed with a certificate error, so every
install was refused. The guard now finds the system's certificates there. On
any machine where it still cannot, the message says to set `SSL_CERT_FILE`.

**Fixed.** With the plugin, Claude could give you a command to turn the guard
down that did not exist. It now gives the command the guard itself prints.

**Checked.** On a NixOS machine with Claude Code 2.1.341: a new install, an
upgrade from v1.12.10, and a live session that added one package. Not checked
on Windows.

## v1.12.10

Fewer approval prompts when you open an old project for the first time.

**Changed.** Claude Code shows 10 lines of an approval prompt, so the guard
asks about as many packages as fit in them. When Claude asked for more than
fit, the guard only told it to cut the list in half, and Claude fell back to
two or three packages a prompt. The guard now gives Claude the groups that
fit. In our test project with 36 packages, the first install took 13 prompts
where it took 18 before, and the 27 recommended packages took 5 prompts where
29 took 11.

Nothing else changes: the same packages are reviewed, every prompt still shows
every package it approves, and a package that needs your decision or is NOT
recommended still gets a prompt of its own.

**Checked.** In a Docker Sandbox with Claude Code 2.1.340, in the mode that
skips permission prompts: the test project installed and ran, and no package
reached disk before its approval.

## v1.12.9

The guard now names the fix for a vulnerable version, and it behaves better in
a project that existed before you set it up.

**New: a vulnerable version comes with its fix.** When Claude asks for a version
with known serious vulnerabilities, the prompt names the release that clears
them. The guard checks that release first and keeps it inside your project's
version range where it can. The prompt says when the move is a major upgrade,
when the fix is only days old, and when no release in your range is clean. If
you choose to keep the version you have, you are asked once.

**Fixed.**

- `npm audit fix`, `npm update` and `npm dedupe` could install new versions
  before anyone reviewed them. They are now refused unless they only rewrite
  `package-lock.json`. Claude adds `--package-lock-only --ignore-scripts`, then
  runs `npm ci --ignore-scripts`, and each changed version is reviewed before it
  is installed.
- A project that already had packages installed when you set the guard up was
  told nothing about them. Setup and your first session now say once how many
  there are and that they were not checked. To have them reviewed, ask Claude
  to run the project's install command.
- An update such as `npm install axios@0.34.0` asked you to review the old
  version it replaced. It now reviews the new version only.
- npm was refused in a project that has `package-lock.json` beside a
  `yarn.lock` or a Yarn `packageManager` line. npm now works there.
- After an upgrade, the old version's vulnerability notes showed on every later
  install. They no longer do.

**Changed.** The guard no longer ships a list of well-known packages. A package
counts as well established on its own record: its age, its downloads and its
source. Your own list, if you wrote one, keeps working. See
[DETAILS.md](DETAILS.md#limits) for nine limits this release writes down, such
as the number of prompts an old project with many packages needs the first
time.

**Checked.** In a Docker Sandbox with Claude Code 2.1.340, in the mode that
skips Claude Code's own permission prompts, on two real open-source projects
(a React app with 36 packages and a Django app with 15): getting each running,
fixing its vulnerabilities, adding a package, and a teammate's clone, which
installed with no prompts.

## v1.12.8

One fix, for the plugin. If you installed the guard from files, nothing changes.

**Fixed.** With the plugin, a package the guard wanted a second look at could
never be approved. Claude started the reviewing subagent, the subagent
reported, and the approve command still answered `no package-vetter verdict in
this session`. Nothing was installed, and there was no way around it. The
plugin now reads its own subagent's report. Packages the guard already
recognises as well established were not affected, which is most of what a
project installs.

**Changed.** With the plugin, the guard listens only to the subagent the plugin
itself ships (`package-guard:package-vetter`). A subagent of the same short
name that a project or a user defined is not counted.

**Checked.** In a Docker Sandbox with Claude Code 2.1.332, in the mode that
skips Claude Code's own permission prompts: two packages that needed the second
look went to the subagent, and each reached the approval prompt. In a second
session one of them was recommended, approved on its one prompt, and installed.

## v1.12.7

This release changes none of the guard's checks. The pages you read are new,
some of what they said is corrected, and Claude is told to wait for long bench
commands.

**On a Frappe bench.** Claude is now told to give the first plan of a new Frappe
release, and bench installs, up to ten minutes in one command, and to wait if
Claude Code moves one to the background.

**New pages.**

- [FRAPPE.md](FRAPPE.md), for a developer on a Frappe bench: what you need first,
  which install to use, the steps once per bench, `dev` and `test` benches, what
  you are asked and when, adding a package to your own app, a new app, and what
  stays yours.
- [BLOCKED.md](BLOCKED.md), for when Claude was stopped: what each of the guard's
  messages means and what is left for you to do, when `uv` is missing, why a
  prompt may not appear, and how to tell the maintainer about a refusal.
- The [README](README.md) is now a short front page.

**Corrected.**

- The README asked for Claude Code v2.1.292 or newer. The plugin installs from
  that version, but use v2.1.295 or newer: an older one lets a command through
  when the guard's own check cannot run.
- On a bench, the plugin is recommended, one install per bench, and Claude is
  started at the bench root. Live Claude sessions ran with the plugin on a real
  bench, in `test` and in `dev` (the first two with a candidate of this release,
  the others with its plugin files), and the guard's decisions were checked
  command by command for both installs. [What ran](DETAILS.md#versions-with-this-release).
- On a `test` bench (the default), Claude runs no bench command and hands it to
  you, and the guard does not check a command you run yourself: what it installs
  unapproved is reported afterwards, not stopped. The one-prompt update needs a
  `dev` bench. For a package of your own app, Claude opens its review, you
  approve, and Claude hands you the install command, since other developers
  share the bench's env; only the approved version is written into the app.
- `bench-config apply --new-app` asks nothing when you run it in your own
  terminal. It refuses a name that is a project on PyPI.
- A guard installed from files is active only for a Claude session started in
  the folder where it was installed. A session started in a subfolder, or in
  `apps/<app>` of a bench, has no guard at all, and nothing warns you. Start
  Claude in the project folder; on a bench, at the bench root.
- On a bench, after you approve a package, `env/bin/python -m pip install …` is
  not passed on your approval yet: Claude Code's own permission rules decide.
  `env/bin/pip install`, `uv pip install … --python env/bin/python` and, on a
  `dev` bench, `bench pip install` are.
- What an approved package pulls in is checked for known malware only where a
  lockfile lists it. `pip`, `uv pip` and `bench pip` leave no lockfile, so there
  it is not checked. [Limits](DETAILS.md#limits) now says exactly when.

**Newly written down** in [Limits](DETAILS.md#limits): some unusual shell
spellings of a command name are not recognised by the guard, `bun build` is
refused (use `bun run build`), and a line of several hundred `cd` commands runs
out of time and, with the guard on, is refused.

**Known problem.** With Frappe at v15.128.0, the first plan of ERPNext can stop on
the Python version. Claude is told to plan it once more with the bench's own
Python version: [what you see](BLOCKED.md#a-plan-stops-on-the-python-version).

**Seen in the live sessions, not fixed in this release.**

- Asked to create an app while `developer_mode` was already off, Claude ran
  `bench new-app` without first running `bench-config apply --new-app`, and the
  app was left half made. [How to finish it](DETAILS.md#new-app-stopped-halfway);
  do not edit `uv.toml` yourself.
- Given a misspelled package name, Claude asked to approve the well-known name
  in its place without saying it had changed it. The approval prompt shows the
  exact names: read them before you answer.
- With the plugin, a session started inside an app's folder leaves an untracked
  `.claude/` folder (two small files of the guard's own) in that app's
  repository. It can be deleted. Start Claude at the bench root.

## v1.12.6 (27 November 2026)

The first release since v1.12.2. v1.12.3, v1.12.4 and v1.12.5 were never
published on their own: their notes follow this section, and all of it is in
this release. Coming from v1.12.2, read them too. The v1.12.5 part is a security
release.

**After you update:**

- **Installed from files** (`install.sh` or `install.py`): run the installer
  again. It turns on two protections that file installs lacked (see v1.12.5). For
  the guard to block a command when its own check cannot run, you need Claude
  Code 2.1.295 or newer. The check the installer's last line prints tells you
  (`uv run … --python 3.11`, see [Check](DETAILS.md#fallback-install-from-files));
  the `python3` form it printed before fails on a Mac, where `python3` is 3.9.
- **With the plugin**, updating the plugin is enough.
- **Moving a project from files to the plugin:** first every teammate installs
  the plugin, because the migration commit removes the old hooks for everyone
  who pulls it. Then one person runs `/package-guard:setup` in the project and
  commits with the `git add` and `git commit` it prints. These now include the
  removed hooks; before, they left them behind and teammates ran both guards. If
  you moved a project earlier, run `git status` there and commit what setup left
  behind.
- **On a Frappe bench**, in this order:
  1. Run setup once more (`/package-guard:setup`; for a file install, re-running
     the installer did it). It adds the `.gitignore` line that `pg env dev`
     needs and updates the Frappe wording in your `CLAUDE.md`.
  2. Declare a bench that is yours alone `dev`, once, in your own terminal
     (`pg env dev`; with the plugin, ask Claude and it shows you the full
     command). Until then Claude runs no `bench` command. A shared bench stays
     `test`: Claude gives you each bench command to run yourself.
  3. The first `bench setup requirements` may have Claude plan Frappe's packages
     once more, then ask you once for `bench-config apply`. Answer yes.

**What you will notice:**

- **Claude is stopped less often.**
  - A new npm project, such as a Vite app, is stopped once before you are asked
    about its packages, not twice. The guard tells Claude to run the install again
    with `--ignore-scripts` and to keep that flag after you approve. If the project
    needs an install script, Claude tells you.
  - `pnpm build`, `yarn build` and `yarn test` run the script of that name, like
    `pnpm run build`. This works when the folder's own `package.json` has the
    script and the word is not one of pnpm's or Yarn's own commands. It does not
    work in a Yarn Classic project.
  - `pnpm --color always install …` is checked as the install it is.
- **After you approve, Claude runs the right command.** The guard tells Claude
  which command to run again once you say yes. That command now keeps what Claude
  wrote:
  - the same package manager: a pnpm, Bun or Yarn project is no longer told to use
    `npm install`, and a uv project or a requirements file is no longer told to
    use `pip install`;
  - the flag that says where the package goes (`-D`, `--dev`, `--group=…`,
    `--no-save`), `--ignore-scripts`, and a Python package's extras
    (`uvicorn[standard]`);
  - `cd <folder> &&` in front, so the install lands in the same folder;
  - on a Frappe bench, the same pip and environment Claude ran (`env/bin/pip`,
    `bench pip`, `uv pip --python env/bin/python`), or the same
    `bench setup requirements`.

  Before, Claude could follow that line and install with another tool, in another
  folder or environment, or as a main dependency instead of a development one. On
  a bench it was told to run a bare `pip install`, which may not exist on the
  machine or installs outside the bench.
- **Claude asks you once.** "left-pad@1.3.0 needs your decision. Should I approve
  it?" now counts as asking you, so the guard no longer sends Claude back to ask
  again. The question has to be about a decision on the package (approve,
  install, decline and the like).
- **Clearer messages.**
  - After an approval, the guard now tells Claude how it was asked for: Claude
    Code shows your permission prompt for the approve command when it is run
    exactly as the guard prints it, and you may also run it in your own
    terminal. Before, Claude could not tell whether a person had been asked.
  - On a bench, once a custom app's approved package is installed by `bench
    setup requirements`, Claude is no longer told it is "approved and not
    installed". When a package really is missing, the message names what
    installs it.
  - `uv sync` and `uv run` without `--locked` are still refused. The message now
    gives the command with `--locked` added, such as `uv run --locked pytest -q`.
  - Refusals about install scripts no longer say "or or".

**Refused now, and what to run instead.** The first five are honest ways of
writing a line that the guard cannot be sure it reads as bash and zsh do, so it
refuses the line when it also installs something.

- A shell function on the same line as an install (`f() { …; }` or
  `f () { …; }`): run the install as its own command.
- A `case` pattern written with an opening bracket (`case x in (a) …`) on the
  same line as an install: run the install as its own command.
- awk's `'{print $NF"x"}'`, or any `$NAME` followed by a quote and a letter, on
  the same line as an install: run the install as its own command.
- An array (`a=(1 2)`) or a zsh pattern such as `*(.)` on the same line as an
  install: run the install as its own command.
- A redirection before `{`, `(` or `if`, or a `#` comment inside a multi-line
  `( … )`, on a line that installs: run the install as its own command.
- `pnpm exec npm install …` (or `pnpm x`, or `pnpm exec npx …`): run the install
  or `npx` as its own command. `pnpm exec tsc` and other project tools still run.
- A `package.json` script run with extra words that the guard reads as an
  install, or whose script it cannot read (`pnpm run go cowsay` when `go` is
  `npx`): run the package command on its own, or the script without the extra
  words. `npm run test -- --watch` and the like still run.
- A script run with extra words behind `sudo`, `sh -c`, `pnpm exec` or `uv run`:
  run the script without the wrapper.
- `bun build` (refused before too, as Bun's bundler; the message now says so):
  use `bun run build`.
- Any `bench` command on a bench you have not declared `dev`: declare your own
  bench `dev`, or run the command yourself.
- `bench new-app` while `developer_mode` is on, on every Frappe version: the
  refusal lists the four commands that create the app, in order (the route it
  gave before made the folder and then failed). A new app costs two
  `bench-config apply` prompts. See
  [Creating an app](DETAILS.md#frappe--erpnext).
- A guard command joined to another command (`… show <id> && npm install …`): run
  the guard command on its own. A plain reader after a command that only shows
  something (`| tail`, `; ls`) is fine.
- An approved install with something else on the line (`CI=1 npm install …`,
  `echo done && npm install …`) is not refused, but no longer passes on the
  guard's approval alone: Claude Code's own permission rules decide. Run the
  install as its own command.
- A `cd` or `pushd` into the guard's code folder (`.claude/hooks/package_guard`),
  or a program run on the guard's own files: read the guard's files with their
  path from the project root. Your own hook scripts, other plugins' and skills'
  scripts, and anything else under `.claude` run as before.
- Reading the approvals file with an interpreter
  (`python3 -c "…json.load(open('.claude/package-guard/vetted.json'))"`): use
  `cat`, `jq` or `grep`.
- Running the guard's own commands any other way than the one it prints (as a
  Python module, from Python code, through a link or a copy): run the command
  exactly as the guard prints it. Your project's own programs (its own
  `cli.py`, `manage.py`, `python -m myapp.cli`) run as before.

**Security fixes.** Each of these let an install, or an approval, through
without your yes.

- A few rare ways of writing a shell line made the guard read it differently from
  bash or zsh, so an install on that line was never checked. The guard now
  refuses such a line when it installs anything.
- `pnpm exec` could run `npm install`, `pip install` or `npx` with no check.
- A `package.json` script run with extra words could start an install the guard
  never saw, for example a script that is just `npx`, run with a package name
  after it.
- Many ways of running the guard's approve command skipped your permission
  prompt: from inside the guard's folder, after a `cd` into it, as a Python
  module, from Python code, through a link or a copy, or with its path in a
  variable or a glob. In Auto Mode nothing else stopped them. Now any line that
  may run a program and reaches the guard's files or folders is refused, however
  it is written. The approve command as the guard prints it still shows your
  prompt.
- An approval no longer counts when the review on this machine was for a
  different package, was refused outright, or was declined. `audit` lists such
  approvals, and those with no review on this machine.

**How it was tested.** Besides the guard's own tests, Claude (Sonnet, in Auto
Mode) built three new projects on this release, one each with npm, uv and Bun.
All three apps built or passed their tests. 17 packages were approved through 6
prompts answered yes, and 1 prompt was answered no. Three typos were planted:
`lodahs` was refused as known malware, `expresss` was rated not recommended by
the research subagent and left out, and Claude corrected `reqeusts` to
`requests`, which was then approved on its own prompt. The guard never had to
send Claude back to ask again. Independent reviews tried to get around this
release's new conveniences, and every hole they found in them is closed.
On a real Frappe v15 bench (Linux x86_64, with ERPNext, HRMS and one custom
app, the guard installed from files over an earlier build, not over v1.12.2),
updating the guard kept every approval and the `dev` setting as they were and
asked nothing again. Moving the apps to newer v15 releases cost one prompt
(`bench-config apply`): Frappe's own packages were accepted with no
per-package prompt, then install, migrate and build ran and the site's login
page answered. A new exact-pinned package in the custom app cost one prompt.
Typos, the fake `frappe` and `erpnext` from PyPI, known malware, a package from
an unknown git URL and hand edits of the guard's files were all stopped, and
nothing was installed. The plugin on a bench, Frappe v16 and older versions
were not run with this release.

Known limits: the guard is built to catch an honest agent's mistakes, not a
program that sets out to get around it. Its own files and your approvals are
best protected in a file install with the sandbox on, where the operating system
refuses the writes. An approval written into the approvals file by hand still
counts when its review is not on your machine. Packages pulled in by an approved
package are checked for known malware but not each reviewed by name. Windows was
not tested again on this release. The full list is in [Limits](DETAILS.md#limits).

## v1.12.5 (part of v1.12.6)

A security release. Please update.

**After you update:** if you installed the guard from files (`install.sh` or
`install.py`), run the installer again. If you use the plugin, updating the plugin
is enough.

- **An approved command could carry a second one.** When the guard approves a
  command, Claude Code does not ask you about it. Up to v1.12.4, a few ways of
  writing a line let a second command ride along with an approved one, without
  being checked and without a prompt for you:
  - a guard command (such as `show` or `audit`) followed by another command, a
    pipe, a `$(...)`, or a second line;
  - an approved install with a second install hidden behind an unusual quote
    (`$'...'`), or with a command written in that quote on the line before it;
  - a heredoc whose end marker has an escaped space (`<<E\ OF`);
  - in zsh, a file pattern that runs a command (`/tmp(e:'...':)`) before an
    approved install.

  The guard now reads these lines the way bash and zsh do. Where it cannot be sure
  of that, it does not approve the line, and refuses it if it installs anything.
- **The guard approves a line only when it checked everything on it.** An
  approved install still goes through without a prompt when it is the whole
  command, or is followed by a plain reader such as `| tail` or `; ls`. When
  the same command also does something else (`echo done && npm install …`,
  `CI=1 npm install …`, `time npm install …`), the guard no longer approves the
  whole line: you get your normal Claude Code prompt for it. Before, such a line
  could carry something the guard had not checked.
- **A guard installed from files now blocks when it cannot run.** If the guard's
  check could not start or ran out of time, Claude Code let the command through.
  The plugin was not affected. Running the installer again fixes it. This needs
  Claude Code 2.1.295 or newer, and `install.py --check` tells you if yours is
  older.
- **File installs now check PowerShell.** Since v1.9.0, a guard installed from
  files did not see commands Claude ran through the PowerShell tool, so their
  installs were not checked. The plugin was not affected. Running the installer
  again fixes it, and `install.py --check` tells you if a project still needs it.
- **Claude can no longer write to the guard's files with `uniq`, `xxd` or
  `base64`.** These could change the list of approved packages without a check.
- **Fewer refusals for harmless lines.** Claude may now follow a guard command
  that only shows something (`show`, `baseline list`, and the like) with a plain
  reader such as `ls`, `grep` or `tail`, for example `baseline list | tail`. The
  guard does not approve such a line itself, so you may see Claude Code's usual
  prompt. `env` and `status` still have to run on their own.
- **The plugin no longer blocks your own `cli.py`.** If a project of yours has a
  file called `cli.py`, commands such as `python cli.py audit` or `./cli.py on`
  were refused, and so was a commit message that mentioned them. The plugin now
  only guards its own `cli.py`.
- **Common npm options no longer cause a refusal.** `npm install … --no-audit
  --no-fund` and similar options that only change what npm prints or checks
  afterwards are accepted.
- **Installing into a subfolder works.** Claude can now write `cd frontend && npm
  install …` on one line. The guard checks the packages against that folder, and
  you are asked about new packages exactly as before.
- **Asked once, and early.** Claude now names every package a task needs at the
  start, so you answer one prompt before it starts building.
- **Clearer reasons in the prompt.** Six warnings that used to show as code names
  now read as plain sentences.
- **Common pip and uv options no longer cause a refusal.** `pip install … -qq
  --no-input --timeout 30`, `uv pip install … --no-progress`, and `uv add …
  --no-sync` or `--group=dev` are accepted. When an option is still refused, the
  message now says what to run instead.
- **One prompt instead of two.** When an install needs both well-known packages
  and packages Claude has to research, you are now asked once for all the
  recommended ones. A package that needs a closer look still gets its own prompt.
- **You see every package you approve.** Claude Code shows only the first 10
  lines of an approval prompt. A long list used to hide its last packages and the
  reasons. The prompt is now laid out to fit, and a list that cannot fit is asked
  in two parts.
- **New uv projects start without a detour.** The first `uv add` after `uv init`
  no longer asks you to run `uv lock` first.
- **Less alarming messages.** When packages need your approval, the message now
  starts by saying it is not an error and that nothing was installed.
- **Reviewed by a second pair of eyes.** An independent review tried to get around
  this release's new conveniences and found six ways. All six are closed.
- **Behind the scenes.** The guard's own tests no longer leave files in the
  folder they run from, and the written description of how the guard behaves
  was brought up to date with what it does.

## v1.12.4 (part of v1.12.6)

On a Frappe bench, the guard now approves Frappe's own packages by itself, and
an ordinary update asks you one question.

**After you update:** on a bench you set up with an earlier version, the first
`bench setup requirements` may have Claude plan Frappe's packages once more,
and then asks you once for `bench-config apply`. Answer yes. The packages
Frappe takes from GitHub (`pypika`, `gunicorn`) now count as packages built on
your machine, and an older approval may not list them.

- **Frappe's own packages are trusted.** The packages of Frappe, ERPNext, HRMS
  and any other app of the `frappe` organisation on GitHub are approved without
  asking you. That holds when the app is in your bench's `apps/` folder, its
  code is a Frappe release with its package files unchanged, and no package in
  it is known malware. Claude tells you in one line which app and release was
  approved.
- **Updates cost one prompt.** After you update your apps (`git pull`, `bench
  update`, a new tag), ask Claude for `bench setup requirements`. It plans the
  apps that changed and you answer one `bench-config apply` prompt. The same
  goes for adding or removing an app, going back to an older release, and a
  bench that carries your own commits on top of a Frappe release, as long as
  they change no package file. Coming back the next day asks nothing.
- **Your own apps are still reviewed.** Every package your app adds is reviewed
  one by one, and a typo goes to review, never straight in. A package Frappe
  already ships is not asked again. A version range that rules out Frappe's
  version is refused before anything installs.
- **Still refused:** the `frappe` or `erpnext` on PyPI, and a Frappe package
  that turns out to be malware, even after it was approved.
- **A revoke covers the release.** A release you revoke is not approved again
  by the guard. The next plan of it asks you once, about the app.
- **A package from the wrong place is named.** If a package Frappe takes from
  GitHub is in `env/` from another repository, another commit or PyPI, the
  guard says to remove it, and the bench's next install puts Frappe's own back.
- **You can turn it off.** `pg baseline trust off` makes you approve every
  Frappe release yourself, and `pg baseline trust` shows the setting. It is
  saved in the project, so it applies to your whole team.
- Details: [Frappe's own packages](FRAPPE.md#what-you-are-asked-and-when)
  and [Frappe / ERPNext](DETAILS.md#frappe--erpnext).

## v1.12.3 (part of v1.12.6)

On a Frappe bench, the guard now decides which `bench` commands Claude may run.

**After you update:** Claude runs no `bench` command on your bench, not even
`bench setup requirements` after you approved its baselines, until you run
`pg env dev` on a bench that is yours alone.

- **A bench is `test` unless you say otherwise.** `test` is for a bench several
  developers share. Claude runs no `bench` or frappe command there and gives you
  the exact command to run yourself.
- **`pg env dev` makes your own bench `dev`,** such as an sbx VM. Claude then
  runs `migrate`, `restart`, `build`, `console`, your apps' own bench commands
  and the rest without stopping. Commands that download code or packages are
  still checked as before.
  You run it once, in your own terminal; it asks you to type `dev`, stays on
  your machine and does not expire. `pg env test` undoes it.
- **A few commands are always yours:** `drop-site`, `uninstall-app`,
  `install-app`, `trim-database`, `trim-tables`, `reinstall`, `restore`,
  `partial-restore`, `remove-from-installed-apps`, `bench drop`,
  `bench remove-app` and `new-site --force`.
- **`pg off` does not change this.** It turns off the package checks only.
- Details: [A bench's environment](DETAILS.md#a-benchs-environment-dev-and-test).

Turning the guard off is now easier to type and easier to understand. What the
guard protects has not changed.

- **Short commands, named for what they do.** Run these yourself, in your own
  terminal, in the project folder: `pg status`, `pg on`, `pg warn`, `pg off`.
  Say how long as you would say it: `pg off 8h`, `pg off 90m`, `pg off 7d`, or
  `pg off forever` for no end. `--team` makes it count for everyone on the
  project (`pg warn --team`, and `pg on --team` to clear it). It was `--project`.
- **It asks why.** `warn` and `off` ask "Why are you turning it off?" (one line,
  kept in the log) and then ask you to type `off` or `warn` to confirm. Add
  `--reason "..."` to the command to skip the question.
- **The length is still 24 hours** unless you choose another, and then the guard
  turns itself back on.
- **The old forms still work.** `pg mode`, `pg mode enforce` and
  `pg mode warn|off --reason "..." [--for 8h|--permanent] [--project]` do what
  they did. "On" is the old `enforce`.
- **Claude may still only look and switch it back on.** It can run `status` and
  `on`. It cannot run `warn` or `off`: it is refused, and with the plugin the
  refusal prints the full command for you to paste into your own terminal.
- **While it is off or warning, the guard still records what lands on disk.**
  When it is back on, anything installed in the meantime must be reviewed or
  removed. That has not changed either.
- **The README is shorter and in plainer words.** Every fact and link is still
  there. [Turning it off](DETAILS.md#turning-it-off-modes) has the full list,
  with a table from the old names to the new ones.

The guard stops Claude less often for things it did not do, and every refusal
now has a way out that works. Found by running three projects at once on one
machine.

- **Another project's package no longer blocks this one.** npm, uv and bun keep
  shared caches in your home folder, such as `~/.npm/_npx`. When a package lands
  there and nothing in this project could have put it there (another project,
  your own terminal), this project is not blocked. You get one line that names
  it and says how to remove it if you do not recognise it. If you approved that
  exact version in another project on this machine, you see nothing. Using the
  package in this project still needs this project's approval.
- **The guard's own commands work when Claude Code's sandbox is on.** Before,
  `reconcile` could fail inside the sandbox and leave Claude with no way out.
  With the install.sh fallback, the installer now always lists the guard's
  commands as allowed outside the sandbox, not only with `PG_SANDBOX=1`. If a
  guard command still cannot read or write its files, it prints one line with
  the file, the likely cause and the command for you to type with `!`, instead
  of a Python error.
- **Claude asks you once.** When Claude asks you about a package the way people
  write it, such as "left-pad 1.3.0" or "left-pad v1.3.0", the guard counts that
  as asked and stops sending Claude back to ask again. When it does send Claude
  back, it names the packages to ask about.
- **`bun create <name>` works like `npm create <name>`.** The `create-<name>`
  package is reviewed and you approve it. A GitHub, URL or local template, and
  `bun init`, are still refused.
- **Bun 1.4 projects work.** The lockfile Bun 1.4 writes is read. Before, the
  second `bun add` in such a project was refused with `PACKAGE_GUARD_ERROR`.
- **Clearer refusals when Claude tries to turn the guard off.** A length over a
  year is shown as `pg off forever`, which the command accepts. `off` or `warn`
  inside a longer command gets the same refusal, with the command for you to
  run. Claude may read the `pg` launcher with `cat`, `head`, `grep` and the like;
  running it is still refused.
- **`mv a b .` into the project folder is no longer refused** as a write to the
  guard's files. Moving a guard file is still refused.

## v1.12.2

Found by running Frappe v14 and v11 on real benches. **After upgrading, run `bench-config apply`
once in the bench folder, and plan and approve a v11 or v14 baseline again** if you approved one
with v1.12.1.

- **Frappe v11: `bench setup requirements` works.** It stopped at the first app with
  `object has no attribute 'build_editable'`, because the baseline's date picked a `setuptools`
  too old for the editable install bench makes. The plan now pins one that can (setuptools 68.0.0
  for Python 3.7), shows it, and you approve it with the baseline. If none fits, the plan says so
  and writes nothing.
- **Frappe v14: baselines can be approved.** The plan resolves frappe and erpnext together, so
  the order you plan them in does not matter, and a package is pinned once.
- **Development dependencies are pinned when they can be, and installs are refused while `developer_mode` is on
  when they cannot.** With `developer_mode` on, bench installs every app's test tools (such as `hypothesis`) each
  time it installs an app. A plan now resolves them together with the runtime set and the other apps' development
  sets: when that works (v15, v16) they are pinned and shown in the approval text; when it cannot (v14) the
  baseline says so, and `bench setup requirements`, `bench update --requirements` and `bench new-app` are
  refused while `developer_mode` is on, with the way out: `bench set-config -g developer_mode 0`, run the
  command, `bench set-config -g developer_mode 1`. `bench setup requirements --dev` (and `--node --python`, the
  same install in bench's eyes) is never run.
- **A companion app's directory name no longer drops a dependency from a plan.** Only the names the other apps'
  own metadata declares are left out as local code, and the approval text lists them and every name left out.
- **The approval text says which commit each companion app was read at**: its version, and whether the commit is
  on its release branch or a tag, with a plain warning when it is neither.
- **A development package that a baseline does not pin can no longer be installed**, even if
  `developer_mode` is switched on while bench is installing: `bench-config apply` blocks each such
  package in bench's own installer files.
- **The guard finds the bench exactly as bench does**, and refuses a bench command when the two
  disagree or when the bench is not the one your approvals were made for.

Known limits: a deliberate, repeated timing trick (a background loop that keeps creating and removing
a fake bench folder) can still make bench install into an environment Claude made, outside your bench;
the guard's leftover-package check reports such packages inside the project. Planning old versions
(v13, v14) looks up hundreds of known advisories one by one and can take over ten minutes on a slow
connection; if the network drops, run the plan again.

## v1.12.1

Closes holes found after v1.12.0 shipped; upgrade if you use a Frappe bench. **After
upgrading, run `sh .claude/hooks/package_guard/pg bench-config apply` once in the bench
folder**: the guard writes stricter installer files, and bench commands are refused
until you do.

- **A baseline vouches for a Yarn sub-folder only when it lists that folder.**
  A folder under `node_modules`, `.git` or `__pycache__`, or a new one, gets
  the full review and malware check.
- **`bench build` checks an app whose `build` script is any value**, not only
  text, as Frappe's own build runs Yarn there too.
- **`bench build` no longer skips apps Frappe's build finds.** Frappe v16
  treats a folder as an app when its `hooks.py`, `modules.txt` and
  `patches.txt` are anywhere inside it, and v15 builds every line of
  `sites/apps.txt`. Package Guard now checks all of those folders like any
  other app, and refuses an `apps.txt` line that points outside `apps/` or
  is not exactly one folder of it (`./plain`, `plain/` and `PLAIN` count as `plain`).
- **A version range in your own app is installed at the release you approved**, not
  the newest one. After you approve a range's package, run `bench-config apply`
  again; the guard checks the pinned release before every bench install, and
  refuses a range that has none, even while a review is open.
- **Your own app may use only the `flit_core` or `setuptools` build backend**; any
  other can ask for packages nobody reviews. An app with no `[build-system]` gets
  uv's default `setuptools`, which is now reviewed and pinned like any build
  requirement (run `bench-config apply` after approving it); a `[build-system]`
  that lists no requirements is refused, and the approved versions also hold
  while your app is being built. `UV_PRERELEASE`
  and the other release-choosing variables are refused before a bench command.
- **Recreating the bench's `env/` is refused in every spelling** (`python3
  -mvenv --clear env`, `-m virtualenv`, `$PWD/env`).
- **`python setup.py <command>` is refused in any project**, whatever the command: a
  `setup.cfg` alias can make `build` install packages. `setup.py --version` still runs.
  `python -m setup` is refused too.
- **`bench-config apply --new-app NAME`** is refused when NAME is a project on
  PyPI or a requirement of the bench, and the name lasts until the next `apply`.

## v1.12.0

- **Frappe / ERPNext benches now work with the guard** (Frappe v15 and v16
  verified on a real bench; v14 and v11–v13 not confirmed yet). `bench setup
  requirements`, `bench update --requirements`, `bench new-app`, `bench build`
  and `bench pip install name==version` are checked instead of refused, and
  Yarn Classic (v1) is read in full.
- **Approve Frappe once per release.** The packages of frappe, erpnext and hrms
  are approved as one list (a *baseline*) in your own terminal, and the team
  shares it. Known malware always blocks; known bugs in old packages are shown,
  never block.
- **Your own app's packages are still checked one by one**, Python and
  JavaScript. A typo goes to review; the fake `frappe` or `erpnext` on PyPI, a
  missing Frappe app pulled from PyPI, or a package pointed at some other
  download are refused.
- **bench's own installs are locked down.** `bench-config apply` writes the
  settings bench's installers read (`env/pip.conf`, `uv.toml`, a `.yarnrc` per
  app): only what the baselines list, no install scripts, no building from
  source except your own apps. The guard checks them before every bench install.
- Still yours to run: `bench init`, `get-app`, a plain `update`,
  `switch-to-branch`, `setup env`, and the system installers. Open Claude at the
  bench folder. The steps are in [DETAILS](DETAILS.md#frappe--erpnext).

## v1.11.0

- **Modes: enforce, warn, off.** A supported way to turn the guard down for a
  while, instead of uninstalling it. Only you can do it, from your own
  terminal (`sh .claude/hooks/package_guard/pg mode warn --reason "..."`); Claude
  is refused. It goes back to `enforce` after 24 hours by default, and every
  package installed while it was down is checked when it comes back. See
  [DETAILS](DETAILS.md#turning-it-down-modes).
- **More install routes are caught.** Every spelling of `python -m pip`
  (`-mpip`, `-Im pip`, `pip.__main__`, any interpreter name),
  `python setup.py develop` / `install`, `venv --upgrade-deps`, `easy_install`,
  module runners such as `python -m runpy pip`, and `PYTHONPATH`-style
  variables in front of an installer. Each one used to install with the guard
  silent; now each is reviewed or refused.
- **More `bench` verbs are refused** until Frappe support lands in v1.12.0
  (`migrate-env`, `install`, `setup production`, `setup role`, `setup firewall`,
  ...). `bench build`, `start`, `migrate` and site commands still run.
- The README is now a short quick start; everything else is in `DETAILS.md`.
- The Docker Sandboxes kit can be one zip with the guard inside.

## v1.10.0

- pnpm, Bun and Yarn Berry (4.14.0 or newer) now work with the guard. They go
  through the same review as npm: exact versions, the lock read in full
  (`pnpm-lock.yaml` v9, text `bun.lock`, Berry `yarn.lock`), install scripts
  off or on a reviewed allow-list, and no `.pnpmfile`, Bun `preload`, Yarn
  `yarnPath` or plugin, or alternate registry. The project's `packageManager`
  pin (`pnpm@X.Y.Z`, `yarn@4.X.Y`) is reviewed once like a package. `pnpm dlx`, `bunx` and
  `yarn dlx` need an exact version and a review, like `npx`. `pipx`, `poetry`,
  `conda` and `corepack` stay refused.
- When a lock is missing or stale the guard names a command that installs
  nothing: `pnpm install --lockfile-only --ignore-scripts`, `bun install
  --lockfile-only --ignore-scripts` or `yarn install --mode=update-lockfile`.
- Refused flags: `-r`, `--filter`, `-w`, `-g`/`--global`, `-C`/`--dir`, `--cwd`.
  Refused verbs: pnpm `init`, `link`, `rebuild`, `approve-builds`, `import`,
  `self-update`, `env`, `deploy`, `pack`, `publish`, `patch`, `store add`; Bun
  `create`, `init`, `build`, `upgrade`, `pm trust`, `pm cache`, `pm pack`,
  `patch`, `publish`; Yarn `exec`, `set`, `workspace(s)`, `create`, `init`,
  `upgrade`, `global`, `npm publish`, `pack`, `patch`, `plugin`, `constraints`,
  `rebuild`, `unplug`, `node`. Use `yarn run <script>`, not `yarn <script>`.
  `pnpm create <x>@<exact>` is reviewed like `npm init`. `remove` is checked
  like the lock-only forms; for a package found on disk the guard names
  `pnpm remove <pkg>`, `bun remove <pkg> --ignore-scripts` or
  `yarn remove <pkg> --mode=skip-build`.
- `pnpm --version` and `yarn --version` (and `-v`, `--help`, `-h`, `help`) are
  checked like any other run of the manager: pnpm and Yarn switch to the release
  `packageManager` pins and Yarn runs `yarnPath`, so the pin must be reviewed
  and a `yarnPath`, plugin or `.pnpmfile` is refused. Without a pin or one of
  those, a print passes.
- Known gaps: `pnpm update`, `bun update` and `yarn up` can move a package
  within its existing range, like `npm update`. Yarn's checksums cannot be compared with npm's, so a person reads
  the `yarn.lock` diff. Yarn Classic and Plug'n'Play, workspaces and catalogs
  are refused. The approval flow is verified by tests; the maintainer checks a
  live approval. The cache layouts the disk check reads have not been checked
  against real managers, and pnpm store files with unexpected names are
  skipped.
- The guard's runner is unchanged: `uv` with exactly Python 3.11.
- Upgrading: re-run the installer (or `/package-guard:setup` for the plugin) so
  your project's `CLAUDE.md` gets the new package-manager wording.

## v1.9.2

- The repository is public, so the one-line install works again with no
  GitHub login:
  `curl -fsSL https://raw.githubusercontent.com/Fefar-AT/package-guard/release/install.sh | sh -s -- <project>`.
  Outside members install the plugin without asking for access.
- When the installer cannot clone, it shows git's own error and the likely
  cause (usually the network or a sandbox rule) instead of asking you to log
  in.

## v1.9.1

- Windows hosts without WSL2 can run the guard in a Docker sandbox (`sbx`)
  with the kit in `.sbx/package-guard/`. The guard runs on Linux inside it.
- The guard's files now stay LF on a Windows checkout. A CRLF `run.sh`
  (Git for Windows' default) blocked every command and kept Claude from
  ending its turn. Re-run the installer once: it adds `.gitattributes`
  lines and repairs the file, and `--check` reports both until you do.
- `git -c safe.directory=...` and other `-c` options no longer slip a
  checkout that rewrites the guard's files past the hook.

## v1.9.0

- Package Guard is now a Claude Code plugin for teams. The Owner connects the
  repository to claude.ai once (Organization settings, Plugins & skills, Sync
  from GitHub), and it reaches every member. Members sign in with their
  claude.ai account. Outside members install it with `claude plugin install`.
  The README has a quick start for each.
- **Projects set up with `install.sh` need `/package-guard:setup` once** after
  the plugin arrives. Until then both guards run there and approvals cannot
  complete, because each refuses the other's approve command. Setup removes
  the old hooks and keeps your approvals. Do this before the Owner makes the
  plugin Required.
- Everyone needs `uv`, installed once. Python 3.11 is then installed for you at
  the start of a session. If `uv` is missing, you are told to install it and
  nothing else happens; the guard blocks Bash commands and file edits until
  you do.
- The guard runs on Python 3.11 exactly, through `uv`. Before, it used
  whichever Python `uv` found first. A newer Python alone no longer counts.
  `install.sh` installs a uv-managed 3.11 if there is none.
- With the plugin, if the guard cannot start, or times out, the command is now
  blocked instead of let through (Claude Code v2.1.295 or newer).
- Native Windows works with the plugin, with Git for Windows. PowerShell
  commands are refused because the guard cannot inspect them; set
  `CLAUDE_CODE_USE_POWERSHELL_TOOL=0` so Claude uses Git Bash. `install.sh`
  still needs macOS, Linux or WSL2.
- The README has a new "Logging in to GitHub" section. When its clone fails,
  `install.sh` now explains how to log in over HTTPS (`gh auth login`, Git
  Credential Manager or a token), use SSH, or install from a ZIP. The
  `curl | sh` one-liner does not work while the repository is private.
- Fixed: with the plugin, approvals could not be recorded. The approve,
  decline and revoke commands Claude shows now work in a plugin project.
- Fixed: the plugin left the approvals and settings unprotected. File edits are
  now checked too, and changes to the project's approval records and
  `.claude/settings*.json`, your `~/.config/package-guard/` and the guard's own
  files are refused.
- Fixed: `/package-guard:setup` could not run. It now shows one command to
  type with a `!` in front.
- Fixed: with no Python 3.11 on the machine, the guard's error kept Claude from
  finishing its turn, over and over. It now fails the normal way and says
  clearly to run `uv python install 3.11`.
- Fixed: `uv` in `~/.local/bin` was missed when Claude Code started from the
  macOS dock.

## v1.8.7

- A refused package manager (pnpm, yarn, bun) could slip past the guard when
  a flag with a value came before the command word, as in
  `pnpm -C list add evil`. Only the word right after the manager counts now,
  and any other flag in front of it is refused. A bare `--version` or
  `--help` still works.
- `env` for a refused manager is now refused, and so are `config set`,
  `config delete` and `config edit`. These could point the registry somewhere
  else or download Node. Only `config get` and `config list` are still
  allowed.
- `bunx`, `pnpx`, `pnx` and `yarnpkg` are now recognised and refused. They
  download and run packages, so use `npx` instead, which the guard reviews.
- `corepack` is now refused, apart from `corepack --version` and
  `corepack --help`. It downloads package managers, and `corepack use` installs
  a project's dependencies with no review. Fetching corepack itself through
  `npx` or `npm exec` is refused too.
- Command names are matched in any letter case, and with a Windows `.cmd`,
  `.bat` or `.ps1` ending, wherever that makes the guard stricter. `NPM
  install x` is now reviewed like `npm install x`.
- Look-alikes are not given a free pass: `Echo` is not treated as the
  harmless built-in `echo`.

## v1.8.6

- The approval prompt is short: one line per package, with more lines only
  for something you should weigh. Six well-known packages fit in about a
  dozen lines instead of eighty.
- The prompt speaks plain words. It says which kind it is ("approve 6
  recommended packages", "1 package needs your decision", "1 package NOT
  recommended"), gives each reason as a short phrase ("published 2 days ago",
  "few users (800 downloads a week)", "its source repository could not be
  confirmed"), and ends a package that needs your decision with Claude's
  suggestion ("Claude suggests: use pypi:django@6.1.1 instead"). For the
  recommended ones a "Why" line says what held for all of them: from the
  official registry, first published over a year ago, widely used, no known
  vulnerabilities or malware reports (checked today), nothing runs while
  installing. `cli.py show` keeps the technical detail.
- Recommended packages are approved first, on one prompt. Packages the
  vetter leaves to your judgement come after, on a prompt of their own,
  once Claude has told you in one line each what it suggests. An approve
  that mixes the two is refused, and the message names the two commands to
  run instead.
- A package the vetter does not recommend, or whose name is one letter from
  a far more popular one, gets a prompt of its own: an approve that mixes it
  with other packages is refused. One prompt holds at most 12 packages.
- When the guard refuses an approve (no vetter verdict yet, an id it cannot
  use), the message now starts with `PACKAGE_GUARD_CLI_REFUSED`. Before, it
  started with "Package Guard:", and Claude took it for a block from
  somewhere else and stopped instead of waiting for the vetter.
- Installing from a subfolder reviews the project npm or uv actually
  installs: the nearest `package.json` or `pyproject.toml` above the folder,
  or the uv workspace it belongs to. Before, `npm ci` or `uv sync --locked`
  run in a folder without a manifest of its own was let through unreviewed.
  An outside environment named from a subfolder is remembered for its
  project, and a path into `.claude/` is refused in any letter case.
- When the project has no `package.json` or `pyproject.toml` of its own,
  npm and uv go on looking in the folders above it, and install whatever
  project they find there. That install is now refused, naming the folder,
  with `npm init -y` or `uv init --no-workspace` to give the project its
  own manifest. The same holds for a workspace above the project that
  takes it as a member.
- Running the vetter again cannot soften its verdict. Once it says "do not
  recommend", "needs review" or "lookalike" on complete evidence, a later
  report can only keep or tighten that, and the prompt and the one-package
  rule use the stricter answer. A rerun after a network failure still
  replaces a verdict given on partial evidence.
- For a `uv` command in a project that names no Python, the guard asks uv
  which interpreter it would use before judging the wheels. When the guard
  had to assume the interpreter, the prompt says "wheel for CPython 3.X
  (assumed interpreter)" instead of "no install-time code".
- Fewer well-known packages are sent for research. numpy, pandas, duckdb,
  structlog, vite, prettier and similar packages now pass the guard's own
  checks: repository links in any spelling, `setup.py` and monorepo
  projects, license expressions, fresh releases that are signed by the same
  publisher, and npm trusted publishing are all read correctly. The license
  is shown, never a reason to hold a package back.
- `uv` environments outside the project work: `UV_PROJECT_ENVIRONMENT`,
  `UV_LINK_MODE`, `UV_CACHE_DIR` and other location settings are allowed,
  and the guard checks that environment like `.venv`. Settings that change
  where packages come from are still refused, and the message says why.
- Very large npm packages, such as `@prisma/client`, are reviewed instead of
  failing with "response too large". Their release history is unknown, so
  they always go to the vetter and to you.
- A single network timeout or dropped connection no longer fails a review
  or an approval; the guard retries once.
- When a build backend such as `uv_build>=0.9,<0.10` is not pinned, the
  message names the exact version to write and says the edit is allowed.
- A fresh npm release skips the vetter only when it comes from the same
  trusted-publisher setup as the last release at least a week old, is
  signed, keeps the same repository, and adds no install script and no
  new or non-registry dependency. Anything else goes to the vetter.
- Commands that used to slip past the guard are now caught: `X+=1` and
  line-continued prefixes before an install, wrappers such as `nice`,
  `timeout` and `env -S`, and npm flag values that start with `-`
  (`--save=--registry=...`). Setting `HOME`, `PREFIX`, `XDG_CONFIG_HOME`,
  `CONDA_PREFIX` or `UV_PYTHON` on a package command, or `set -a` before
  one, is refused.
- More commands that hid an install are refused, and each message says what
  to run instead:
  - a command that writes `package.json`, a lockfile, `.npmrc`, `uv.toml`, a
    requirements file or another installer setting and then installs: run
    the write and the install as separate commands. `ln -s` beside an
    install is refused the same way;
  - an install behind a tool the guard does not know (`flock`, `script`,
    `mise exec`, `direnv exec`), behind a command name held in a variable
    or substitution (`$C install x`, `$(command -v npm) install x`), inside
    `$(...)`, backticks or `<(...)`, piped or fed to a shell
    (`echo '...' | bash`, `bash <<EOF`), or run by `uv run`;
  - `env -S` text with a `\` or a `$`, which env rewrites before it runs;
  - an install after `source`, `eval`, `read`, `for NAME in`, `printf -v` or
    `export $(...)`, which can set the variables npm, pip and uv read: run
    the package command on its own. For a virtualenv, call `.venv/bin/pip`
    instead of activating it.

  `gtimeout`, `genv` and `builtin` are read like `timeout`, `env` and a
  plain command, so installs behind them are reviewed as usual.
- `uv venv --seed` with an index, find-links or mirror flag (`--index-url`,
  `--default-index`, `--extra-index-url`, `--index`, `--find-links`, `-i`,
  `-f`, `--python-install-mirror`) is refused: `--seed` installs pip from
  that location. `uv venv`, `uv venv .venv --python 3.12` and `uv venv --seed`
  are unchanged. Short options bundled with others (`-qi URL`) are now read
  as uv reads them on `uv build`, `uv sync`, `uv run` and `uv pip sync`,
  `--allow-insecure-host` is refused after the verb on `uv sync`, `uv build`
  and `uv pip sync`, and `uv venv --directory` or `--project` is refused like
  the same flags on `uv sync`.
- `uv sync` and `uv run` count as locked only with `--locked`, `--frozen`
  or `UV_LOCKED=1` written on the same command; an earlier `export` no
  longer counts. `uv version 1.2.3` and `uv version --bump` are reviewed
  like `uv sync`, because they re-lock and sync.
- Commands that install nothing are no longer refused: `uv --version`,
  `npm init -y --init-type=module` and the other `npm init` settings, and
  `npm install --no-bin-links` for folders that cannot hold symlinks.
- `cli.py show` prints everything the prompt leaves out, refreshed.

## v1.8.5

- Package Guard reads a vetter's report on current Claude Code builds, which
  deliver it as a queued message. Before this, approvals of packages that
  needed the vetter were refused.

## v1.8.4

- The README lists three ways to clone: SSH key, HTTPS login or `gh`. `gh` is
  no longer presented as required.

## v1.8.3

- The README asks for `gh auth setup-git` once, so the upgrade's `git pull`
  can use your `gh` login, and covers two clone failures in Troubleshooting.

## v1.8.2

- Install and upgrade use the same two commands: `gh repo clone` on the first
  run, `git pull` after that. A private repository now works with your
  existing `gh` login.
- The branch is now `main`.
- The installer and `--check` print the installed version.
- The README lists what you need before installing, what the install adds to
  your project, and where to send feedback.

## v1.8.1

First release from this repository.

- Every `npm`, `npx`, `pip` and `uv` command that would fetch a package is
  stopped until you approve the exact version at one permission prompt.
- Established packages are approved on the guard's own evidence; unknown ones
  are researched by a read-only subagent first.
- Manifests and lockfiles are gated: `npm install`, `npm ci`, `pip install -r`,
  `uv sync`, `uv add` and `uv run` install only approved versions, and every
  package in a lockfile is checked against OSV before the install.
- Install scripts are followed: a lifecycle script that installs something
  unapproved, or runs a script file the guard cannot read, is refused unless
  scripts are off (`--ignore-scripts`).
- Package sources are pinned to the official npm and PyPI registries; other
  registries, git, URL and path sources are refused.
- Claude cannot edit the guard, its approvals or `.claude/settings.json`, and
  cannot run git commands that would change them.
- Packages that reach disk without approval are reported after the command.
- Optional: `PG_SANDBOX=1` turns on the Claude Code sandbox to protect the
  guard's files from every command, with the network left open.
