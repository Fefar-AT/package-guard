# Package Guard on a Frappe bench

For a developer on a Frappe or ERPNext bench. Full reference: [DETAILS](DETAILS.md#frappe--erpnext).

## Before you start

- **Claude Code v2.1.295 or newer**, and **`uv` 0.12.5 or newer**: bench installs
  with `uv`, and an older one stops with "Required uv version `>=0.12.5` does not
  match the running version".
- **Make the bench yourself** (`bench init`): Claude does not run it.
- **Start Claude at the bench root**, the folder with `apps/` and `sites/`. Claude
  Code loads a project's hooks only for a session started in the folder that holds
  `.claude/`: with the file install, a session started in `apps/<app>` or any other
  subfolder has no guard at all, and nothing warns you.

## Which install

One install per bench, never both: with two guards, approvals never complete.

- **The plugin, recommended.** Install it as in the [README](README.md#install),
  but leave `--scope project` out of the command, so the plugin is on for your
  whole machine: a session started in `apps/<app>` is then guarded too, which a
  project-only install at the bench root does not give you. Then run
  `/package-guard:setup` at the bench root. Live Claude sessions ran
  with it on a real bench, in `test` and in `dev`; replayed command by command,
  it decided as the file install did
  ([what ran](DETAILS.md#versions-with-this-release)); and only it guards a session
  started in `apps/<app>`, where bench commands are refused confusingly.
- **From files, at the bench root**, for a machine without the plugin:
  `curl -fsSL https://raw.githubusercontent.com/Fefar-AT/package-guard/release/install.sh | sh -s -- /path/to/frappe-bench`,
  then the steps it prints. If the bench folder is not a git repository, `git add`
  fails: skip the commit step.

The `pg` commands below are the file install's. With the plugin, ask Claude: for a
command only you may run, it shows you the full command.

## dev or test

- **`test`, the default,** is for a bench several developers share. Claude runs no
  `bench` or frappe command there, `bench pip` included: it hands you the exact
  command (run it with `!` or in your terminal). **The guard does not check a
  command you run yourself.** Claude still runs `baseline plan`, `bench-config
  apply` (with your yes) and a package's review ([below](#a-package-in-your-own-app)).
- **`dev`** is for a bench that is yours alone, such as an sbx VM. Claude runs
  `migrate`, `restart`, `build`, `console`, your apps' own bench commands and the
  rest, and the guard checks each install it runs.

Declare `dev` in your own terminal at the bench root with
`sh .claude/hooks/package_guard/pg env dev` (type `dev` to confirm); `pg env` shows
it, `pg env test` undoes it. It stays on this machine, is never committed and does
not expire. Everyone who works in one bench folder shares its approvals and this
setting: never declare `dev` on a bench others use.

## Once per bench

1. Ask Claude to plan a baseline for each app in `apps/` that is not your own, then
   to run `bench-config apply`. A baseline approves an app's packages once per
   release, as one list. Frappe's own apps are approved without asking you; for any
   other app you approve its plan. A plan that stops on the Python version:
   [see here](BLOCKED.md#a-plan-stops-on-the-python-version).
2. Read the `bench-config apply` prompt. It writes the files bench's installs read.
   It may also name version pins or a new app that Claude chose: say no if it names
   one you did not ask for.
3. Then `bench setup requirements` installs. On `dev` Claude runs it and the guard
   checks it. On `test` you run it: a package outside the approved baselines can
   still install, and it is reported afterwards, not stopped.

The first plan of a new Frappe release takes about four minutes. Claude is told to
wait for it, and nothing is asked of you until it ends.

## What you are asked, and when

- **Frappe's own packages: nothing.** The guard approves the packages of Frappe,
  ERPNext, HRMS and the other apps of the `frappe` organisation on GitHub, cloned
  from `github.com/frappe` at a release with their package files unchanged and no
  known malware, and Claude tells you which. To approve them yourself:
  `sh .claude/hooks/package_guard/pg baseline trust off` ([why](DETAILS.md#owner-trust)).
- **An update, on `dev`: one prompt.** After `git pull` or `bench update --pull`,
  ask Claude for `bench setup requirements`: it plans the apps that changed, and you
  answer one `bench-config apply` prompt. Adding or removing an app, or going back
  to an older release, is the same. On `test`, ask Claude to plan the apps that
  changed and run `bench-config apply`, then run the command yourself. A plain
  `bench update` also installs the requirements, unchecked.
- **A new package in your own app: one prompt** (next section).
- **The next day: nothing.** When a baseline's malware check is a day old, Claude
  runs the guard's `audit`, which asks you nothing.

## A package in your own app

**On `dev`**, Claude adds it to the app's own `pyproject.toml` (bench has no add
command), and `bench setup requirements` asks you once to approve it. An exact
version (`tabulate==0.9.0`) costs that one prompt; a version range costs a second,
for `bench-config apply`. A package Frappe already ships (`requests`) is not asked
again at the version Frappe pins. A typo such as `reqeusts` is refused or goes to
review, never straight in. Claude may also put the well-known name in its place
without saying so: read the names in the approval prompt before you answer.

**On `test`**, Claude first opens the package's review with an install the guard
checks (`env/bin/pip install tabulate`), and you answer the approval prompt. Then
it stops: other developers share this env, so Claude does not install. It writes
the approved version into the app's `pyproject.toml` (`tabulate==0.10.0`) and
hands you the exact install command, `env/bin/pip install tabulate==0.10.0`, to run
yourself. Only an approved version is written into the app.

What it pulls in, which install forms pass on your approval, and JavaScript: [Limits](DETAILS.md#limits).

## A new app

`bench new-app` asks for a title, description, publisher, email and licence on
the terminal. Those answers are yours: run these yourself, in your own terminal
at the bench root:

1. `sh .claude/hooks/package_guard/pg bench-config apply --new-app myapp`. It
   refuses a name that is a project on PyPI, or when PyPI cannot be asked: then
   choose another name. If Claude runs this command instead, you get a prompt that
   names the app: allow it only when `myapp` is a new app of yours.
2. `bench new-app myapp`. With `developer_mode` on, run `bench set-config -g
   developer_mode 0` before it and `bench set-config -g developer_mode 1` after it.

Then run `bench-config apply` once more, to list the new app (on `dev`, Claude's
next bench install asks for it). Stopped halfway:
[what to do](DETAILS.md#new-app-stopped-halfway). Asked to create the app while
`developer_mode` is already off, Claude can skip step 1 and leave it half made:
the same link says how to finish it.

An existing app, on `dev`: ask Claude, for example "add ERPNext". `bench get-app`
is refused; Claude clones the app with `git` at a release's exact commit, plans
it, and installs it after your `bench-config apply` prompt.

## What stays yours

Claude never runs these; run them yourself, in your own terminal:

- `bench init`, `get-app`, `update` (except `--requirements`), `switch-to-branch`,
  `setup env`, `migrate-env`, `bench install`, `setup production`, `setup role`.
- On every bench, `dev` included, the commands that change a site's data, such as
  `drop-site`, `reinstall`, `restore` and `install-app`:
  [the full list](DETAILS.md#a-benchs-environment-dev-and-test).
- Declaring a bench `dev`, turning owner trust back on, adding a trusted GitHub
  owner, turning the guard off. Any baseline but Frappe's needs your yes.
