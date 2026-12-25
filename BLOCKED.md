# Claude was stopped: what now

When Package Guard stops a command, nothing was installed. Claude Code may show
the message in red, as a hook error: that does not mean something broke. Most
messages are written for Claude, and Claude acts on them; the last column says
what is left for you. The guard's messages start with `PACKAGE_GUARD_` or
`Package Guard`, and its own commands' errors with `error:` (such as
`error: no proposal was written`). A refusal that starts with none of these did
not come from the guard.

Not sure whether the guard is working at all? Type `/package-guard:doctor` in Claude
Code (plugin installs).

## The messages

| The message starts with | What it means | What you do |
|---|---|---|
| `PACKAGE_GUARD_REVIEW_REQUIRED` | A package needs your approval. | Answer the approval prompt Claude shows you. |
| `PACKAGE_GUARD_PIN_APPROVED` | You approved this package already; Claude has to name its exact version. | Nothing. |
| `PACKAGE_GUARD_DECLINED` | You declined this exact version before. | Nothing, or tell Claude what to use instead. Only you can reverse a decline, at a prompt. |
| `PACKAGE_GUARD_DENIED` | Known malware, or another finding no approval can override. | Let Claude find another package or version. If it names one you approved, say yes to the `revoke` prompt. |
| `PACKAGE_GUARD_UNSUPPORTED` | A form the guard does not allow, such as `bun build` or a PowerShell command. The message names what to run instead. | Usually nothing: Claude runs the other form. Read it when it says to tell you. |
| `PACKAGE_GUARD_MANIFEST_UNPINNED` | A manifest lists a version range; the guard approves exact versions only. | Nothing: Claude pins it with the command the message names. |
| `PACKAGE_GUARD_REVIEW_BUDGET` | The guard ran out of time before deciding: a slow registry, or a very long line. | Nothing: Claude runs it again. If it keeps happening, check your network. |
| `PACKAGE_GUARD_ERROR` | The registries or `api.osv.dev` could not be reached; or a lockfile, a manifest or the guard's own state could not be read; or the guard failed inside. | For a network message, check your network or proxy. Otherwise the message names the file or the failure: [tell the maintainer](#telling-the-maintainer). |
| `PACKAGE_GUARD_UNREVIEWED_ON_DISK` | A package is installed that nobody approved: the guard found it on disk, not in a command. | Approve it at the prompt once Claude opens its review, or let Claude remove it. On a shared bench, review it or ask whoever installed it; do not have Claude remove what may be a colleague's. |
| `PACKAGE_GUARD_PENDING_REVIEWS` | Not a refused command: at the end of its turn, Claude still had reviews open. | Answer the question or prompt Claude gives you. |
| `PACKAGE_GUARD_CLI_REFUSED` | Claude ran a guard command in a form the guard does not accept. | Nothing: Claude runs it exactly as printed. |
| `PACKAGE_GUARD_MODE_HUMAN_ONLY` | Claude tried to turn the guard off or to `warn`. | If you want that, run the command it shows yourself ([below](#turning-the-guard-off-and-on)). |
| `PACKAGE_GUARD_BENCH_HUMAN_ONLY` | A bench command Claude may not run: the bench is `test`, the command changes a site's data, or it declares the bench `dev`. | Run the command it shows yourself; the guard does not check a command you run. Or declare your own bench `dev` ([dev or test](FRAPPE.md#dev-or-test)). |
| `PACKAGE_GUARD_BASELINE_HUMAN_ONLY` | A bench step only you may take, such as turning owner trust on. | Run the command it shows, in your own terminal. |
| `PACKAGE_GUARD_BASELINE_REQUIRED` | A bench app is not covered by an approved baseline, or its daily malware check is due. | Usually nothing: Claude plans the app or runs `audit`. Approve the plan of an app from outside Frappe. A plan that stops on the Python version: [below](#a-plan-stops-on-the-python-version). |
| `PACKAGE_GUARD_BENCH_CONFIG` | The guard's installer files for the bench are missing, or differ from what the baselines call for; or a bench command left something wrong. | Answer the `bench-config apply` prompt, or fix what it lists and let Claude check again. |

A refusal looks wrong? Ask Claude to show you the review (`cli.py show
<review-id>`), and [tell the maintainer](#telling-the-maintainer).

## A plan stops on the Python version

A known problem, to be fixed. With Frappe at v15.128.0, the first plan of ERPNext
on a bench with no ERPNext baseline yet can stop with "resolve alone, but not in
one Python environment ... which no baseline can fix": the plan was made for an
older Python than the bench's. Claude is told to run the same plan once more with
the bench's own Python version added (`--python-version 3.11` on a Python 3.11
bench), and no other version. You see the first plan stop and a second plan of
the same app; with owner trust on, it asks you nothing. If the second
plan stops too, Claude tells you: [tell the maintainer](#telling-the-maintainer).

## uv is missing

Every Bash command is blocked (with the plugin, every file edit too), and the
message names `uv`: "Package Guard needs uv, installed once" at the start of a
session (the plugin), or "Package Guard: no runner found. Needs uv on PATH". Install `uv` from
<https://docs.astral.sh/uv/> (the message prints the command), then start a new
session.

"no runner found. uv is on PATH but finds no Python 3.11": run
`uv python install 3.11` in a terminal, then start a new session.

## A prompt never appeared

1. **Was Claude started in the folder where the guard is installed?** A guard
   installed from files is active only for a session started there: a session
   started in a subfolder, or in `apps/<app>` of a bench, has no guard and no
   warning. With the file install, `/hooks` in Claude Code must list
   `PreToolUse` → `Bash`; if it does not, restart Claude Code in the project folder.
2. **You approved that exact version before**, in this project, or a teammate did
   and you pulled `vetted.json`. It installs with no prompt.
3. **On a bench, Frappe's own release is covered.** The guard approves Frappe's
   own packages itself; Claude tells you in one line which app and release.
4. **The guard is off or warning.** Ask Claude "is the guard on?".
5. **The guard gave no answer, and Claude Code decided.** An approved install with
   something else on the line (`CI=1 npm install …`), `env/bin/python -m pip
   install` after your approval, and some unusual shell spellings of a command get
   no answer from the guard: Claude Code's own permission rules decide, and in Auto
   Mode they do not ask you. What the guard finds on disk unapproved is reported
   afterwards.
6. **On a `test` bench, you ran the bench command yourself.** The guard does not
   check it; what it installed unapproved is reported afterwards.

## Other problems

| Symptom | Fix |
|---|---|
| Two guards run, and approvals never complete | The project has the file install and the plugin. Run `/package-guard:setup` in the project once (on a bench, at the bench root): it removes the file install and keeps your approvals. On a bench: [Which install](FRAPPE.md#which-install) |
| Claude cannot use PowerShell | The guard refuses PowerShell. Set `CLAUDE_CODE_USE_POWERSHELL_TOOL=0` under `env` in your user settings |
| A guard command fails with one line, `error: could not use <file>` | It ran inside Claude Code's sandbox. Type the `! ...` command the line ends with |
| A line starting `Package Guard:` names a package in a shared cache such as `~/.npm/_npx` | Nothing is blocked: another project or your own terminal put it there. The line says how to remove it |

More rows: [Troubleshooting](DETAILS.md#troubleshooting).

## Turning the guard off and on

Only you can turn the guard off or to `warn`, in your own terminal, not with `!`
inside Claude Code. Claude can show whether it is on and turn it back on. The
commands: [Turning it off](README.md#turning-it-off).

## Telling the maintainer

Send the maintainer the exact command Claude ran and the whole message, as text.
With a file install, add the `installed v…` line that the
[check](DETAILS.md#fallback-install-from-files) prints. Or open an issue at
https://github.com/Fefar-AT/package-guard/issues.
