# Package Guard for your team: one page

Package Guard checks the packages **Claude** installs. It does not check what you
type in your own terminal, and it does not run in CI.

**Keeping it on is your choice.** We suggest you leave it on: it catches misspelled
package names, known malware and known vulnerabilities before they reach your
machine. When it is in your way, turn it off for as long as you need.

## Day to day

| You see | What it is | What you do |
|---|---|---|
| A prompt that starts with `Package Guard —` | Claude wants to install a package that is new to this project | Read the names and the `Why:` line. Yes if you meant that package, no if not |
| `NOT recommended` | The guard found a reason for doubt, and says which | Ask Claude for another package. You can still approve it if you know why it is safe |
| A permission prompt without `Package Guard` in it | Claude Code's own question about a command | Nothing to do with the guard. Answer as usual |
| A red message that starts with `PACKAGE_GUARD_` | Claude was stopped before anything was installed | Usually nothing: Claude tries the right way. If it does not, see [BLOCKED.md](BLOCKED.md) |
| Claude asks you to type a line that starts with `!` | The `!` runs that one command as you, inside Claude Code | Read it, then type it with the `!` |

A yes covers one exact version, in this project. Commit
`.claude/package-guard/vetted.json`, and your teammates are not asked about it again.

## Is it on?

Type `/package-guard:doctor` in Claude Code. It says whether the guard is checking
installs and names the fix for anything that is wrong.

With a guard installed from files, run `/hooks` in Claude Code: `PreToolUse` must list the
guard. `sh .claude/hooks/package_guard/pg status` in a terminal shows the mode and checks
the setup, but it cannot tell whether an open session has loaded the guard.

## Turning it off and on

- **Off:** ask Claude "turn Package Guard off for 8 hours". Claude may not do it
  itself; it shows you the command. Paste it into a separate terminal window, not
  after a `!`. The guard comes back on by itself when the time is over.
- **On again sooner:** ask Claude "turn Package Guard back on".
- Turning it off this way applies to you, in this project. Adding `--team` turns it
  off for everyone, so talk to your team first.
- What was installed while it was off is reviewed or removed once it is back on.
  Until then, package commands stay blocked.

Avoid turning it off with `disableAllHooks` in Claude's settings: that also stops
every other hook you have, never comes back on by itself, and is easy to forget.

## On a Frappe bench

A bench is `test` until you say otherwise. Declare it `dev` only if the bench is
yours alone. See [dev or test](FRAPPE.md#dev-or-test).
