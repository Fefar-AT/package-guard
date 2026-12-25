---
name: doctor
description: >-
  Check whether Package Guard is working in this project and say how to fix what is not:
  /package-guard:doctor. Use when the user asks if Package Guard is on, working, set up or
  broken, or why a package installed with no prompt.
---

# Package Guard doctor

Two commands, run one at a time with the Bash tool. Both change nothing. Replace `<project>`
with the absolute path of the project root, the directory Claude Code was started in. If a
path holds any character other than letters, digits and `/ . _ -`, put it in single quotes;
otherwise add no quotes.

1. **Is the hook running?** The extra word at the end is deliberate: a running hook always
   refuses this line.

   ```
   uv run --no-project --no-config --no-python-downloads ${CLAUDE_PLUGIN_ROOT}/guard/package_guard/cli.py status --root <project> hook-check
   ```

   - The result contains `PACKAGE_GUARD_`: the hook is running. This refusal is the
     expected answer, not a problem, and nobody tried to turn the guard down.
   - The result is `error: status takes no options`: the hook is **not** running in this
     session. Packages are not checked.
   - The text holds `Package Guard:` with a failure, such as `no runner found`: the hook is running
     but cannot work, so it blocks commands. Pass on the fix the message prints and skip step 2.
   - Anything else (the user said no, `uv` was not found): say that this check gave no answer.

   Never test the guard with a real install command: if the hook is off, the package is
   installed.

2. **What is set up?**

   ```
   uv run --no-project --no-config --no-python-downloads ${CLAUDE_PLUGIN_ROOT}/guard/package_guard/cli.py status --root <project>
   ```

   The first line is the mode. Under `Health check:`, `ok` is fine, `note` is a fact or
   someone's choice, and `FIX` needs the action the line names. If this command is refused
   too, the hook is running: quote the reason it gives.

If the two disagree, step 1 is right: it tested this session, while step 2 only read files. An
organization can keep the guard running whatever a person's settings say.

## Tell the user

Start with one plain sentence: the guard is checking installs, only warning, turned off, or not
running. It checks installs only when the hook runs **and** the mode is ENFORCE. Then
one line for each `FIX` and each `note` that explains a guard that is off, with what to do. Leave out
the `ok` lines.

Whether to keep the guard on is the user's choice. State what is off and how to turn it back
on; do not argue for it, and change no setting yourself.

If the hook is not running, do not suggest the `on` command: it changes only the mode, which does
nothing without the hook. Give the fix the `note` names. If no line says why, the likely causes
are a session started with a flag that turns hooks off, or a plugin installed after the session
started: suggest restarting Claude Code without such a flag.
