#!/usr/bin/env python3
# /// script
# requires-python = "==3.11.*"
# ///
"""Package Guard — Claude Code SessionStart hook: the session notice.

Prints one short paragraph that Claude Code adds to the agent's context on
startup, resume, clear and compact: the mode in force, and, unless
the guard is off, that installs are checked and that the `package-guard` skill
is loaded before dependency work. It states no rule of the protocol; the skill
does. The guard writes nothing into the project's CLAUDE.md, so
this is the only thing that tells the agent the mode before its first command.

Not a gate. It always exits 0 and prints nothing on any failure: a
SessionStart hook must never stop a session from starting. `run.sh` is given 0
as its no-runner code for the same reason, so a first plugin session, before
`provision.sh` has set up Python 3.11, simply has no notice.

Standard library only.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

if sys.version_info < (3, 11):
    sys.exit(0)

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import mode as pg_mode  # noqa: E402
    import store  # noqa: E402
except Exception:  # noqa: BLE001 - never stop a session from starting
    sys.exit(0)

CHECKED = (
    "It checks every package install in this project, and a new package needs the "
    "user's approval. Load the `package-guard` skill before any dependency work."
)
WARN = (
    "It checks every package install and warns instead of blocking. Load the "
    "`package-guard` skill before any dependency work and follow it anyway."
)
OFF = "Package installs are not checked. Only the user changes the mode; do not try to."


MAX_MODE_LINE = 300


def render(current) -> str:
    """The notice for a mode (`mode.Mode`). One paragraph, no protocol rules.

    The mode line carries a reason a person typed, and a committed mode file
    can hold any text, so it is flattened to one line and capped: the notice
    must stay a notice whatever the file says.
    """
    tail = {"enforce": CHECKED, "warn": WARN, "off": OFF}.get(current.mode, CHECKED)
    line = " ".join(pg_mode.describe(current).split())
    if len(line) > MAX_MODE_LINE:
        line = line[:MAX_MODE_LINE - 1].rstrip() + "\u2026"
    return f"{line} {tail}"


def main() -> int:
    try:
        sys.stdin.read()
        root = store.project_root(__file__)
        text = render(pg_mode.effective(root))
        gap = store.plugin_sandbox_gap(root)
        if gap:
            text = f"{text} {gap}"
    except Exception:  # noqa: BLE001 - see the module docstring
        return 0
    try:
        print(text, flush=True)
    except Exception:  # noqa: BLE001 - the reader closed the pipe
        # Point stdout at the null device, so the interpreter's own flush on the
        # way out succeeds instead of turning the exit code into 120.
        try:
            null = os.open(os.devnull, os.O_WRONLY)
            os.dup2(null, sys.stdout.fileno())
        except Exception:  # noqa: BLE001
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
