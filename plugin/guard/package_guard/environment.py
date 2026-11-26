"""The bench's environment: dev or test, and which bench commands Claude may run in it.

    test  the default: a bench several developers share (a test server's one bench
          and site). Claude runs no `bench` or frappe command at all, read-only
          ones included; each refusal names the command for the developer to run.
    dev   a bench one developer owns (meant for an `sbx` VM), declared by that
          developer with `pg env dev`. Claude runs bench and frappe commands as
          usual, except the destructive ones.

The destructive commands (`DESTRUCTIVE`) delete or overwrite a site's data, a site's
app set or a bench's files. They are refused in every environment.

The declaration is one file, `.claude/package-guard/.environment.local.json`:
gitignored, so it stays with this bench on this machine and is never committed (a
project cloned onto the test server must not carry a `dev` there). It has no
expiry: a `dev` that lapsed mid-session would start refusing every bench command.
A file that is absent, unreadable, malformed or from a future schema reads as test.

Only the guard CLI writes it (`cli.py env`), and the hook lets Claude run only
`env` (show) and `env test`; `env dev` is the human's, typed in their own terminal
behind a confirmation the CLI reads from a TTY. No mode changes any of this: the
hook decides the environment before the mode, beside its self-protection, so
`pg off` turns off package checks and leaves a shared bench protected.

Standard library only.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import store  # noqa: E402

ENVIRONMENTS = ("dev", "test")
DEFAULT = "test"
SCHEMA_VERSION = 1
LOCAL_FILE = ".environment.local.json"

# Verb -> what it does. Read from frappe/commands/site.py and bench/commands/*.py;
# a verb is matched after bench's group options (`--site x`), as bench reads them.
DESTRUCTIVE = {
    "drop-site": "deletes a site and its database",
    "uninstall-app": "removes an app and its data from a site",
    "install-app": "adds an app to a site and runs its install hooks",
    "trim-database": "drops the tables no DocType uses",
    "trim-tables": "drops the columns no field uses",
    "reinstall": "wipes the site's database and installs it fresh",
    "restore": "overwrites the site's database from a backup",
    "partial-restore": "overwrites tables of the site's database from a backup",
    "remove-from-installed-apps": "removes an app from the site's record of installed apps",
    "drop": "deletes a bench folder",
    "remove-app": "deletes an app from the bench",
    "remove": "deletes an app from the bench",
    "rm": "deletes an app from the bench",
}
# `new-site` is destructive only with --force, which replaces a site of the same name.
_FORCE_REPLACES = {"new-site": "replaces an existing site of the same name"}


class Environment(NamedTuple):
    name: str                   # dev | test
    declared: bool              # False: nothing was declared, so it is the default
    set_by: str | None = None
    set_at: str | None = None
    problem: str | None = None  # the file could not be read, so it reads as test


def local_path(root) -> Path:
    return store.guard_dir(Path(root)) / LOCAL_FILE


def effective(root) -> Environment:
    """This bench's environment. Every failure reads as test."""
    path = local_path(root)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return Environment(DEFAULT, False)
    except OSError as exc:
        return Environment(DEFAULT, False, problem=f"{path.name} is unreadable ({exc.__class__.__name__})")
    try:
        data = json.loads(text)
    except ValueError:
        return Environment(DEFAULT, False, problem=f"{path.name} is not valid JSON")
    if not isinstance(data, dict):
        return Environment(DEFAULT, False, problem=f"{path.name} is not a JSON object")
    if data.get("schema_version") != SCHEMA_VERSION:
        return Environment(DEFAULT, False,
                           problem=f"{path.name} has schema_version {data.get('schema_version')!r}")
    name = data.get("environment")
    if name not in ENVIRONMENTS:
        return Environment(DEFAULT, False, problem=f"{path.name} names an unknown environment {name!r}")
    return Environment(name, True, data.get("set_by"), data.get("set_at"))


def _who() -> str:
    for key in ("USER", "USERNAME", "LOGNAME"):
        if os.environ.get(key):
            return os.environ[key]
    return "unknown"


def set_environment(root, name: str, now=None) -> Environment:
    """Write the declaration. The CLI is the only caller."""
    if name not in ENVIRONMENTS:
        raise ValueError(f"unknown environment {name!r}")
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    store._atomic_write_json(local_path(root), {
        "schema_version": SCHEMA_VERSION,
        "environment": name,
        "set_at": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "set_by": _who(),
    })
    return effective(root)


def not_ignored(root) -> str | None:
    """The file's project-relative path when the project is a git work tree whose ignore
    rules do not cover it (a project set up before the installer listed it), else None.
    Without git, or outside a work tree, there is nothing to commit it to."""
    relative = local_path(root).relative_to(Path(root)).as_posix()
    try:
        done = subprocess.run(["git", "-C", str(root), "check-ignore", "-q", "--no-index", relative],
                              capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return relative if done.returncode == 1 else None


def describe(current: Environment) -> str:
    if current.problem:
        return (f"This bench is in the test environment: {current.problem}, so it reads as test. "
                "Claude runs no bench or frappe command here.")
    if current.name == "dev":
        by = f", declared by {current.set_by} at {current.set_at}" if current.set_by else ""
        return (f"This bench is in the dev environment{by}. Claude runs bench and frappe commands, "
                "except the destructive ones.")
    how = "declared" if current.declared else "the default; nothing was declared"
    return (f"This bench is in the test environment ({how}). Claude runs no bench or frappe "
            "command here.")


def _after_group_options(call) -> list:
    """The words of a bench call from its verb on: bench's group options (`--site x`,
    `-v`) skipped as bench_table reads them."""
    import bench_table
    return bench_table._after_group_flags(list(call))


def destructive(call) -> tuple[str, str] | None:
    """(verb, what it does) when the words after `bench` run a destructive command."""
    words = _after_group_options(call)
    if not words:
        return None
    verb, args = words[0], words[1:]
    if verb in DESTRUCTIVE:
        return verb, DESTRUCTIVE[verb]
    if verb in _FORCE_REPLACES and any(a == "--force" or a.startswith("--force=") for a in args):
        return f"{verb} --force", _FORCE_REPLACES[verb]
    return None
