"""What `cli.py status` says about whether the guard can work in this project.

Read-only and offline: it reads settings and state files, writes nothing, starts no
program, and never raises. A choice a person made (hooks off, plugin off) is stated as
a fact, not as a fault: each developer decides whether the guard runs for them.

What it cannot know is whether Claude Code called the hook in this session: a flag given
when Claude Code was started, or an organization's settings, are not in these files.
The doctor skill settles that with a command the hook always refuses.

Standard library only.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import store  # noqa: E402

OK, NOTE, FIX = "ok", "note", "FIX"
PLUGIN_PREFIX = "package-guard@"


def _object(path: Path):
    """(the JSON object, or {}; what is wrong with the file, or None). A missing file is fine."""
    try:
        value = json.loads(store.read_regular(path))
    except FileNotFoundError:
        return {}, None
    except (OSError, ValueError, RecursionError):
        return {}, "cannot be read as a JSON file"
    return (value, None) if isinstance(value, dict) else ({}, "is not a JSON object")


def _user_settings() -> Path:
    config = os.environ.get("CLAUDE_CONFIG_DIR")
    return (Path(config) if config else Path.home() / ".claude") / "settings.json"


def _settings(root: Path):
    """[(name to show, path)], the one that wins first."""
    return [(".claude/settings.local.json", root / ".claude" / "settings.local.json"),
            (".claude/settings.json", root / ".claude" / "settings.json"),
            ("your own Claude settings.json", _user_settings())]


def _setup_command() -> str:
    return "run /package-guard:setup" if store.plugin_mode() else "run the installer again"


def _sees_bash(matcher) -> bool | None:
    """Whether a hook entry with this matcher runs before a Bash command; None: cannot tell. No
    matcher sees every tool. A pattern is not matched: a cloned project's file chose it, and
    matching with it could take for ever."""
    if matcher is None or matcher in ("", "*", ".*"):
        return True
    if not isinstance(matcher, str):
        return False
    if "Bash" in (name.strip() for name in matcher.split("|")):
        return True
    return False if re.fullmatch(r"[\w |-]*", matcher) else None


def _guard_hook_registered(data: dict) -> bool | None:
    """Whether this settings file runs a file install's hook before a Bash command; None: it
    registers the hook with a pattern this check does not read."""
    hooks = data.get("hooks")
    entries = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
    answer = False
    for entry in entries if isinstance(entries, list) else ():
        sees = _sees_bash(entry.get("matcher")) if isinstance(entry, dict) else False
        if sees is False:
            continue
        inner = entry.get("hooks")
        for hook in inner if isinstance(inner, list) else ():
            command = hook.get("command") if isinstance(hook, dict) else None
            if isinstance(command, str) and "hooks/package_guard/hook.py" in command:
                if sees:
                    return True
                answer = None
    return answer


def _settings_rows(root: Path):
    read, broken = [], False
    for name, path in _settings(root):
        data, problem = _object(path)
        if problem:
            broken = True
            yield FIX, f"{name} {problem}, so Claude Code may ignore it: correct the file"
        read.append((name, data))
    hooks = next(((name, data["disableAllHooks"]) for name, data in read
                  if isinstance(data.get("disableAllHooks"), bool)), None)
    if hooks and hooks[1]:
        yield NOTE, (f"hooks are turned off by \"disableAllHooks\" in {hooks[0]}, so the guard checks "
                     "nothing, unless your organization requires the plugin. If you did not mean "
                     "that, remove the line and restart Claude Code")
    elif not broken:
        yield OK, "your settings files and this project's do not turn hooks off"
    answers = [_guard_hook_registered(data) for _name, data in read]
    registered = any(answer is not False for answer in answers)
    if store.plugin_mode():
        if registered:
            yield FIX, ("an older copy of the guard is installed in this project beside the plugin, "
                        "so two guards run: run /package-guard:setup")
        yield from _plugin_rows(read)
    elif any(value for _name, value in _plugins(read).values()):
        if registered:
            yield FIX, ("the plugin is turned on beside this copy of the guard, so two guards run and "
                        "refuse each other's commands: run /package-guard:setup")
        else:
            yield NOTE, ("the plugin guards this project, and this copy of the guard is left over: "
                         "run /package-guard:setup to remove it")
    elif any(answers):
        yield OK, "the guard's hook is registered (run /hooks in Claude Code to see that it is loaded)"
    elif registered:
        yield NOTE, ("the guard's hook is registered with a matcher this check cannot tell covers Bash: "
                     "run /hooks in Claude Code, where PreToolUse must list it for Bash")
    elif not broken:
        yield FIX, ("no settings file registers the guard's hook for Bash commands, so it checks "
                    "nothing: run the installer again and restart Claude Code")


def _plugins(read) -> dict:
    """{plugin id: (settings file, on or off)}. Each `package-guard@<marketplace>` is its own
    plugin; the nearest file that names one wins."""
    found = {}
    for name, data in read:
        enabled = data.get("enabledPlugins")
        for key, value in enabled.items() if isinstance(enabled, dict) else ():
            if key.startswith(PLUGIN_PREFIX) and isinstance(value, bool):
                found.setdefault(key, (name, value))
    return found


def _plugin_rows(read):
    found = _plugins(read)
    on = [name for name, value in found.values() if value]
    if len(on) > 1:
        yield FIX, (f"the plugin is turned on from {len(on)} marketplaces, so two guards run and refuse "
                    "each other's commands: keep one in /plugin and restart Claude Code")
    elif on:
        yield OK, f"the plugin is turned on in {on[0]}" + (
            " (shared with the team once committed)" if on[0] == ".claude/settings.json" else
            " (for you only)")
    elif found:
        name = next(iter(found.values()))[0]
        yield NOTE, (f"the plugin is turned off in {name}, so the guard checks nothing, unless your "
                     "organization requires the plugin. If you did not mean that, turn it on in "
                     "/plugin and restart Claude Code")
    else:
        yield NOTE, ("no settings file turns the plugin on: it comes from your organization or a "
                     "command-line flag")


def _install_rows(root: Path):
    missing, broken = [], False
    for path, load in ((store.vetted_path(root), store.load_vetted),
                       (store.declined_path(root), store.load_declined)):
        _data, problem = _object(path)
        if not problem and not path.is_file():
            missing.append(path.name)
            continue
        if not problem:
            try:
                load(root)
            except store.StoreError:
                problem = "has an unexpected shape"
        if problem:
            broken = True
            yield FIX, (f".claude/package-guard/{path.name} {problem}, so package commands are "
                        "blocked: restore it from git")
    if missing:
        yield FIX, f"setup has not been done here ({', '.join(missing)} missing): {_setup_command()}"
    elif not broken:
        yield OK, "setup is done: the approval records are here"


def _runner_rows(_root: Path):
    if shutil.which("uv"):
        yield OK, "uv is installed"
    elif shutil.which("uv", path=str(Path.home() / ".local" / "bin")):
        # The hooks look there too (run.sh); a command Claude types does not.
        yield NOTE, ("uv is in ~/.local/bin, which is not on PATH: the hook finds it, but a guard "
                     "command run by Claude may not. Add that folder to PATH")
    else:
        yield FIX, ("uv is not installed, so Claude cannot run the guard's own commands: install it "
                    "from https://docs.astral.sh/uv/ and restart Claude Code")


def _sandbox_rows(root: Path):
    gap = store.plugin_sandbox_gap(root)
    if gap:
        yield FIX, gap


def rows(root) -> list[tuple[str, str]]:
    """[(OK | NOTE | FIX, one line)]. Never raises: a check that fails says so."""
    found = []
    for check in (_settings_rows, _install_rows, _runner_rows, _sandbox_rows):
        try:
            found += list(check(Path(root)))
        except Exception as exc:  # noqa: BLE001 - status must always answer
            found.append((NOTE, f"one check could not run ({exc.__class__.__name__})"))
    return found


def render(root) -> str:
    return "\n".join(["Health check:"] + [f"  {mark:<4}  {text}" for mark, text in rows(root)])
