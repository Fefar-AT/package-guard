#!/usr/bin/env python3
# /// script
# requires-python = "==3.11.*"
# ///
"""Install Package Guard into a project, or remove it.

    python3 install.py <project-dir>              install or upgrade
    python3 install.py <project-dir> --sandbox    the same, plus the strict sandbox
    python3 install.py <project-dir> --check      report what is present, change nothing
    python3 install.py <project-dir> --uninstall  remove the guard, keep vetted.json / declined.json
    python3 install.py <project-dir> --plugin     project state only, for the Claude Code plugin
    python3 install.py <project-dir> --plugin --check

Run from a clone of the Package Guard repository; the guard files are copied from
the clone this script lives in. Standard library only -- a tool that
installs a dependency gate must not acquire dependencies. Python 3.11+, the same
floor as the guard; install.sh runs it on 3.11, the guard's pinned interpreter.

What one run does, in the order the README's manual procedure lists:

  1. copies .claude/hooks/package_guard/, .claude/agents/package-vetter.md and
     .claude/skills/package-guard/ (replacing any previous copy, so a re-run is
     an upgrade);
  2. merges the guard's hooks and permissions.deny rules, plus the LOCK_DENY
     rules that lock the guard's own files and, with --sandbox only, the strict
     sandbox block, into .claude/settings.json, keeping every
     unrelated key and never adding an entry that is already there;
  3. writes nothing into CLAUDE.md or AGENTS.md, and removes the
     `## Packages` section an earlier version wrote there when nobody has
     edited it;
  4. seeds .claude/package-guard/ with empty vetted.json / declined.json and
     the reports/.gitignore -- existing state is never touched;
  5. adds the machine-local ignore lines (guard state, the hook's __pycache__) to .gitignore;
  6. adds .gitattributes lines that keep the guard's files LF on a Windows
     checkout -- a CRLF run.sh makes every hook exit 2, which blocks every
     command and traps the Stop hook (Docker Sandboxes on a Windows host
     mounts that checkout straight into the Linux sandbox).

It does not commit; it prints the `git add` and `git commit` that commit exactly what it
changed, the removals of a --plugin migration included. Every step is idempotent, so
re-running is safe and is the upgrade path. Nothing outside <project-dir> is
written.

--plugin is the setup for the Claude Code plugin (`/package-guard:setup` runs it). The
plugin carries the hooks, so this seeds only project state: vetted.json /
declined.json when absent, reports/.gitignore and the .gitignore lines, and removes
an unedited `## Packages` CLAUDE.md section an earlier version wrote. It copies no
hooks and merges no hook entries. A project that already has the file-based install
is migrated: the old hook entries, deny rules and copied code are removed so the
hooks never run twice, and vetted.json / declined.json are kept.

The install never goes through Claude: a Claude session in a guarded project
cannot write .claude/package-guard/ (README step 4 is denied with
PACKAGE_GUARD_UNSUPPORTED by design), so this is the human's command.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

SOURCE = Path(__file__).resolve().parent

HOOK_DIR = Path(".claude/hooks/package_guard")
AGENT_FILE = Path(".claude/agents/package-vetter.md")
SKILL_DIR = Path(".claude/skills/package-guard")
STATE_DIR = Path(".claude/package-guard")
SETTINGS = Path(".claude/settings.json")

COMPONENTS = (HOOK_DIR, AGENT_FILE, SKILL_DIR)
# Written inside the hook copy, so it is committed and removed with it.
VERSION_FILE = HOOK_DIR / "VERSION"

# The guard's own settings are the source of truth: entries are recognised by
# these substrings, so the installer carries no copy of a hook command that
# could drift from the one this repository runs.
HOOK_MARK = ".claude/hooks/package_guard/"
DENY_MARK = "(.claude/package-guard/**)"
TRUST_DENY_MARK = "(~/.config/package-guard/**)"
SEED_DENY_MARK = "(.claude/hooks/package_guard/trusted-packages.json)"
# The tools the guard's PreToolUse and PostToolUse hooks match, in a file install
# and in the plugin alike (release.PLUGIN_MATCHER is this constant). PowerShell is
# listed so that hook.py sees a PowerShell command and refuses it; with `Bash`
# alone the PowerShell tool never reaches the hook and its installs go ungated.
GATE_MATCHER = "Bash|PowerShell"
# What a failing guard hook does, per event, in the file install and in the plugin
# alike (the plugin's hooks are written from this too). With `onFailure: block` a
# PreToolUse hook that cannot start, exits other than 0 or 2, or times out blocks
# the command, as exit 2 does. PostToolUse and Stop are left unset, so they fail
# open on purpose: the command has already run, and a Stop hook that blocked on its
# own failure would trap the session.
ON_FAILURE = {"PreToolUse": "block"}
# Claude Code honours onFailure on command hooks from this version. What an older
# one does with the key is not documented, so the installer and --check say so.
ON_FAILURE_SINCE = (2, 1, 295)
_SINCE = ".".join(map(str, ON_FAILURE_SINCE))
# The gate's settings comment, in both installs.
GATE_COMMENT = (
    f"This gate has onFailure: block (Claude Code {_SINCE}+): a hook that times out, "
    "cannot start, or exits other than 0 or 2 blocks the command instead of letting it "
    f"through. Claude Code before {_SINCE} does not honour onFailure and a timeout lets "
    "the command through, so this ceiling is still a fail-open bound there. hook.py "
    "bounds its own work to stay under it: _REVIEW_BATCH new reviews per run within "
    "_REVIEW_BUDGET_SECONDS, with the arithmetic next to those constants. Change this "
    "and those together."
)

# Installed projects only: the guard's own files are locked against
# the file tools. The last two keep Claude from deleting these rules. They are
# not in this repository's settings because a deny cannot be lifted per session
# and this repository develops the guard. hook.py reads the first rule as the
# lock switch for its Bash check.
LOCK_DENY = (
    "Edit(.claude/hooks/package_guard/**)",
    "Edit(.claude/agents/package-vetter.md)",
    "Edit(.claude/skills/package-guard/**)",
    "Edit(.claude/settings.json)",
    "Edit(.claude/settings.local.json)",
)

# A Frappe bench target only, and only while the Frappe switch is on (`parser.FRAPPE_ENABLED`):
# the installer files the guard writes for a bench (`bench_config.apply`) are locked against
# the file tools like the guard's own. Separate from LOCK_DENY, which every install must have:
# `--check` asks every project for all of LOCK_DENY, and a project that is not a bench has
# no such files. The hook's lock on a recorded file is the one that matters; these rules
# are the file tools' half in an installed project.
BENCH_LOCK_DENY = (
    "Edit(**/.yarnrc)",
    "Edit(**/env/pip.conf)",
    "Edit(**/uv.toml)",
)
BENCH_GITATTRIBUTES_LINES = (
    ".claude/package-guard/constraints/** text eol=lf",
)

# Opt-in (--sandbox), installed projects only, like LOCK_DENY: the Claude Code
# sandbox is the OS-level boundary the hook's text checks cannot be. It stops a
# Bash write the command text hides (a script file, an interpreter one-liner,
# git, a link alias). That file protection is all the guard wants from it:
# network stays open (SANDBOX_ALLOW_RULE), because the hook already gates
# acquisition and a host list is upkeep nobody needs. It is off by default
# because it still confines every Bash command: git over SSH on macOS, docker
# and writes outside the project and SANDBOX_ALLOW_WRITE stop working. Keys
# follow Claude Code's sandboxing and settings reference.
#
# The sandbox already protects .claude/settings*.json and .claude/{hooks,
# agents,skills} on its own; they are listed so the policy does not depend on
# that list. Guard state and the user catalog are not on it.
SANDBOX_FLAGS = {
    "enabled": True,
    # Missing bubblewrap/socat, or native Windows, refuses to start rather
    # than running every command unsandboxed.
    "failIfUnavailable": True,
    # No dangerouslyDisableSandbox retry.
    "allowUnsandboxedCommands": False,
}
SANDBOX_DENY_WRITE = (
    ".claude/package-guard",
    "~/.config/package-guard",
    "~/.local/state/package-guard",
    ".claude/hooks/package_guard",
    ".claude/agents",
    ".claude/skills",
    ".claude/settings.json",
    ".claude/settings.local.json",
)
# The package managers' own caches. npm and uv cannot install without them. Yarn Classic
# keeps its cache, global folder and user config under ~/.cache/yarn, ~/.yarn and
# ~/.config/yarn, and writes `lastUpdateCheck` into ~/.yarnrc after an install; bench caches
# the apps it fetches under ~/.cache/bench. The guard reads those yarn files on every yarn
# command, so a sandboxed write to them is checked before the next install.
SANDBOX_ALLOW_WRITE = (
    "~/.npm", "~/.cache/uv", "~/.cache/pip", "~/Library/Caches/pip",
    "~/.cache/yarn", "~/.yarn", "~/.config/yarn", "~/.yarnrc", "~/.cache/bench",
)
# Every host is reachable from a sandboxed command. The sandbox honours a bare
# `*` only in a WebFetch(domain:...) allow rule (Claude Code v2.1.186+); the
# rule also lets the WebFetch tool reach any host without a prompt.
SANDBOX_ALLOW_RULE = "WebFetch(domain:*)"
# The host list an older install wrote instead. Recognised so --check and
# --uninstall still handle such a project; never written any more.
LEGACY_SANDBOX_DOMAINS = (
    "registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "api.osv.dev",
)
# The guard CLI's state-writing verbs are the one thing that leaves the
# sandbox: it is the only writer of guard state, behind its own
# prompt. Claude Code matches these on text, so hook._clean_project_cli is the
# real check: only the project's own cli.py, with exactly these three flags.
# `on` is `mode enforce` under its short name (it clears the mode files, so it
# writes guard state); `status` only reads, like a bare `mode`, and `warn` and
# `off` are never run by Claude (the hook refuses them), so none of those is here.
CLI_PREFIX = "uv run --no-project --no-config --no-python-downloads"
# Each verb is listed bare and with ` *`: a trailing ` *` matches the bare command only
# when it is the entry's only wildcard, and these entries already have one in the path,
# so `... cli.py reconcile *` never matched the `reconcile` the guard prints.
# `status` is listed because the guard prints it as a command to run; it only reads.
SANDBOX_CLI_VERBS = ("approve", "decline", "undecline", "revoke", "reconcile", "audit", "mode",
                     "on", "status", "env")
SANDBOX_EXCLUDED = tuple(
    f"{CLI_PREFIX} *.claude/hooks/package_guard/cli.py {verb}{tail}"
    for verb in SANDBOX_CLI_VERBS
    for tail in ("", " *")
)
SANDBOX_LISTS = (
    (("excludedCommands",), SANDBOX_EXCLUDED),
    (("filesystem", "denyWrite"), SANDBOX_DENY_WRITE),
    (("filesystem", "allowWrite"), SANDBOX_ALLOW_WRITE),
)
# The plugin's CLI is <plugin>/guard/package_guard/cli.py, and the plugin folder is
# `<cache>/package-guard/package-guard/<version>/` under the person's own home. The entries name
# that exact path, in the project's settings.local.json: the path is one person's, so it is not
# committed. A `*` anywhere in it would be matched as text, and Claude Code lets `*` cross `/`, so
# `<cache>/../../<project>/guard/package_guard/cli.py` (a file an agent plants) would match
# (measured live) and leave the sandbox, with only the hook's text check in its way.
# Exact paths have no such form. Cost: a plugin update changes the path, so --check fails until
# the setup is run again. The cache folder is outside the sandbox's writable places.
PLUGIN_SANDBOX_LISTS = SANDBOX_LISTS[1:]
LOCAL_SETTINGS = Path(".claude/settings.local.json")


def plugin_sandbox_excluded(plugin: Path | None = None) -> tuple[str, ...]:
    """The plugin CLI's verbs, bare and with ` *`, for the exact plugin folder `plugin` (this
    installer's own folder when run from a plugin)."""
    plugin = (SOURCE if plugin is None else plugin).resolve()
    # The guard prints the path through shlex.quote (store.cli_command), so a home folder with a
    # space or a quote is matched in its quoted form.
    # The guard names its CLI by the real folder it runs from (store.own_cli), so a `guard/` that
    # is a link to somewhere else is matched by where it points, not by where it is listed.
    where = shlex.quote(os.path.join(os.path.realpath(plugin / "guard" / "package_guard"), "cli.py"))
    return tuple(f"{CLI_PREFIX} {where} {verb}{tail}"
                 for verb in SANDBOX_CLI_VERBS for tail in ("", " *"))


def plugin_sandbox_deny(plugin: Path | None = None) -> tuple[str, ...]:
    """The plugin's folder, write-denied: the CLI in it runs outside the sandbox, so sandboxed
    Bash must not be able to edit it, whatever a person's own `allowWrite` holds."""
    plugin = (SOURCE if plugin is None else plugin).resolve()
    guard = Path(os.path.realpath(plugin / "guard" / "package_guard"))
    # A `guard/` linked to a folder outside the plugin is the CLI's real home: deny that too.
    return (plugin.as_posix(),) if guard.is_relative_to(plugin) else (plugin.as_posix(), guard.as_posix())


def plugin_cli_problem(target: Path, plugin: Path | None = None) -> str | None:
    """Why the plugin CLI cannot be listed as allowed outside the sandbox, or None. The entry
    is text Claude Code matches, so the path must be absolute, name a CLI that is there, hold no
    character Claude Code would read as a pattern, and lie outside the project, where Claude
    could edit the program that runs unsandboxed."""
    plugin = (SOURCE if plugin is None else plugin).resolve()
    cli = plugin / "guard" / "package_guard" / "cli.py"
    if not cli.is_file():
        return (f"no guard/package_guard/cli.py under {plugin}: run this from the installed plugin "
                "(/package-guard:setup shows the command), not from a source checkout")
    # The entry names the CLI by its real folder, so a linked `guard/` is judged by where it points.
    for folder in dict.fromkeys((plugin, cli.parent.resolve())):
        if any(c in str(folder) for c in "*?[\\"):
            return (f"the plugin's folder {folder} holds a character (* ? [ or a backslash) that "
                    "Claude Code would read as a pattern in an excluded command")
        if folder.is_relative_to(target.resolve()):
            return f"the plugin's folder {folder} is inside the project, where Claude could edit its CLI"
    return None


LEGACY_SANDBOX_LISTS = ((("network", "allowedDomains"), LEGACY_SANDBOX_DOMAINS),)

CLAUDE_MD_HEADING = "## Packages"

GITIGNORE_HEADER = "# Package Guard -- machine-local state, not project state"
GITIGNORE_LINES = (
    ".claude/package-guard/.stop-state.json",
    ".claude/package-guard/.disk-state.json",
    ".claude/package-guard/.disk-findings.json",
    ".claude/package-guard/.inflight.json",
    ".claude/package-guard/.transitive-state.json",
    ".claude/package-guard/.environments.json",
    ".claude/package-guard/.mode.local.json",
    ".claude/package-guard/.mode-log.jsonl",
    ".claude/package-guard/.mode-seen.json",
    ".claude/package-guard/.mode-snapshot.json",
    ".claude/package-guard/.environment.local.json",
    ".claude/hooks/package_guard/__pycache__/",
)
# Machine-local mode files; --uninstall removes them and keeps the committed
# mode.json, which is the team's decision.
MODE_LOCAL_FILES = (".mode.local.json", ".mode-log.jsonl", ".mode-seen.json",
                    ".mode-snapshot.json", ".environment.local.json")

# Until v1.12.10 the installer wrote a `## Packages` section into the project's
# CLAUDE.md. It writes nothing there now. These are the SHA-256 of
# every text of that section the guard shipped (file and plugin wording, and
# each one after the clause swaps an upgrade made), with runs of whitespace
# collapsed. A section that matches one is the guard's own and is removed; any
# other has been edited by a person and is left alone.
LEGACY_SECTION_HASHES = frozenset({
    "08719254b30757faed35dbae57849d8e7995ae7fda766738e080750dbc4c1ac1",
    "0fb7c36eae2ebd0ff31fe06cb0886ab4f19958ee2193e04c108895e7bbb40588",
    "15cba459928505f9289ce4deb349111eacada4bf6560f0015d077f337d6dc99b",
    "1afc37953f515f7d111d58dc5832b488b08865ea0ec5813d7650b2a267f67f51",
    "1ec39ff90ea86909ea16d461876a8fe386234e757e6594010aeecdb403db6be6",
    "2996f629d9277cc212c7a1a122578926511d23680c0b3ce435386de183ef769d",
    "2a949cfb5b0d7b19c92ad758f9719ff095431288528dc970106a968f8e5421dc",
    "3e7787a4ce12a01a90c1d894f9ef678f82a7d5d1e3e2db835fe1aa8c17638572",
    "5c35b95c00f32a62562eef57713b9f7203196ae5acdaeb3e5ec37beb314ea362",
    "74f5ac12c9547ed4debf7a7395d2ff7afa052f5caf3c39d2895d7f166a84ee80",
    "767959cb03609bb9eeb6f51eeaed3b56f45fbef5438d6d156cb158a191bb1f1c",
    "7bc969c3fdcae565416a28b1bae17f91023ec12f326096184a8007f0ccb1adb7",
    "8a79400a6ce6ab4f86b906f36ac80e7bfd089747c6bc94d9de3a1eef23509953",
    "8aad3e29c2772625d5d58eac31d52dd52e9da58be0ae73eba84df16372f0ef12",
    "90fab84778c8b08aae623870d7d8252a4724bc6be3e73a83976e896492b56e77",
    "bdd8b01cdf77b7c4e66873ce27d0cd5b7def70048fe2770a48ebf5f3f37d5045",
    "c10e0fb918e8f844e28c80ba895c004ec99a51b4cd2f7ac2fb6e4404d0b31793",
    "c4d89680b77a454b68eff1ca5bbc29a68bff61fc04d6c1cfe74bec133a8aebe2",
    "d152ae3ea3aa91d4a9eee338182d8a6ac6694fdbaf1bef141f9426e4e0c54c8b",
    "d5213afde9f8dfc8979e8e273cdfd399ee23726c74beb0dd5d5b467cbdb69a89",
    "dcaece455616673f28bab0a67240d093674769750a25aed1a1cb0b2c2aa2423e",
    "e850ef411f4ff069fc720f9dec1d03d0da019ad81ff96f4260baa3ec54e13aaa",
    "fcb7787c15419be16c6a6d42fa4dd0492db101292c45656dffb0100aa34fb5e0",
})
CLAUDE_MD_INSTALLER_HEADING = "# Project instructions"

GITATTRIBUTES_HEADER = "# Package Guard -- LF on every checkout; run.sh fails on CRLF"
GITATTRIBUTES_LINES = (
    ".claude/hooks/package_guard/** text eol=lf",
    ".claude/skills/package-guard/** text eol=lf",
    ".claude/agents/package-vetter.md text eol=lf",
    # what the guard writes for the baselines is LF on every checkout
    ".claude/package-guard/baselines/** text eol=lf",
    ".claude/package-guard/git-owners.json text eol=lf",
)

EMPTY_VETTED = {"schema_version": 1, "packages": []}
EMPTY_DECLINED = {"schema_version": 1, "reviews": []}
REPORTS_GITIGNORE = "*\n!.gitignore\n"


class InstallError(Exception):
    pass


# ---------------------------------------------------------------------------
# Source side: what the clone provides
# ---------------------------------------------------------------------------

def _is_bench(target: Path) -> bool:
    """A Frappe bench root: `apps/` and `sites/` side by side (bench_config.bench_root)."""
    return (target / "apps").is_dir() and (target / "sites").is_dir()


def _frappe_enabled() -> bool:
    """The Frappe switch, read from the parser this repository installs."""
    guard = SOURCE / HOOK_DIR
    if not guard.is_dir():
        guard = SOURCE / "guard" / "package_guard"
    try:
        sys.path.insert(0, str(guard))
        import parser as pg_parser
        return bool(pg_parser.FRAPPE_ENABLED)
    except Exception:  # noqa: BLE001 - an unreadable switch is off
        return False
    finally:
        sys.path.pop(0)


def _bench_above(target: Path) -> Path | None:
    """The bench root whose `apps/` holds `target` (an app repository), or None."""
    for parent in target.parents:
        if (parent / "apps").is_dir() and (parent / "sites").is_dir():
            try:
                target.relative_to(parent / "apps")
            except ValueError:
                continue
            return parent
    return None


def refuse_app_target(target: Path) -> str | None:
    """Why the guard is not installed inside an app repository of a Frappe bench, or None.

    Claude Code loads a project's `.claude/` for a session started in that project; whether it loads
    the bench root's for a session started in `apps/<app>` is not assumed (the plugin, which loads
    everywhere, is the primary install). A guard inside the app would also never see the bench's
    baselines and configuration, which live at the root where it is installed. Only while the Frappe
    switch is on."""
    if not _frappe_enabled():
        return None
    bench = _bench_above(target)
    if bench is None:
        return None
    return (f"{target} is inside the apps/ of the Frappe bench at {bench}: open Claude at the bench root "
            f"and install there (python3 install.py {bench}), or use the plugin, which loads for every "
            "project.")


def _bench_rows(target: Path) -> tuple[tuple, tuple]:
    """(deny rules, attribute lines) this target needs for a bench; empty for any other."""
    if _is_bench(target) and _frappe_enabled():
        return BENCH_LOCK_DENY, BENCH_GITATTRIBUTES_LINES
    return (), ()


def _guard_settings() -> tuple[dict[str, list], list[str]]:
    """The guard's hook entries per event and its deny rules, from this clone."""
    settings = json.loads((SOURCE / SETTINGS).read_text(encoding="utf-8"))
    hooks = {}
    for event, entries in settings.get("hooks", {}).items():
        mine = [
            e for e in entries
            if any(HOOK_MARK in h.get("command", "") for h in e.get("hooks", []))
        ]
        for entry in mine:
            if "matcher" in entry:
                entry["matcher"] = GATE_MATCHER
            if event in ON_FAILURE:
                for hook in entry["hooks"]:
                    _set_on_failure(hook, event)
        if mine:
            hooks[event] = mine
    deny = [r for r in settings.get("permissions", {}).get("deny", [])
            if any(mark in r for mark in (DENY_MARK, TRUST_DENY_MARK, SEED_DENY_MARK))]
    if not hooks or not deny:
        raise InstallError(f"{SOURCE / SETTINGS} carries no Package Guard registration")
    return hooks, deny


def _check_source() -> None:
    missing = [str(c) for c in COMPONENTS if not (SOURCE / c).exists()]
    if missing:
        raise InstallError(
            f"{SOURCE} is not a Package Guard clone; missing: {', '.join(missing)}"
        )
    if not (SOURCE / HOOK_DIR / "run.sh").is_file():
        raise InstallError(
            f"{SOURCE / HOOK_DIR} has no run.sh; this checkout predates the runner. "
            "Install from the main branch."
        )


# ---------------------------------------------------------------------------
# Target side: each step reports whether it changed anything
# ---------------------------------------------------------------------------

def _copy_components(target: Path) -> list[str]:
    changed = []
    for component in COMPONENTS:
        src, dst = SOURCE / component, target / component
        existed = dst.exists()
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            if existed:
                shutil.rmtree(dst)
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        else:
            shutil.copy2(src, dst)
        # A clone made with core.autocrlf=true carries CRLF; never pass it on.
        for script in (dst.rglob("*.sh") if dst.is_dir() else ()):
            data = script.read_bytes()
            if b"\r\n" in data:
                script.write_bytes(data.replace(b"\r\n", b"\n"))
        changed.append(f"{'upgraded' if existed else 'installed'}  {component}")
    return changed


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise InstallError(f"{path} is not UTF-8 text ({exc}); save it as UTF-8 and re-run") from exc


def _load_json(path: Path, what: str) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError) as exc:  # not JSON, not UTF-8, or nested without end
        raise InstallError(f"{path} is not valid JSON ({exc}); fix it and re-run") from exc
    if not isinstance(data, dict):
        raise InstallError(f"{path} must hold a JSON object to merge {what} into")
    return data


def _entry_commands(entry) -> list[str]:
    """The commands of one hook entry; none for an entry that is not shaped like one."""
    hooks = entry.get("hooks") if isinstance(entry, dict) else None
    return [h["command"] for h in (hooks if isinstance(hooks, list) else ())
            if isinstance(h, dict) and isinstance(h.get("command"), str)]


def _is_guard_entry(entry) -> bool:
    return any(HOOK_MARK in command for command in _entry_commands(entry))


def _widened(matcher) -> str | None:
    """`matcher` with the GATE_MATCHER tools it lacks appended, or None when it needs none.

    A guard entry with no matcher, or `*` / "", already sees every tool. Tools the
    project added itself are kept, so a re-run only ever widens."""
    if not isinstance(matcher, str) or matcher in ("", "*"):
        return None
    have = matcher.split("|")
    missing = [tool for tool in GATE_MATCHER.split("|") if tool not in have]
    return "|".join(have + missing) if missing else None


def _set_on_failure(hook: dict, event: str) -> bool:
    """Give a guard hook its event's failure behaviour; True when that changed it."""
    if hook.get("onFailure") == ON_FAILURE[event]:
        return False
    hook["onFailure"] = ON_FAILURE[event]
    if "_comment" in hook:
        hook["_comment"] = GATE_COMMENT
    return True


def _guard_hooks(settings: dict, event: str) -> list[dict]:
    """The guard's own hook objects registered for `event` in a settings file."""
    entries = settings.get("hooks", {}).get(event)
    return [
        h for e in (entries if isinstance(entries, list) else ())
        if isinstance(e, dict) and isinstance(e.get("hooks"), list)
        for h in e["hooks"]
        if isinstance(h, dict) and HOOK_MARK in h.get("command", "")
    ]


def claude_version() -> tuple[int, ...] | None:
    """The version `claude --version` reports on this machine, or None."""
    exe = shutil.which("claude")
    if exe is None:
        return None
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    found = re.search(r"(\d+)\.(\d+)\.(\d+)", out.stdout)
    return tuple(int(n) for n in found.groups()) if found else None


def on_failure_support(version: tuple[int, ...] | None) -> tuple[bool | None, str]:
    """(True, ok) / (False, too old) / (None, unknown) for the gate's onFailure: block."""
    if version is None:
        return None, (
            f"Claude Code version unknown (no answer from `claude --version` here). The "
            f"PreToolUse gate fails closed only on Claude Code {_SINCE} or newer; check "
            "the version on every machine that runs this project.")
    shown = ".".join(map(str, version))
    if version < ON_FAILURE_SINCE:
        return False, (
            f"Claude Code {shown} is older than {_SINCE}: it does not honour the gate's "
            "onFailure: block, so a guard hook that cannot start or times out lets the "
            "command through, and how it treats the unknown key is not documented. "
            f"Update Claude Code to {_SINCE} or newer.")
    return True, f"Claude Code {shown} honours the gate's onFailure: block ({_SINCE}+)"


def _merge_settings(target: Path, sandbox: bool = False) -> list[str]:
    path = target / SETTINGS
    settings = _load_json(path, "the guard") if path.exists() else {}
    hooks, deny = _guard_settings()
    changed = []

    permissions = settings.setdefault("permissions", {})
    rules = permissions.setdefault("deny", [])
    for rule in (*deny, *LOCK_DENY, *_bench_rows(target)[0]):
        if rule not in rules:
            rules.append(rule)
            changed.append(f"deny rule  {rule}")

    registered = settings.setdefault("hooks", {})
    for event, entries in hooks.items():
        existing = registered.setdefault(event, [])
        # An older install matched `Bash` alone: widen it in place.
        for entry in existing:
            if not isinstance(entry, dict) or not _is_guard_entry(entry):
                continue
            widened = _widened(entry.get("matcher"))
            if widened is not None:
                entry["matcher"] = widened
                changed.append(f"hook matcher  {event} -> {widened}")
        # An older install's gate had no onFailure and failed open: add it in place.
        if event in ON_FAILURE:
            for hook in _guard_hooks(settings, event):
                if _set_on_failure(hook, event):
                    changed.append(f"hook onFailure  {event} -> {ON_FAILURE[event]}")
        present = {
            c for e in existing for c in _entry_commands(e)
        }
        for entry in entries:
            commands = [h["command"] for h in entry["hooks"]]
            if any(c in present for c in commands):
                continue
            existing.append(json.loads(json.dumps(entry)))
            changed.append(f"hook  {event}")

    if sandbox:
        changed += _merge_sandbox(settings)
    else:
        changed += _merge_exclusions(settings)

    if changed:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8", newline="\n")
    return changed


def _sandbox_list(sandbox: dict, keys: tuple[str, ...], create: bool) -> list | None:
    node = sandbox
    for key in keys[:-1]:
        node = node.setdefault(key, {}) if create else node.get(key)
        if not isinstance(node, dict):
            return None
    return node.setdefault(keys[-1], []) if create else node.get(keys[-1])


def _merge_exclusions(settings: dict) -> list[str]:
    """Add only the guard CLI's `excludedCommands`, without turning the sandbox on. They are
    inert while the sandbox is off, and keep the CLI working when the user's own settings turn
    it on."""
    sandbox = settings.setdefault("sandbox", {})
    if not isinstance(sandbox, dict):
        raise InstallError(f"{SETTINGS} 'sandbox' must be a JSON object")
    return _merge_sandbox_lists(sandbox, SANDBOX_LISTS[:1])


def _merge_sandbox(settings: dict, lists=SANDBOX_LISTS) -> list[str]:
    """Turn the sandbox on and add the guard's entries (`lists`: the file install's, or the
    plugin's); keep the rest."""
    sandbox = settings.setdefault("sandbox", {})
    if not isinstance(sandbox, dict):
        raise InstallError(f"{SETTINGS} 'sandbox' must be a JSON object")
    changed = []
    for key, value in SANDBOX_FLAGS.items():
        if sandbox.get(key) is not value:
            sandbox[key] = value
            changed.append(f"sandbox  {key} = {json.dumps(value)}")
    changed += _merge_sandbox_lists(sandbox, lists)
    permissions = settings.setdefault("permissions", {})
    if not isinstance(permissions, dict):
        raise InstallError(f"{SETTINGS} 'permissions' must be a JSON object")
    allow = permissions.setdefault("allow", [])
    if not isinstance(allow, list):
        raise InstallError(f"{SETTINGS} permissions.allow must be a JSON array")
    if SANDBOX_ALLOW_RULE not in allow:
        allow.append(SANDBOX_ALLOW_RULE)
        changed.append(f"allow rule  {SANDBOX_ALLOW_RULE}")
    return changed


def _merge_sandbox_lists(sandbox: dict, lists, where: Path = SETTINGS) -> list[str]:
    changed = []
    for keys, entries in lists:
        present = _sandbox_list(sandbox, keys, create=True)
        if not isinstance(present, list):
            raise InstallError(f"{where} sandbox.{'.'.join(keys)} must be a JSON array")
        for entry in entries:
            if entry not in present:
                present.append(entry)
                changed.append(f"sandbox  {'.'.join(keys)}  {entry}")
    return changed


def _allow_rules(settings: dict) -> list:
    permissions = settings.get("permissions")
    allow = permissions.get("allow") if isinstance(permissions, dict) else None
    return allow if isinstance(allow, list) else []


def _sandbox_ok(settings: dict, lists=SANDBOX_LISTS) -> bool:
    sandbox = settings.get("sandbox")
    if not isinstance(sandbox, dict):
        return False
    if any(sandbox.get(k) is not v for k, v in SANDBOX_FLAGS.items()):
        return False
    for keys, entries in lists:
        present = _sandbox_list(sandbox, keys, create=False)
        if not isinstance(present, list) or not set(entries) <= set(present):
            return False
    return SANDBOX_ALLOW_RULE in _allow_rules(settings)


def _sandbox_missing(settings: dict, lists=SANDBOX_LISTS) -> list[str]:
    """The guard's sandbox entries a settings file lacks (an install from before an entry was
    added), as `list.path  entry` strings."""
    sandbox = settings.get("sandbox")
    sandbox = sandbox if isinstance(sandbox, dict) else {}
    missing = []
    for keys, entries in lists:
        present = _sandbox_list(sandbox, keys, create=False)
        present = present if isinstance(present, list) else []
        missing += [f"{'.'.join(keys)}  {entry}" for entry in entries if entry not in present]
    return missing


def _sandbox_present(settings: dict) -> bool:
    """Any of the guard's sandbox flags or entries: the project opted in once. The CLI
    exclusions alone do not count: every install writes them."""
    sandbox = settings.get("sandbox")
    if not isinstance(sandbox, dict):
        return False
    for keys, entries in (*SANDBOX_LISTS[1:], *LEGACY_SANDBOX_LISTS):
        present = _sandbox_list(sandbox, keys, create=False)
        if isinstance(present, list) and set(entries) & set(present):
            return True
    return False


def _remove_sandbox(settings: dict) -> bool:
    """Remove the guard's flags, entries and allow rule; drop containers left empty."""
    removed = False
    allow = _allow_rules(settings)
    if SANDBOX_ALLOW_RULE in allow:
        allow.remove(SANDBOX_ALLOW_RULE)
        if not allow:
            del settings["permissions"]["allow"]
        removed = True
    sandbox = settings.get("sandbox")
    if not isinstance(sandbox, dict):
        return removed
    for key, value in SANDBOX_FLAGS.items():
        if sandbox.get(key) is value:
            del sandbox[key]
            removed = True
    for keys, entries in (*SANDBOX_LISTS, *LEGACY_SANDBOX_LISTS):
        present = _sandbox_list(sandbox, keys, create=False)
        if not isinstance(present, list):
            continue
        kept = [e for e in present if e not in entries]
        if len(kept) == len(present):
            continue
        removed = True
        parent = sandbox
        for key in keys[:-1]:
            parent = parent[key]
        if kept:
            parent[keys[-1]] = kept
        else:
            del parent[keys[-1]]
            if len(keys) > 1 and not sandbox[keys[0]]:
                del sandbox[keys[0]]
    if not sandbox:
        del settings["sandbox"]
    return removed


def _read_claude_md(target: Path) -> str | None:
    """CLAUDE.md as it is on disk, line endings kept; None when it cannot be read as UTF-8."""
    try:
        with open(target / "CLAUDE.md", encoding="utf-8", newline="") as handle:
            return handle.read()
    except (OSError, UnicodeDecodeError):
        return None


def _section_span(text: str) -> tuple[int, int] | None:
    """Where the `## Packages` section starts and ends in a CLAUDE.md, or None."""
    match = re.search(r"^﻿?%s[ \t]*\r?$" % re.escape(CLAUDE_MD_HEADING), text, re.MULTILINE)
    if not match:
        return None
    start = match.start() + (1 if match.group().startswith("﻿") else 0)
    end = text.find("\n## ", match.end())
    return start, (len(text) if end < 0 else end + 1)


def _section_key(section: str) -> str:
    return hashlib.sha256(re.sub(r"\s+", " ", section).strip().encode("utf-8")).hexdigest()


def _inside_fence(text: str, start: int) -> bool:
    """The heading sits inside a fenced code block: someone is quoting the section."""
    fences = re.findall(r"^[ \t]*(?:```|~~~)", text[:start], re.MULTILINE)
    return len(fences) % 2 == 1


def legacy_section_state(target: Path) -> str:
    """`absent`, `shipped` (the guard's own text) or `edited`."""
    text = _read_claude_md(target)
    if text is None:
        return "absent"
    span = _section_span(text)
    if span is None:
        return "absent"
    if _inside_fence(text, span[0]):
        return "edited"
    return "shipped" if _section_key(text[span[0]:span[1]]) in LEGACY_SECTION_HASHES else "edited"


def remove_legacy_section(target: Path) -> list[str]:
    """Remove the `## Packages` section an earlier version wrote.

    Only a text the guard shipped is removed. A section a person has edited is
    theirs: it stays, and the line returned says so. Nothing outside the section
    changes except the blank lines that separated it: line endings, trailing
    spaces and the end of the file stay as they were. A CLAUDE.md left with
    nothing but the installer's own heading is deleted. A file that cannot be
    written is left alone and the run goes on.
    """
    state = legacy_section_state(target)
    if state == "absent":
        return []
    if state == "edited":
        return [f"kept     CLAUDE.md {CLAUDE_MD_HEADING} (edited since Package Guard wrote it; "
                "the guard no longer needs it, remove it when you like)"]
    path = target / "CLAUDE.md"
    text = _read_claude_md(target)
    start, end = _section_span(text)
    before, after = text[:start], text[end:]
    if not after:
        # The section ended the file: drop the blank lines that led up to it.
        before = re.sub(r"(\r?\n)(?:\r?\n)+\Z", r"\1", before)
    try:
        if (not after and before.strip().strip("﻿").strip() in ("", CLAUDE_MD_INSTALLER_HEADING)
                and not path.is_symlink()):
            path.unlink()
            return [f"removed  CLAUDE.md (it held only the {CLAUDE_MD_HEADING} section Package Guard wrote)"]
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(before + after)
    except OSError as exc:
        return [f"kept     CLAUDE.md {CLAUDE_MD_HEADING} (could not write the file: {exc.strerror or exc}; "
                "the guard no longer needs the section, remove it when you like)"]
    return [f"removed  CLAUDE.md {CLAUDE_MD_HEADING} (Package Guard no longer writes to CLAUDE.md)"]


def legacy_section_row(target: Path) -> tuple[bool, str]:
    """The --check row: no section of the guard's own is left in CLAUDE.md."""
    state = legacy_section_state(target)
    if state == "shipped":
        return False, (f"CLAUDE.md still carries the {CLAUDE_MD_HEADING} section an earlier version wrote; "
                       "re-run the installer, which removes it")
    if state == "edited":
        return True, (f"CLAUDE.md has a {CLAUDE_MD_HEADING} section you have edited; the guard leaves it, "
                      "and no longer needs it")
    return True, "CLAUDE.md carries no Package Guard section"


def _claude_md_paths(changed: list[str]) -> tuple[str, ...]:
    """CLAUDE.md belongs in the printed commit only when this run changed it."""
    return ("CLAUDE.md",) if any(line.startswith("removed  CLAUDE.md") for line in changed) else ()


def _seed_state(target: Path) -> list[str]:
    state = target / STATE_DIR
    (state / "reports").mkdir(parents=True, exist_ok=True)
    changed = []
    for name, payload in (("vetted.json", EMPTY_VETTED), ("declined.json", EMPTY_DECLINED)):
        path = state / name
        if not path.exists():
            path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
            changed.append(f"seeded  {STATE_DIR / name}")
    ignore = state / "reports" / ".gitignore"
    if not ignore.exists():
        ignore.write_text(REPORTS_GITIGNORE, encoding="utf-8", newline="\n")
        changed.append(f"seeded  {STATE_DIR / 'reports' / '.gitignore'}")
    return changed


def _append_gitignore(target: Path) -> list[str]:
    path = target / ".gitignore"
    text = _read_text(path) if path.exists() else ""
    present = {line.strip() for line in text.splitlines()}
    missing = [line for line in GITIGNORE_LINES if line not in present]
    if not missing:
        return []
    lines = text.splitlines()
    header = next((i for i, line in enumerate(lines) if line.strip() == GITIGNORE_HEADER), None)
    if header is None:
        block = "\n".join([GITIGNORE_HEADER, *missing]) + "\n"
        joiner = "" if not text or text.endswith("\n") else "\n"
        path.write_text(text + joiner + block, encoding="utf-8", newline="\n")
    else:
        # An upgrade: the new lines join the block under the existing header, after its last
        # guard line, so a second header is never written. Whatever the person put inside the
        # block stays where it is.
        at = header + 1
        for i in range(header + 1, len(lines)):
            if not lines[i].strip():
                break
            if lines[i].strip() in GITIGNORE_LINES:
                at = i + 1
        path.write_text("\n".join(lines[:at] + missing + lines[at:]) + "\n", encoding="utf-8",
                        newline="\n")
    return [f"ignored  {line}" for line in missing]


def _append_gitattributes(target: Path) -> list[str]:
    path = target / ".gitattributes"
    text = _read_text(path) if path.exists() else ""
    present = {line.strip() for line in text.splitlines()}
    missing = [line for line in (*GITATTRIBUTES_LINES, *_bench_rows(target)[1])
               if line not in present]
    if not missing:
        return []
    block = "\n".join([GITATTRIBUTES_HEADER, *missing]) + "\n"
    joiner = "" if not text or text.endswith("\n") else "\n"
    path.write_text(text + joiner + block, encoding="utf-8", newline="\n")
    return [f"attributes  {line}" for line in missing]


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def install(target: Path, sandbox: bool = False) -> list[str]:
    _check_source()
    changed = []
    changed += _copy_components(target)
    changed += _merge_settings(target, sandbox)
    changed += remove_legacy_section(target)
    changed += _seed_state(target)
    changed += _append_gitignore(target)
    changed += _append_gitattributes(target)
    (target / VERSION_FILE).write_text(source_version() + "\n", encoding="utf-8", newline="\n")
    return changed


def _settings_commands(settings: dict) -> list[str]:
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return []
    return [c for entries in hooks.values() if isinstance(entries, list)
            for e in entries for c in _entry_commands(e)]


def has_file_install(target: Path) -> bool:
    """The file-based install is present: copied hook code or guard hook entries."""
    if (target / HOOK_DIR).exists():
        return True
    try:
        settings = _load_json(target / SETTINGS, "the guard")
    except (InstallError, OSError):
        return False
    return any(HOOK_MARK in c for c in _settings_commands(settings))


def install_plugin(target: Path, sandbox: bool = False, plugin: Path | None = None) -> list[str]:
    """Seed project state for the plugin; migrate a file-based install away. `sandbox` turns
    Claude Code's strict sandbox on in the project's settings.json, and lists the plugin CLI
    (the folder `plugin`, by default this installer's) as allowed outside it in the machine-local
    settings.local.json, so the approve can write; a file install that had the sandbox keeps it
    through the move."""
    changed = []
    typed = sandbox
    if has_file_install(target):
        sandbox = sandbox or _sandbox_carried(_settings_or_empty(target))
    if sandbox:
        # Before anything is removed or written: a plugin whose CLI cannot be listed fails here,
        # and a file install's sandbox is not dropped without a word.
        problem = plugin_cli_problem(target, plugin)
        if problem:
            raise InstallError(problem)
        # A dry run: a settings file that cannot be read, merged into or written stops here, while
        # the old install still guards the project and still says it had the sandbox.
        _plan_plugin_sandbox(target, plugin, typed)
        for path in (target / SETTINGS, target / LOCAL_SETTINGS):
            _require_writable(path)
    # The steps that only add come before the removal: whichever of them fails (a .gitignore that
    # cannot be read, say), the old install still guards the project and a re-run starts over.
    changed += remove_legacy_section(target)
    changed += _seed_state(target)
    changed += _append_gitignore(target)
    if sandbox:
        changed += _ignore_local_settings(target)
    migrating = has_file_install(target)
    if migrating:
        changed += _remove_settings_entries(target)
    if sandbox:
        changed += _merge_plugin_sandbox(target, plugin, typed)
    if migrating:
        # Last: if the code cannot be deleted, a re-run still finds the old install and its sandbox.
        changed += _remove_code(target)
    return changed


def _local_settings_or_empty(target: Path) -> dict:
    try:
        return _load_json(target / LOCAL_SETTINGS, "the guard")
    except (InstallError, OSError):
        return {}


def _sandbox_carried(settings: dict) -> bool:
    """The sandbox is on in this settings file, with the guard's own write-denials: a file install
    that opted in. A person's own `allowWrite` of `~/.npm` is not that."""
    sandbox = settings.get("sandbox")
    if not isinstance(sandbox, dict) or sandbox.get("enabled") is not True:
        return False
    deny = _sandbox_list(sandbox, ("filesystem", "denyWrite"), create=False)
    return isinstance(deny, list) and SANDBOX_DENY_WRITE[0] in deny


def _plugin_sandbox_opted(target: Path, plugin: Path | None = None) -> bool:
    """A project that opted in: the guard's sandbox block in settings.json, or this machine's
    local exclusions for the plugin CLI."""
    if _sandbox_carried(_settings_or_empty(target)):
        return True
    local = _local_settings_or_empty(target).get("sandbox")
    have = _sandbox_list(local, ("excludedCommands",), create=False) if isinstance(local, dict) else None
    return isinstance(have, list) and any(e in have for e in plugin_sandbox_excluded(plugin))


def _require_writable(path: Path) -> None:
    """InstallError when `path`, or the nearest folder that would hold it, cannot be written."""
    found = path
    while not found.exists() and found != found.parent:
        found = found.parent
    if not os.access(found, os.W_OK):
        raise InstallError(f"{found} is not writable; make it writable and re-run")


def _plan_plugin_sandbox(target: Path, plugin: Path | None, typed: bool):
    """(settings, its changes, local settings, its changes, notes), read and merged, not written.

    A flag in the local file beats the committed one in Claude Code. `--sandbox` typed now puts a
    loosened one back; a sandbox carried over from a file install leaves it, since that is a choice
    this person made, and says so."""
    path, local_path = target / SETTINGS, target / LOCAL_SETTINGS
    settings = _load_json(path, "the guard") if path.exists() else {}
    local = _load_json(local_path, "the guard") if local_path.exists() else {}
    changed = _merge_sandbox(settings, PLUGIN_SANDBOX_LISTS)
    sandbox = local.setdefault("sandbox", {})
    if not isinstance(sandbox, dict):
        raise InstallError(f"{LOCAL_SETTINGS} 'sandbox' must be a JSON object")
    added, notes = [], []
    for key, value in SANDBOX_FLAGS.items():
        if key in sandbox and sandbox[key] is not value:
            if typed:
                sandbox[key] = value
                added.append(f"local sandbox  {key} = {json.dumps(value)}")
            else:
                notes.append(f"kept  {LOCAL_SETTINGS.as_posix()} sandbox.{key} = "
                             f"{json.dumps(sandbox[key])}, your own choice; run this again with "
                             "--sandbox to put it back")
    added += [f"local {line}" for line in _merge_sandbox_lists(
        sandbox, ((("excludedCommands",), plugin_sandbox_excluded(plugin)),
                  (("filesystem", "denyWrite"), plugin_sandbox_deny(plugin))), LOCAL_SETTINGS)]
    return settings, changed, local, added, notes


def _merge_plugin_sandbox(target: Path, plugin: Path | None = None, typed: bool = True) -> list[str]:
    """Both files are read and checked before either is written. The local one goes first: its
    entries do nothing while the sandbox is off, whereas the strict block without them makes
    every approve fail."""
    settings, changed, local, added, notes = _plan_plugin_sandbox(target, plugin, typed)
    for path, data, lines in ((target / LOCAL_SETTINGS, local, added),
                              (target / SETTINGS, settings, changed)):
        if not lines:
            continue
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
        except OSError as exc:
            raise InstallError(f"could not write {path} ({exc.strerror or exc}); fix it, then run "
                               "this again with --sandbox") from exc
    return changed + added + notes


def _ignore_local_settings(target: Path) -> list[str]:
    """settings.local.json holds one person's plugin folder: keep it out of a commit."""
    path = target / ".gitignore"
    text = _read_text(path) if path.exists() else ""
    line = LOCAL_SETTINGS.as_posix()
    if line in {l.strip() for l in text.splitlines()}:
        return []
    joiner = "" if not text or text.endswith("\n") else "\n"
    path.write_text(text + joiner + line + "\n", encoding="utf-8", newline="\n")
    return [f"gitignore  {line}"]


def check_plugin(target: Path, sandbox: bool = False) -> list[tuple[bool, str]]:
    rows = [(not has_file_install(target),
             "no file-based install left (its hooks would run twice beside the plugin)")]
    for name in ("vetted.json", "declined.json"):
        rows.append(((target / STATE_DIR / name).is_file(), str(STATE_DIR / name)))
    reports_ignore = STATE_DIR / "reports" / ".gitignore"
    rows.append(((target / reports_ignore).is_file(), str(reports_ignore)))
    gitignore = target / ".gitignore"
    present = set(gitignore.read_text(encoding="utf-8").splitlines()) if gitignore.exists() else set()
    rows.append((all(l in present for l in GITIGNORE_LINES), ".gitignore lists the local state files"))
    rows.append(mode_row(target))
    rows.append(legacy_section_row(target))
    rows.append(plugin_scope_row(target))
    rows.append(plugin_sandbox_row(target, sandbox))
    app_target = refuse_app_target(target)
    if app_target is not None:
        rows.append((False, app_target))
    return rows


def plugin_sandbox_row(target: Path, sandbox: bool,
                       plugin: Path | None = None) -> tuple[bool, str]:
    """A project that opted in (`--sandbox` now, or any guard sandbox entry already there) is
    held to the whole block: the committed settings.json, and this machine's settings.local.json
    listing the plugin CLI; otherwise the sandbox is off."""
    settings = _settings_or_empty(target)
    if not (sandbox or _plugin_sandbox_opted(target, plugin)):
        return True, f"{SETTINGS} sandbox off (opt in with install.py --plugin --sandbox)"
    what = (f"{SETTINGS} turns on the strict sandbox, and {LOCAL_SETTINGS} lets the plugin CLI "
            "out of it (guard files write-denied)")
    local = _local_settings_or_empty(target).get("sandbox")
    local = local if isinstance(local, dict) else {}
    if local.get("enabled") is False and not sandbox and _sandbox_ok(settings, PLUGIN_SANDBOX_LISTS):
        return True, (f"{SETTINGS} turns on the strict sandbox; for you it is off, by your own "
                      f"{LOCAL_SETTINGS}")
    have = _sandbox_list(local, ("excludedCommands",), create=False)
    have = have if isinstance(have, list) else []
    deny = _sandbox_list(local, ("filesystem", "denyWrite"), create=False)
    deny = deny if isinstance(deny, list) else []
    missing = _sandbox_missing(settings, PLUGIN_SANDBOX_LISTS) + [
        f"{LOCAL_SETTINGS.name}  {entry}" for entry in plugin_sandbox_excluded(plugin)
        if entry not in have] + [
        f"{LOCAL_SETTINGS.name}  denyWrite {entry}" for entry in plugin_sandbox_deny(plugin)
        if entry not in deny]
    # settings.local.json beats settings.json: a loosened flag there turns the sandbox off.
    missing += [f"{LOCAL_SETTINGS.name}  loosens sandbox.{k}"
                for k, v in SANDBOX_FLAGS.items() if k in local and local[k] is not v]
    ok = _sandbox_ok(settings, PLUGIN_SANDBOX_LISTS) and not missing
    if not ok and missing:
        what += (f"; missing {len(missing)} entr{'y' if len(missing) == 1 else 'ies'} "
                 f"({'; '.join(missing[:3])}{'; ...' if len(missing) > 3 else ''}): "
                 "run install.py --plugin --sandbox here, which only adds "
                 "(each teammate runs it once, and again after a plugin update)")
    return ok, what


# The plugin as Claude Code names it, and the one command that installs it for a project.
PLUGIN_ID = "package-guard@package-guard"
PLUGIN_PROJECT_INSTALL = ("claude plugin install package-guard "
                          "--marketplace Fefar-AT/package-guard --scope project")


def plugin_enabled_for_project(target: Path) -> bool:
    """The project's own settings.json turns the plugin on, so it is the project
    that carries the guard, not one person's Claude Code."""
    try:
        enabled = _load_json(target / SETTINGS, "the guard").get("enabledPlugins")
    except (InstallError, OSError):
        return False
    if not isinstance(enabled, dict):
        return False
    # The marketplace may carry another name (a local folder, an organization's).
    plugin = PLUGIN_ID.split("@")[0] + "@"
    return any(isinstance(key, str) and key.startswith(plugin) and value is True
               for key, value in enabled.items())


def plugin_scope_row(target: Path) -> tuple[bool, str]:
    """Where the plugin is turned on. A person may keep it for themselves alone,
    so this row passes either way; it says which, and how to share it."""
    if plugin_enabled_for_project(target):
        return True, (f"{SETTINGS.as_posix()} turns the plugin on for this project "
                      "(each teammate runs the install command once)")
    return True, (f"this project's {SETTINGS.as_posix()} does not turn the plugin on, so it "
                  "guards only the people who have it from elsewhere (their own install, or "
                  "their organization). To make it part of the project, run here: "
                  f"{PLUGIN_PROJECT_INSTALL}")


def _plugin_settings_paths(target: Path) -> tuple[str, ...]:
    """settings.json belongs in the setup commit when it is what turns the plugin on."""
    return (SETTINGS.as_posix(),) if plugin_enabled_for_project(target) else ()


def source_version() -> str:
    """The release this clone holds; a development checkout has no VERSION."""
    try:
        return (SOURCE / "VERSION").read_text(encoding="utf-8").strip() or "dev"
    except OSError:
        return "dev"


def installed_version(target: Path) -> str | None:
    try:
        return (target / VERSION_FILE).read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def seed_user_catalog(path: Path | None = None) -> str:
    """Human-run setup; never replace a user's existing catalog decisions."""
    path = path or Path.home() / ".config/package-guard/trusted-packages.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("x", encoding="utf-8", newline="\n") as output:
            output.write((SOURCE / HOOK_DIR / "trusted-packages.json").read_text(encoding="utf-8"))
    except FileExistsError:
        return f"kept     {path} (user catalog already exists)"
    return f"seeded   {path} (identity trust only; no installation approval)"


def check(target: Path, sandbox: bool = False) -> list[tuple[bool, str]]:
    rows = [((target / c).exists(), str(c)) for c in COMPONENTS]
    rows.append(((target / HOOK_DIR / "run.sh").is_file(), f"{HOOK_DIR}/run.sh"))
    rows.append(legacy_section_row(target))

    path = target / SETTINGS
    hooks_ok = deny_ok = matcher_ok = failure_ok = False
    if path.exists():
        try:
            settings = _load_json(path, "the guard")
        except InstallError:
            settings = {}
        commands = _settings_commands(settings)
        wanted = {
            h["command"]
            for entries in _guard_settings()[0].values()
            for e in entries
            for h in e["hooks"]
        }
        hooks_ok = wanted.issubset(commands)
        guard_entries = [
            e for entries in settings.get("hooks", {}).values() if isinstance(entries, list)
            for e in entries if isinstance(e, dict) and _is_guard_entry(e)
        ]
        matcher_ok = bool(guard_entries) and all(
            _widened(e.get("matcher")) is None for e in guard_entries)
        failure_ok = all(
            _guard_hooks(settings, event)
            and all(h.get("onFailure") == value for h in _guard_hooks(settings, event))
            for event, value in ON_FAILURE.items())
        deny_ok = all(
            r in settings.get("permissions", {}).get("deny", []) for r in _guard_settings()[1]
        )
    rows.append((hooks_ok, f"{SETTINGS} registers the guard's hooks via run.sh"))
    rows.append((matcher_ok, f"{SETTINGS} runs the guard on {GATE_MATCHER.replace('|', ' and ')} "
                 "commands" + ("" if matcher_ok or not hooks_ok else
                               "; re-run the installer, which widens the matcher")))
    rows.append((failure_ok, f"{SETTINGS} blocks the command when the PreToolUse hook "
                 "cannot run (onFailure: block)" + ("" if failure_ok or not hooks_ok else
                                                    "; re-run the installer, which adds it")))
    rows.append((deny_ok, f"{SETTINGS} denies Edit/Write under {STATE_DIR}"))
    lock_ok = path.exists() and all(
        r in settings.get("permissions", {}).get("deny", []) for r in LOCK_DENY
    )
    rows.append((lock_ok, f"{SETTINGS} locks the guard's own files against Edit/Write"))
    bench_deny, bench_attributes = _bench_rows(target)
    if bench_deny:
        rows.append((path.exists() and all(
            r in settings.get("permissions", {}).get("deny", []) for r in bench_deny),
            f"{SETTINGS} locks the bench's installer files (pip.conf, uv.toml, .yarnrc)"))
    # A project that opted in (--sandbox now, or any guard entry already there)
    # is held to the whole block; a loosened one fails. Otherwise it is off.
    if sandbox or (path.exists() and _sandbox_present(settings)):
        ok = path.exists() and _sandbox_ok(settings)
        what = f"{SETTINGS} turns on the strict sandbox (guard CLI excluded, guard files write-denied)"
        missing = _sandbox_missing(settings) if path.exists() else []
        if not ok and missing:
            # An install from before an entry existed: say which, and the one command that adds them.
            what += (f"; missing {len(missing)} entr{'y' if len(missing) == 1 else 'ies'} "
                     f"({'; '.join(missing[:6])}{'; ...' if len(missing) > 6 else ''}): "
                     "re-run the installer with --sandbox, which only adds")
        rows.append((ok, what))
    else:
        rows.append((True, f"{SETTINGS} sandbox off (opt in with --sandbox)"))

    for name in ("vetted.json", "declined.json"):
        rows.append(((target / STATE_DIR / name).is_file(), str(STATE_DIR / name)))

    gitignore = target / ".gitignore"
    present = set(gitignore.read_text(encoding="utf-8").splitlines()) if gitignore.exists() else set()
    rows.append((all(l in present for l in GITIGNORE_LINES), ".gitignore lists the local state files"))

    attributes = target / ".gitattributes"
    present = set(attributes.read_text(encoding="utf-8").splitlines()) if attributes.exists() else set()
    rows.append((all(l in present for l in (*GITATTRIBUTES_LINES, *bench_attributes)),
                 ".gitattributes keeps the guard's files LF"))
    runner = target / HOOK_DIR / "run.sh"
    rows.append((not runner.is_file() or b"\r" not in runner.read_bytes(),
                 f"{HOOK_DIR}/run.sh has LF line endings (re-run install to repair)"))
    rows.append(mode_row(target))
    app_target = refuse_app_target(target)
    if app_target is not None:
        rows.append((False, app_target))
    return rows


def mode_row(target: Path) -> tuple[bool, str]:
    """The mode in force. warn and off are the user's choice, so they pass;
    a mode file the guard cannot read fails, though the guard reads it as
    enforce."""
    # A built plugin keeps the guard in guard/package_guard beside install.py.
    guard = SOURCE / HOOK_DIR
    if not guard.is_dir():
        guard = SOURCE / "guard" / "package_guard"
    try:
        sys.path.insert(0, str(guard))
        import mode as pg_mode
        current = pg_mode.effective(target)
    except Exception as exc:  # noqa: BLE001 - a check row, never a crash
        return False, f"mode could not be read ({exc})"
    finally:
        sys.path.pop(0)
    if current.problem:
        return False, f"mode: enforce (fail closed: {current.problem})"
    return True, f"mode: {pg_mode.describe(current)}"


def preexisting_note(target: Path) -> str:
    """One line about packages already installed in `target`, or "". Package Guard checks a
    package when it is installed, so what was installed before setup was never checked, and
    setup is the first moment to say so. Reads the disk only: no scan of the packages and
    no network. Silent once the guard has taken its first disk record, and on any error."""
    if (target / ".claude" / "package-guard" / ".disk-state.json").exists():
        return ""
    guard = SOURCE / HOOK_DIR
    if not guard.is_dir():
        guard = SOURCE / "guard" / "package_guard"
    try:
        sys.path.insert(0, str(guard))
        import disk_guard
        packages, _scopes = disk_guard.collect(target, root=target)
        summary = disk_guard.preexisting_summary(disk_guard.preexisting_unchecked(target, packages))
    except Exception:  # noqa: BLE001 - a note, never a failed setup
        return ""
    finally:
        sys.path.pop(0)
    if not summary:
        return ""
    return (f"note  {summary} already installed here. Package Guard checks a package when it is "
            "installed, so these were not checked. To have them reviewed, ask Claude to run the "
            "project's install command (npm ci, uv sync, pip install -r requirements.txt).")


def _remove_settings_entries(target: Path) -> list[str]:
    """Remove the guard's hook entries, deny rules and sandbox block from settings.json. Called
    before `_remove_code`: a file that cannot be read or written stops there with the guard still
    whole, and settings never go on naming hook code that is gone."""
    changed = []
    settings_path = target / SETTINGS
    if settings_path.exists():
        settings = _load_json(settings_path, "the guard")
        permissions = settings.get("permissions")
        deny = permissions.get("deny") if isinstance(permissions, dict) else None
        if isinstance(deny, list):
            kept = [r for r in deny if not isinstance(r, str) or (
                r not in LOCK_DENY and r not in BENCH_LOCK_DENY
                and not any(mark in r for mark in (DENY_MARK, TRUST_DENY_MARK, SEED_DENY_MARK)))]
            if len(kept) != len(deny):
                permissions["deny"] = kept
                changed.append("removed  deny rules")
        hooks = settings.get("hooks")
        for event, entries in list(hooks.items()) if isinstance(hooks, dict) else ():
            if not isinstance(entries, list):
                continue
            kept = [e for e in entries if not _is_guard_entry(e)]
            if len(kept) != len(entries):
                changed.append(f"removed  hook {event}")
                if kept:
                    hooks[event] = kept
                else:
                    del hooks[event]
        if _remove_sandbox(settings):
            changed.append("removed  sandbox settings")
        if changed:
            settings_path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8", newline="\n")
    return changed


def _remove_code(target: Path) -> list[str]:
    changed = []
    for component in COMPONENTS:
        path = target / component
        if path.is_dir():
            shutil.rmtree(path)
            changed.append(f"removed  {component}")
        elif path.exists():
            path.unlink()
            changed.append(f"removed  {component}")
    return changed


def uninstall(target: Path) -> list[str]:
    changed = _remove_settings_entries(target) + _remove_code(target)

    # Local state goes; the trust record stays. vetted.json and declined.json
    # are committed project history and deleting them is the owner's call.
    state = target / STATE_DIR
    if state.is_dir():
        for name in (".stop-state.json", ".disk-state.json", ".disk-findings.json", ".inflight.json",
                     ".transitive-state.json", ".environments.json") + MODE_LOCAL_FILES:
            if (state / name).exists():
                (state / name).unlink()
        reports = state / "reports"
        if reports.is_dir():
            shutil.rmtree(reports)
        changed.append(f"cleared  {STATE_DIR} (kept vetted.json, declined.json, mode.json)")

    # Only a section the guard wrote; a `## Packages` of the developer's own stays.
    changed += remove_legacy_section(target)

    gitignore = target / ".gitignore"
    if gitignore.exists():
        lines = gitignore.read_text(encoding="utf-8").splitlines()
        drop = set(GITIGNORE_LINES) | {GITIGNORE_HEADER}
        kept = [l for l in lines if l.strip() not in drop]
        if len(kept) != len(lines):
            gitignore.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8", newline="\n")
            changed.append("removed  .gitignore lines")

    attributes = target / ".gitattributes"
    if attributes.exists():
        lines = attributes.read_text(encoding="utf-8").splitlines()
        drop = set(GITATTRIBUTES_LINES) | set(BENCH_GITATTRIBUTES_LINES) | {GITATTRIBUTES_HEADER}
        kept = [l for l in lines if l.strip() not in drop]
        if len(kept) != len(lines):
            if kept:
                attributes.write_text("\n".join(kept) + "\n", encoding="utf-8", newline="\n")
            else:
                attributes.unlink()
            changed.append("removed  .gitattributes lines")
    return changed


# What each run changes, as the paths its printed `git add` and `git commit` name (POSIX
# form: Git for Windows' sh reads a backslash as an escape).
STATE_PATHS = tuple(p.as_posix() for p in (
    STATE_DIR / "vetted.json", STATE_DIR / "declined.json", STATE_DIR / "reports" / ".gitignore"))
# --plugin: the project state; a migration also removes the file install and edits settings.json.
PLUGIN_PATHS = (*STATE_PATHS, ".gitignore")
MIGRATED_PATHS = (*(c.as_posix() for c in COMPONENTS), SETTINGS.as_posix())
# The file install, fresh or upgraded. Every path is on disk after it.
INSTALL_PATHS = (*(c.as_posix() for c in COMPONENTS), SETTINGS.as_posix(), *STATE_PATHS,
                 ".gitignore", ".gitattributes")
GIT_ADD = "git add " + " ".join(INSTALL_PATHS)
# How to run this file, as install.sh and run.sh (the plugin's pg-run) run it: the guard
# needs uv anyway, and the python3 of a stock Mac is 3.9, below the floor. The printed
# --check line and DETAILS's Check and Remove commands use it.
INSTALLER_COMMAND = f"{CLI_PREFIX} --python 3.11"


def _git_tracked(target: Path, paths: list[str]) -> set[str] | None:
    """Which of `paths` git tracks in the target's repository (the path or a file below it);
    None when git cannot say (no git, or not a repository)."""
    try:
        out = subprocess.run(["git", "-C", str(target), "ls-files", "-z", "--", *paths],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    files = out.stdout.split("\0")
    return {p for p in paths if any(f == p or f.startswith(p + "/") for f in files)}


def _commit_lines(target: Path, paths, message: str) -> list[str]:
    """The `git add` and `git commit` of exactly `paths`, run in `target`.

    The commit names the paths too, so it takes nothing else the person had staged. A path
    no longer on disk is named only when git tracks it, since its removal is then the
    change: git refuses a path it has never seen, and that one refusal adds nothing."""
    gone = [p for p in paths if not (target / p).exists()]
    tracked = _git_tracked(target, gone) if gone else set()
    listed = " ".join(p for p in paths if p not in gone or tracked is None or p in tracked)
    return [f"git add {listed}", f'git commit -m "{message}" -- {listed}']


def _settings_or_empty(target: Path) -> dict:
    try:
        return _load_json(target / SETTINGS, "the guard")
    except (InstallError, OSError):
        return {}


def _next_steps(target: Path, sandboxed: bool, upgraded: bool = False,
                extra_paths: tuple[str, ...] = ()) -> list[str]:
    """What the person who ran the installer does next, in order."""
    lines = ["", f"Package Guard {'updated' if upgraded else 'installed'} in {target}: "
             f"{source_version()}", ""]
    if sandboxed:
        lines += [
            "Sandbox: ON. Bash cannot write the guard's files or approvals; every host",
            "stays reachable. macOS needs nothing; Linux and WSL2 need bubblewrap and",
            "socat, or Claude Code will not start in this project.",
        ]
    else:
        lines += [
            "Sandbox: off. The guard gates every install, but a script Claude runs could",
            "still rewrite the guard's files. Re-run with --sandbox to close that.",
        ]
    lines += ["", "Next:"]
    step = 1
    if Path.cwd().resolve() != target:
        lines.append(f"  {step}. cd {shlex.quote(str(target))}")
        step += 1
    lines += [
        f"  {step}. Commit the {'update' if upgraded else 'guard'}, so teammates who "
        f"{'pull' if upgraded else 'clone the repo'} get it:",
        *(f"       {line}" for line in _commit_lines(
            target, (*INSTALL_PATHS, *extra_paths),
            "Update Package Guard" if upgraded else "Add Package Guard")),
        f"  {step + 1}. Start Claude Code here (restart it if it is open) and run /hooks:",
        "       PreToolUse -> Bash must be listed.",
        f"  {step + 2}. Ask Claude to add a package. You approve each new package once,",
        "       at a permission prompt that shows its evidence.",
        "",
        "Every machine that runs Claude Code here needs uv with Python 3.11",
        "(uv python install 3.11), or a python3.11 on PATH.",
        f"Check the install any time: {INSTALLER_COMMAND} {shlex.quote(str(SOURCE / 'install.py'))} "
        f"{shlex.quote(str(target))} --check",
    ]
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("project", help="root of the project to guard")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="report, change nothing")
    mode.add_argument("--uninstall", action="store_true", help="remove the guard")
    parser.add_argument("--plugin", action="store_true",
                        help="seed project state for the Claude Code plugin; copies no hooks, "
                             "and migrates a file-based install away")
    parser.add_argument("--sandbox", action="store_true",
                        help="also turn on the strict Claude Code sandbox; "
                             "it confines every Bash command in the project")
    parser.add_argument("--init-user-trust", action="store_true",
                        help="create the per-user identity catalog, with no entries, if absent; never overwrite")
    args = parser.parse_args(argv)

    if sys.version_info < (3, 11):
        words = [str(SOURCE / "install.py"), *(sys.argv[1:] if argv is None else argv)]
        print("install.py: needs Python 3.11 or newer (the guard's own floor). Run it with uv:\n"
              f"  {INSTALLER_COMMAND} {' '.join(shlex.quote(w) for w in words)}", file=sys.stderr)
        return 2

    target = Path(args.project).expanduser().resolve()
    if not target.is_dir():
        print(f"install.py: {target} is not a directory.", file=sys.stderr)
        return 2
    if target == SOURCE:
        print("install.py: the target is this clone; pick the project to guard.", file=sys.stderr)
        return 2

    if args.plugin and (args.uninstall or args.init_user_trust):
        print("install.py: --plugin takes only --check and --sandbox.", file=sys.stderr)
        return 2

    if not (args.check or args.uninstall):
        refused = refuse_app_target(target)
        if refused:
            print(f"install.py: {refused}", file=sys.stderr)
            return 2

    try:
        if args.plugin:
            if args.check:
                rows = check_plugin(target, args.sandbox)
                for ok, what in rows:
                    print(f"{'pass' if ok else 'MISSING'}  {what}")
                return 0 if all(ok for ok, _ in rows) else 1
            migrating = has_file_install(target)
            note = preexisting_note(target)
            plugin_changed = install_plugin(target, args.sandbox)
            for line in plugin_changed:
                print(line)
            if note:
                print(note)
            print("")
            if migrating:
                # The removed hook code and settings.json entries are committed too: a teammate
                # who pulls only the rest keeps the old hooks, and both guards run.
                print(f"Package Guard moved to the plugin in {target}: the file install is removed, "
                      "your approvals are kept.")
                print("Commit all of it, so teammates who pull do not keep the old hooks beside the plugin:")
            else:
                print(f"Package Guard project state is set up in {target}.")
                print("Commit it so teammates share it:")
            if Path.cwd().resolve() != target:
                print(f"  cd {shlex.quote(str(target))}")
            paths = (*MIGRATED_PATHS, *PLUGIN_PATHS) if migrating else PLUGIN_PATHS
            paths = (*paths, *_claude_md_paths(plugin_changed))
            paths = (*dict.fromkeys((*paths, *_plugin_settings_paths(target),
                                     *((SETTINGS.as_posix(),) if args.sandbox else ()))),)
            # settings.local.json is this machine's; the plugin's folder in it is one person's.
            for line in _commit_lines(target, paths, "Move Package Guard to the plugin" if migrating
                                      else "Set up Package Guard"):
                print(f"  {line}")
            if args.sandbox or _plugin_sandbox_opted(target):
                print("")
                print("Sandbox: ON. Bash cannot write the guard's files or approvals; every host")
                print("stays reachable. macOS needs nothing; Linux and WSL2 need bubblewrap and")
                print("socat, or Claude Code will not start in this project. The plugin's own CLI")
                print("runs outside the sandbox, behind its approval prompt; that is listed in")
                print(f"{LOCAL_SETTINGS}, which is yours alone (each teammate runs this once, and")
                print("you run it again after a plugin update, which changes the plugin's folder).")
                print("Git over SSH fails inside the sandbox, and so does an https remote that")
                print("your git config rewrites to SSH.")
                local = _local_settings_or_empty(target).get("sandbox")
                if isinstance(local, dict) and local.get("enabled") is False:
                    print(f"For you it stays off: your own {LOCAL_SETTINGS} says so.")
            else:
                print("")
                print("Sandbox: off. A script Claude runs could still rewrite the guard's files.")
                print("To close that, run this again with --sandbox. It confines every Bash command")
                print("here (git over SSH fails inside it; Linux needs bubblewrap and socat).")
            if migrating:
                print("Restart Claude Code so the old hooks unload.")
            if not plugin_enabled_for_project(target):
                print("")
                print("This project's settings do not turn the plugin on: a teammate who clones")
                print("it has no guard unless they have the plugin from elsewhere. To make it part")
                print("of the project, run here, then commit .claude/settings.json:")
                print(f"  {PLUGIN_PROJECT_INSTALL}")
            return 0
        if args.check:
            rows = check(target, args.sandbox)
            print(f"installed {installed_version(target) or 'unknown (installed before v1.8.2)'}"
                  f"; this clone is {source_version()}")
            for ok, what in rows:
                print(f"{'pass' if ok else 'MISSING'}  {what}")
            supported, said = on_failure_support(claude_version())
            print(f"{'pass' if supported else 'note' if supported is None else 'TOO OLD'}  {said}")
            return 0 if all(ok for ok, _ in rows) and supported is not False else 1
        if args.uninstall:
            for line in uninstall(target):
                print(line)
            print("Restart the Claude Code session for the hooks to unload.")
            return 0
        upgraded = (target / HOOK_DIR).exists()
        note = "" if upgraded else preexisting_note(target)
        changed = install(target, args.sandbox)
        if note:
            changed.append(note)
        seed_error = None
        if args.init_user_trust:
            # The project install is complete by now; a seed that cannot
            # write (read-only HOME, HOME unset) must not end in a traceback
            # that hides the guidance below.
            try:
                changed.append(seed_user_catalog())
            except (OSError, RuntimeError) as exc:
                seed_error = exc
        for line in changed:
            print(line)
        supported, said = on_failure_support(claude_version())
        if not supported:
            print(f"{'note' if supported is None else 'WARNING'}  {said}")
        for line in _next_steps(target, args.sandbox or _sandbox_present(_settings_or_empty(target)),
                                upgraded, _claude_md_paths(changed)):
            print(line)
        if seed_error is not None:
            print(f"install.py: the user catalog was not seeded ({seed_error}); "
                  "the project install is complete. Fix the home directory and re-run "
                  "with --init-user-trust.", file=sys.stderr)
            return 1
        return 0
    except InstallError as exc:
        print(f"install.py: {exc}", file=sys.stderr)
        return 2
    except (OSError, UnicodeDecodeError) as exc:
        # A .gitignore or CLAUDE.md that is not UTF-8, a file or folder that cannot be written.
        print(f"install.py: stopped, a file could not be read or written: {exc}. Fix it and re-run.",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
