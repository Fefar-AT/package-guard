#!/usr/bin/env python3
# /// script
# requires-python = "==3.11.*"
# ///
"""Package Guard — Claude Code PreToolUse hook for Bash package commands.

Reads the hook event JSON on stdin and prints a PreToolUse permission
decision. Unrelated commands produce no output (normal permission flow).

Failure policy: internal errors while evaluating a package operation fail
closed (deny / exit 2). Standard library only.
"""
from __future__ import annotations

import dataclasses
import fnmatch
import functools
import glob
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import textwrap
import time
import zipfile
from concurrent import futures
from datetime import timedelta
from pathlib import Path
from typing import NamedTuple

# The floor, checked before the siblings are imported so an old interpreter gets
# a sentence naming the cause instead of an ImportError about a module nobody has
# heard of. Runner-agnostic on purpose: this fires under uv, under bare python3,
# and on a machine the installer never ran on. Exit 2, because this is the gate.
if sys.version_info < (3, 11):
    print(
        "Package Guard: needs Python 3.11 or newer (manifest parsing uses tomllib); "
        f"this interpreter is {sys.version_info.major}.{sys.version_info.minor}. "
        "Failing closed -- nothing was installed.",
        file=sys.stderr,
    )
    sys.exit(2)

sys.path.insert(0, str(Path(__file__).resolve().parent))
# Module-level imports run before main(), so main()'s fail-closed handler cannot
# see them. An ImportError here would exit 1 with a traceback, and Claude Code
# treats a non-2 exit as a non-blocking error -- the command proceeds and the
# guard is absent while appearing installed. tomllib (manifest.py) needs 3.11+;
# the same hole opens for any syntax error or missing file in these four modules.
try:
    import tomllib  # noqa: E402
    import baseline  # noqa: E402
    import bench_config  # noqa: E402
    import bench_gate  # noqa: E402
    import legacy  # noqa: E402
    import bun_lock  # noqa: E402,F401
    import disk_guard  # noqa: E402
    import environment as pg_environment  # noqa: E402
    import lock_errors  # noqa: E402,F401
    import manifest as pg_manifest  # noqa: E402
    import mode as pg_mode  # noqa: E402
    import pm_config  # noqa: E402
    import pnpm_lock  # noqa: E402,F401
    import parser as pg_parser  # noqa: E402
    import shell as pg_shell  # noqa: E402
    import sources  # noqa: E402
    import store  # noqa: E402
    import transcript  # noqa: E402
    import vetting  # noqa: E402
    import yarn_lock  # noqa: E402,F401
except Exception as _exc:  # pragma: no cover - exercised by test_import_guard
    print(
        f"Package Guard: hook modules failed to load ({_exc.__class__.__name__}: {_exc}); "
        "failing closed. Package Guard requires Python 3.11+.",
        file=sys.stderr,
    )
    sys.exit(2)

_REQUIRED_CLI_FLAGS = {"--no-project", "--no-config", "--no-python-downloads"}

# A state-changing call to Package Guard's own CLI. If this appears in a command
# that _guard_cli_call() could not recognise as a clean, standalone invocation
# (compound syntax, a wrapper, unbalanced quotes), the human approval gate would
# be skipped silently — so fail closed instead. Narrow in its verbs: 'show' and
# ordinary reads of the source file (cat/grep) are unaffected; not in where the CLI
# lives (`_names_cli_verb` reads every other path to it). `reconcile` and
# `audit` are here because an installed project's sandbox excludes them: a
# wrapped or prefixed form would run outside it. `mode` is here because only
# its exact standalone form is told apart from turning the guard down; it is
# matched only as a word of its own, so `cli.py mode.py` (two file names) is not.
# `on`, `warn` and `off` are spellings of `mode` (mode.FRIENDLY_VERBS), so a wrapped
# `cli.py off` fails closed exactly as a wrapped `cli.py mode off` does; `on` is also
# in the sandbox's excluded commands (install.SANDBOX_EXCLUDED), as `mode` is, because
# it writes guard state. `status` is the fourth spelling but is not here, as `show` is
# not: it only reads, and in a plugin any `cli.py status` would match, which would
# refuse the user's own `python cli.py status` in other projects. `env` declares the
# bench's environment (environment.py): in a plugin only `env dev` counts, for the
# same reason, since `env` and `env test` only show or tighten.
_STATE_VERBS = (r"(?P<verb>(?:approve|decline|undecline|revoke|reconcile|audit)\b"
                r"|(?:on|warn|off|mode|env|baseline|git-owners|bench-config)(?![\w.\-]))")
_PLUGIN_STATE_VERBS = (r"(?P<verb>(?:approve|decline|undecline|revoke|reconcile|audit)\b"
                       r"|(?:on|warn|off|mode|baseline|git-owners|bench-config)(?![\w.\-])"
                       r"|env\s+(?:--root\s+\S+\s+)?dev\b)")
_GUARD_CLI_HINT = re.compile(r"package_guard/cli\.py[\"']?\s+" + _STATE_VERBS)
# A plugin's guard lives wherever the plugin is installed, and it gates every project
# on the machine, where `cli.py` is one of the most common file names. So a cli.py named
# with one of those verbs counts only when it may be this guard's own
# (`_may_be_own_cli`): `python src/cli.py audit` in someone's project is not. A file
# install reads a relative `cli.py` the same way (`_PROJECT_CLI_HINT`): run from inside
# the guard's folder, or after a `cd` into it, `python3 cli.py approve` carries no
# `package_guard/` for the hint above to see. Each path pattern starts only where a word
# starts (`(?<!\S)`): it finds the same matches, and a 100,000-character word is read once
# instead of once per character, which took the hook past its time limit.
_PLUGIN_CLI_HINT = re.compile(r"(?<!\S)(?P<path>\S*)(?i:cli\.py)[\"']?\s+" + _PLUGIN_STATE_VERBS)
_PROJECT_CLI_HINT = re.compile(r"(?<!\S)(?P<path>\S*)(?i:cli\.py)[\"']?\s+" + _STATE_VERBS)
# The CLI run as a module: `python3 -m cli approve`, `-Bm cli`, `--module cli` (uv run),
# `-m runpy cli`, `-m package_guard.cli`. Python's options that take no value may be
# grouped in front of `m` (parser._python_module reads the same options).
_MODULE_HEAD = (r"(?:^|[\s;&|(`'\"])-(?:[bBdEhiIOPqRsSuvVx]*m[ \t]*|-module(?:=|[ \t]+))"
                r"(?:runpy[ \t]+)?(?P<module>[A-Za-z_][\w.]*)[\"']?\s+")
_MODULE_CLI_HINT = re.compile(_MODULE_HEAD + _STATE_VERBS)
_PLUGIN_MODULE_CLI_HINT = re.compile(_MODULE_HEAD + _PLUGIN_STATE_VERBS)
# Any file named on the line with one of those verbs after it: a link to the guard's
# cli.py made earlier (`python3 x.py approve`) is the guard's CLI under another name.
# Counted only when the file system shows it is (`_may_be_own_cli`, strict).
_WORD_START = r"(?<![^\s;&|()<>`'\"])"
_WORD_CLI_HINT = re.compile(_WORD_START + r"(?P<path>[^\s;&|()<>`'\"]+)[\"']?\s+" + _STATE_VERBS)
_PLUGIN_WORD_CLI_HINT = re.compile(_WORD_START + r"(?P<path>[^\s;&|()<>`'\"]+)[\"']?\s+"
                                   + _PLUGIN_STATE_VERBS)
# Python code on the line (`-c`, a heredoc, a pipe): what it runs cannot be read, so code
# that loads the guard's own modules from its folder (`import cli`, `import store`,
# `runpy.run_path('…/cli.py')`) is refused whatever it does with them.
_PYTHON_WORD = re.compile(r"(?:^|[\s;&|(`'\"/=])(?:[\w.-]*(?:python|pypy|graalpy)[\w.-]*|py)"
                          r"(?=[\s;&|)`'\"]|$)", re.IGNORECASE)
_IMPORT_FROM = re.compile(r"\bfrom[ \t]+(?P<module>[\w.]+)[ \t]+import[ \t]+\(?(?P<names>[\w., \t]+)")
_IMPORT_PLAIN = re.compile(r"(?<![\w.])import[ \t]+(?P<names>[\w.]+(?:[ \t]+as[ \t]+\w+)?"
                           r"(?:[ \t]*,[ \t]*[\w.]+(?:[ \t]+as[ \t]+\w+)?)*)")
_IMPORT_CALL = re.compile(r"\b(?:run_module|import_module|__import__|find_spec)[ \t]*\([ \t]*"
                          r"(?P<q>['\"])(?P<module>[\w.]+)(?P=q)")
_FILE_LOADERS = re.compile(r"\b(?:run_path|open|exec|execfile|compile|spec_from_file_location"
                           r"|SourceFileLoader|load_source|read_text|read_bytes)\b")
_PY_FILE_LITERAL = re.compile(r"['\"](?P<path>[^'\"\s]*\.py)['\"]", re.IGNORECASE)
_SYS_PATH_ADD = re.compile(r"\bsys\.path\.(?:insert|append)[ \t]*\((?:[ \t]*-?\d+[ \t]*,)?[ \t]*"
                           r"(?P<q>['\"])(?P<entry>[^'\"]*)(?P=q)[ \t]*\)")
_PYTHONPATH_SET = re.compile(r"(?:^|[\s;&|(`'\"])PYTHONPATH=(?P<value>[^\s;&|()`]*)")
# The guard's CLI reached some other way: the people's launcher `pg` given any
# argument, or run.sh handed cli.py. Neither is a form the checks above can
# read, so Claude is refused both and pointed at the one it may use. A plain
# read (`cat …/pg`) names no argument after it and still runs.
_LAUNCHER_HINT = re.compile(r"package_guard/pg(?![\w.\-])\s+\S|run\.sh\s+\S*cli\.py")
# The shell removes quotes and backslashes before it runs anything, so
# `'…/cli.py' approve`, `cli.py \mode` and `cli.py m''ode` are the same calls.
_SHELL_QUOTING = re.compile(r"[\"'\\]")
# Reading the launcher is not running it: a segment whose command word only reads files
# (`cat`, `head`, `less`, `grep … pg`, `sed -n`, `wc`) is not a launcher run. Anything else
# that names the launcher with an argument -- the launcher itself, `sh`/`bash` with it as the
# script, `exec`, `source`, `.`, `xargs`, `env` -- still is.
_SEGMENT_SPLIT = re.compile(r"&&|\|\||[;|&\n()`]")
_READING_WORDS = frozenset({"cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep",
                            "wc", "nl", "ls", "file", "stat", "sed"})
_LAUNCHER_OPERAND = re.compile(r"[^-]\S*package_guard/pg")
_SED_PRINT_SCRIPT = re.compile(r"(?:[0-9$,]+)?[p=]")


def _only_reads(segment: str) -> bool:
    try:
        words = shlex.split(segment)
    except ValueError:
        words = segment.split()
    while words and re.fullmatch(r"[A-Za-z_]\w*=\S*", words[0]):
        words = words[1:]
    if not words or os.path.basename(words[0]) not in _READING_WORDS:
        return False
    # Only a whole word that is the launcher's path is a file being read; an option value, a
    # sed script or a longer string that merely holds it could be run (`sed 1e`).
    for word in words[1:]:
        if "run.sh" in word or ("package_guard/pg" in word and not _LAUNCHER_OPERAND.fullmatch(word)):
            return False
    if os.path.basename(words[0]) == "sed":
        if "-n" not in words or any(w.startswith("-i") or w == "--in-place" for w in words):
            return False
        operands = [w for w in words[1:] if not w.startswith("-")]
        return bool(operands) and _SED_PRINT_SCRIPT.fullmatch(operands[0]) is not None
    return True


# The launcher by any path (`sh pg approve`, `./pg off`, `../package_guard/pg on`): counted when
# it resolves to the guard's own `pg` (`_runs_own_file`).
_PG_WORD = re.compile(r"(?:^|(?<=[\s;&|()<>`'\"=]))(?P<path>(?:[^\s;&|()<>`'\"]*/)?pg)"
                      r"(?![\w.\-])[\"']?[ \t]+\S")


def _runs_launcher(command: str, cwd=None, owns=(), loose=False) -> bool:
    """The command runs the people's launcher (`pg`) or hands `run.sh` the CLI, read as written
    and again with the shell's quoting removed. Reading the launcher does not count. With
    `owns` (the guard's own cli.py files), a `pg` named by a relative path or from inside
    the guard's folder counts too."""
    launchers = tuple(os.path.join(os.path.dirname(own), "pg") for own in owns)
    for text in (command, _SHELL_QUOTING.sub("", command)):
        for segment in _SEGMENT_SPLIT.split(text):
            hit = _LAUNCHER_HINT.search(segment) or (launchers and any(
                _runs_own_file(match.group("path"), text, cwd, launchers, loose)
                for match in _PG_WORD.finditer(segment)))
            if hit and not _only_reads(segment):
                return True
    return False

# The guard's CLI run with its subcommand not written after it: handed over by `xargs`,
# a pipe or an expansion (`echo approve <id> | xargs python3 …/cli.py`). The checks that
# put a prompt in front of `approve` read the subcommand from the text, so such a run
# would reach the CLI with no prompt.
_CLI_RUNNERS = re.compile(r"(?:python[0-9.]*|pypy[0-9.]*|uv|uvx|xargs|env|sh|bash|zsh|dash|ksh|exec"
                          r"|source|\.|nohup|time|command|sudo|parallel|cli\.py)")
_CLI_NAMED = re.compile(r"package_guard/cli\.py(?:\s+(\S+))?")
_CLI_WORDS_AFTER = frozenset({"show", "approve", "decline", "undecline", "revoke", "reconcile",
                              "audit", "mode", "baseline", "git-owners", "bench-config", "env",
                              "status", "on", "warn", "off", "--help", "-h"})


# A cli.py named by a relative path, which `_runs_cli_blind` resolves.
_CLI_NAMED_ANY = re.compile(r"(?:^|(?<=[\s;&|()<>`'\"=]))(?P<path>[^\s;&|()<>`'\"]*(?i:cli\.py))"
                            r"(?![\w.\-])(?:\s+(?P<next>\S+))?")


def _runs_cli_blind(command: str, cwd=None, owns=(), loose=False) -> bool:
    for text in (command, _SHELL_QUOTING.sub("", command)):
        for segment in _SEGMENT_SPLIT.split(text):
            words = segment.split()
            while words and re.fullmatch(r"[A-Za-z_]\w*=\S*", words[0]):
                words = words[1:]
            if not words or not _CLI_RUNNERS.fullmatch(os.path.basename(words[0])):
                continue
            named = _CLI_NAMED.search(segment) if "package_guard/cli.py" in text else None
            if named is not None:
                after = named.group(1)
            else:
                # The same run by another path to the guard's own cli.py: from inside its
                # folder, after a `cd` into it, or through a link.
                named = next((match for match in _CLI_NAMED_ANY.finditer(segment) if owns
                              and _runs_own_file(match.group("path"), text, cwd, owns, loose)), None)
                if named is None:
                    continue
                after = named.group("next")
            if _SHELL_QUOTING.sub("", after or "") not in _CLI_WORDS_AFTER:
                return True
    return False


# A mode verb that turns the guard down, named inside a compound command.
_MODE_DOWN_HINT = re.compile(r"cli\.py\s+(?:warn|off|mode)(?![\w.\-])")


# Characters that end a command word before the path glued to them (`x;./cli.py`,
# `(cli.py`, `F=cli.py`), and those that make a path one the text does not show (a
# control character among them: bash drops a NUL that zsh keeps).
_PATH_LEAD = re.compile(r"\A.*[;|&(<>=]", re.DOTALL)  # from the start only: one pass
_PATH_UNKNOWN = re.compile(r"[$`~*?\[\]{})\x00-\x08\x0b-\x1f\x7f]")
# A directory change on the line: the shell's own, `env -C`/`--chdir`, and the `-C`,
# `--directory` and `--cwd` of the tools that run something from another folder.
_CHANGES_DIRECTORY = re.compile(r"(?:^|[\s;&|(`])(?:cd|pushd|popd|chdir)(?![\w.\-])"
                                r"|--directory|--cwd|--chdir|\s-C(?!-)")


# `cd <folder>` with the folder a plain literal word: no quote, expansion, glob or escape.
_ONE_PLAIN_CD = re.compile(r"(?:^|[\s;&|(])cd[ \t]+([A-Za-z0-9_./@+,:-]+)(?=[\s;&|)]|$)")


def _same_file(path: str, own: str) -> bool:
    """`path` is `own`, links followed. A path that cannot be resolved or compared may be:
    every caller asks about a path that is already a candidate."""
    try:
        if os.path.realpath(path) == own:
            return True
        if not os.path.exists(own):
            return False  # this guard's file is not there (a project without its copy)
        return os.path.exists(path) and os.path.samefile(path, own)
    except (OSError, ValueError):
        return True


_ARCHIVES = (".zip", ".pyz", ".egg", ".whl")


def _holds_guard_store(folder: str) -> bool:
    """`folder` holds a copy of the guard's `store.py` (the module every guard file uses)."""
    sibling = os.path.join(folder, "store.py")
    if not os.path.isfile(sibling):
        return False
    with open(sibling, "rb") as handle:
        return b"CLI_SUFFIX" in handle.read(1 << 20)


def _guard_copy(path: str, owns, on_error=False) -> bool:
    """`path` is a copy of the guard: a file with the bytes of one of `owns`; a Python file
    beside a copy of the guard's `store.py` (a copied folder runs as the guard, `--root` or
    CLAUDE_PROJECT_DIR naming the project it writes to); a folder that holds that copy; or
    an archive that holds it (Python imports from a zip on `PYTHONPATH`). `on_error` is the
    answer when the file system cannot be read."""
    try:
        if os.path.isdir(path):
            return _holds_guard_store(path)
        if not os.path.isfile(path):
            return False
        lowered = path.lower()
        if lowered.endswith(_ARCHIVES):
            with zipfile.ZipFile(path) as archive:
                return any(os.path.basename(info.filename) == "store.py" and info.file_size < (1 << 20)
                           and b"CLI_SUFFIX" in archive.read(info) for info in archive.infolist())
        size = os.path.getsize(path)
        for own in owns:
            if os.path.isfile(own) and os.path.getsize(own) == size:
                with open(path, "rb") as mine, open(own, "rb") as theirs:
                    if mine.read() == theirs.read():
                        return True
        if lowered.endswith(".py"):
            return _holds_guard_store(os.path.dirname(path) or ".")
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile):
        return on_error
    return False


def _is_own(path: str, owns) -> bool:
    """A candidate path is one of `owns`, a link to it or a copy; an error reading it fails closed."""
    return any(_same_file(path, own) for own in owns) or _guard_copy(path, owns, on_error=True)


def _within(path: str, folder: str) -> bool:
    """`path` is `folder` or inside it, links followed, in any letter case."""
    try:
        path, folder = os.path.realpath(path).casefold(), os.path.realpath(folder).casefold()
        return os.path.commonpath([path, folder]) == folder
    except ValueError:
        return False


def _own_clis(root, plugin) -> tuple:
    """This guard's own cli.py files, links resolved: the running copy's and, in a file
    install, the project's own (`root/.claude/hooks/package_guard/cli.py`)."""
    owns = [os.path.realpath(store.own_cli())]
    if not plugin and root is not None:
        project = os.path.realpath(os.path.join(str(root), store.CLI_SUFFIX))
        if project not in owns:
            owns.append(project)
    return tuple(owns)


def _may_be_own_cli(word: str, text: str, cwd, owns=None, strict=False, literal=False) -> bool:
    """`word`, a path in the command `text` (by default one ending in `cli.py`), may be
    one of `owns` (by default this guard's own cli.py). False only when the text shows it
    is another file: a literal path that is not one of them, on a line that does not name
    the guard's folder. Anything the text does not settle (an expansion, `~`, a glob, a
    relative path beside a directory change that names the folder, a shell started inside
    the guard's folder) may be. `strict`: only a path the text settles, and that the file
    system shows is one of `owns` (a link or a copy of it), counts. `literal`: `word` is
    whole (a Python string, a module's file), not a shell word a quote may have cut."""
    owns = tuple(owns) if owns else (os.path.realpath(store.own_cli()),)
    folders = tuple(dict.fromkeys(os.path.dirname(own) for own in owns))
    lowered = text.lower()
    if not strict:
        if any(folder.lower() in lowered for folder in folders) or "claude_plugin_root" in lowered:
            return True
        plugin_root = os.environ.get("CLAUDE_PLUGIN_ROOT")
        if plugin_root and plugin_root.rstrip("/").lower() in lowered:
            return True
        # A line continuation, `=`, or a quote on the line can hide part of a path from the
        # word read here (`gua\<newline>rd/cli.py`, `"a b/../x/cli.py"`). A bare `cli.py`
        # in quoted prose ('fix the cli.py mode flag') is no path at all.
        if "\\\n" in text or ("=" in word and not literal):
            return True
    path = word if literal else _PATH_LEAD.sub("", word)
    if _PATH_UNKNOWN.search(path) or "\\" in path:
        return not strict
    before = text[:max(text.find(word), 0)]
    if (not strict and not literal and "/" in path
            and (before.count('"') % 2 or before.count("'") % 2)):
        return True  # the word starts inside a quote: the path began before the space
    if os.path.isabs(path):
        return _is_own(path, owns)
    base = os.path.realpath(str(cwd)) if cwd else os.getcwd()
    if not strict and any(_within(base, folder) for folder in folders):
        return True  # the shell is already inside the guard's folder
    if _is_own(os.path.join(base, path), owns):
        return True
    # A relative path beside a directory change. The folder can be reached without
    # spelling it (`cd pack*`, `cd "$D"`, `cd -`, `cd link/..`), so the text settles it
    # only for one `cd` to a plain literal folder, from which the path is then resolved.
    changes = _CHANGES_DIRECTORY.findall(text)
    if not changes:
        return False
    target = _ONE_PLAIN_CD.search(text)
    if len(changes) != 1 or target is None:
        return not strict
    target = target.group(1)
    if (target.startswith("-") or ".." in target.split("/")
            or (os.environ.get("CDPATH") and not target.startswith(("/", "./")))):
        return not strict
    landed = os.path.realpath(os.path.join(base, target))
    if not strict and any(_within(landed, folder) for folder in folders):
        return True
    return _is_own(os.path.join(landed, path), owns)


def _runs_own_file(word: str, text: str, cwd, owns, loose=False) -> bool:
    """A file the line runs by a path with no verb readable after it (`xargs python3
    cli.py`, `sh pg ...`) is one of `owns`: the file system shows it, or the line reaches
    the guard (`loose`, `_reaches_guard`) and the path may lead there. Never looser, which
    would refuse `python $D/cli.py build` in every project a plugin gates."""
    if _may_be_own_cli(word, text, cwd, owns, strict=True):
        return True
    path = _PATH_LEAD.sub("", word)
    return (loose and not _PATH_UNKNOWN.search(path)
            and _may_be_own_cli(word, text.replace("\\\n", " "), cwd, owns))


class _Reach(NamedTuple):
    """How a line reaches the guard's CLI outside the printed form: `how` is "named" (a
    path holding `package_guard/cli.py`, or in a plugin a `cli.py` that may be its own),
    "path" (another path to it: relative, after a directory change, a link or a copy),
    "module" (`-m`) or "inline" (Python code that loads the guard's modules); `verb` and
    `after` are the subcommand and the words after it, when the line shows them."""
    how: str
    verb: str | None
    after: tuple


def _words_after(text: str, end: int) -> tuple:
    """The plain words after position `end`, up to the end of that command."""
    rest = re.split(r"&&|\|\||[;|&\n()`<>]", text[end:], maxsplit=1)[0]
    return tuple(rest.split())


@functools.lru_cache(maxsize=8)
def _module_names(folder: str) -> frozenset:
    """The names the guard's own modules are imported by (`cli`, `store`, ...)."""
    try:
        names = {name[:-3] for name in os.listdir(folder) if name.endswith(".py")}
    except OSError:
        names = set()
    return frozenset(names | {"cli", "store"})


def _search_dirs(text: str, inline: bool) -> list:
    """Where Python looks for a module beside the working directory: the `PYTHONPATH`
    entries the line sets (and the one this hook was started with), and for code on the
    line the folders it adds to `sys.path`. None stands for an entry the text does not
    show."""
    dirs = []
    stripped = _SHELL_QUOTING.sub("", text)
    sets = list(_PYTHONPATH_SET.finditer(stripped))
    for match in sets:
        dirs += match.group("value").split(os.pathsep)
    if stripped.count("PYTHONPATH") > len(sets):
        dirs.append(None)  # `export PYTHONPATH`, `${PYTHONPATH}`, ...: not read here
    dirs += [entry for entry in os.environ.get("PYTHONPATH", "").split(os.pathsep) if entry]
    if inline:
        added = list(_SYS_PATH_ADD.finditer(text))
        dirs += [match.group("entry") for match in added]
        if len(re.findall(r"\bsys\.path\b", text)) > len(added):
            dirs.append(None)  # `sys.path[:0] = ...`, a folder built at run time
    return [None if entry is not None and (_PATH_UNKNOWN.search(entry) or "\\" in entry)
            else entry for entry in dirs if entry != ""]


def _module_may_be_own(module: str, text: str, cwd, owns, inline=False, loose=False) -> bool:
    """`module`, imported or run with `-m`, may be one of the guard's own modules. A name
    that holds `package_guard` is; a guard module's name (`cli`, `store`) is when it may
    resolve into the guard's folder (`_may_be_own_cli`) from the working directory, a
    directory change, or a search folder; any other name only when the file system shows
    it is a link to or a copy of the guard's CLI.

    Only on a line that reaches the guard (`loose`, `_reaches_guard`) does "may be" count;
    elsewhere the file system must show it. Otherwise `cd "$X" && python3 -c "from app
    import cli"` or `PYTHONPATH=$PWD python -m cli on` would be refused in every project."""
    parts = module.split(".")
    if "package_guard" in (part.lower() for part in parts):
        return True
    folders = tuple(dict.fromkeys(os.path.dirname(own) for own in owns))
    last = parts[-1]
    guard_module = any(last in _module_names(folder) for folder in folders)
    if inline and not guard_module:
        return False
    loose = guard_module and loose
    files = (tuple(os.path.join(folder, last + ".py") for folder in folders)
             if guard_module else owns)
    relative = "/".join(parts) + ".py"
    for entry in [""] + _search_dirs(text, inline):
        if entry is None:
            if loose:
                return True
            continue
        word = os.path.join(entry, relative) if entry else relative
        if _may_be_own_cli(word, text, cwd, files, strict=not loose, literal=True):
            return True
    return False


def _inline_reach(text: str, cwd, owns, loose=False) -> bool:
    """Python code on the line loads one of the guard's own modules, or one of its files,
    from where they may be the guard's (`_module_may_be_own`)."""
    for variant in (text, _SHELL_QUOTING.sub("", text)):
        if not _PYTHON_WORD.search(variant):
            continue
        modules = [match.group("module") for match in _IMPORT_CALL.finditer(text)]
        for match in _IMPORT_FROM.finditer(variant):
            modules.append(match.group("module"))
            modules += [f"{match.group('module')}.{name.split()[0]}"
                        for name in match.group("names").split(",") if name.split()]
        for match in _IMPORT_PLAIN.finditer(variant):
            modules += [name.split()[0] for name in match.group("names").split(",") if name.split()]
        if any(_module_may_be_own(module, text, cwd, owns, inline=True, loose=loose)
               for module in modules):
            return True
        if _FILE_LOADERS.search(text):
            # `runpy.run_path('cli.py')`, `exec(open('…/store.py').read())`: a guard module's
            # file that may be the guard's, or any file that is a link to or copy of its CLI.
            folders = tuple(dict.fromkeys(os.path.dirname(own) for own in owns))
            for match in _PY_FILE_LITERAL.finditer(text):
                path = match.group("path")
                stem = os.path.basename(path)[:-3].lower()
                if any(stem in _module_names(folder) for folder in folders):
                    files = tuple(os.path.join(folder, stem + ".py") for folder in folders)
                    if _may_be_own_cli(path, text, cwd, files, strict=not loose, literal=True):
                        return True
                elif _may_be_own_cli(path, text, cwd, owns, strict=True, literal=True):
                    return True
    return False


def _names_cli_verb(command: str, plugin: bool, cwd=None, root=None, loose=None) -> _Reach | None:
    """How the command reaches a state-changing guard CLI verb outside the printed form,
    read as written and again with the shell's quoting removed, or None. Text only: a
    verb built from a variable is out of reach, as for every hint here. A file install
    refuses every `package_guard/cli.py` with such a verb, and a plugin every `cli.py` that
    may be its own (`_may_be_own_cli`), as before. Any other `cli.py`, a module run with
    `-m`, a link and code on the line count when the file system shows they are the
    guard's, or, on a line that reaches the guard (`_reaches_guard`; `loose`), when they
    may be: so another project's `cli.py approve`, `cd -`, `$PWD` and line continuations
    are left alone. In a file install, `cwd` defaults to the project root."""
    texts = (command, _SHELL_QUOTING.sub("", command))
    owns = _own_clis(root, plugin)
    if not plugin:
        cwd = cwd or root
        for text in texts:
            match = _GUARD_CLI_HINT.search(text)
            if match:
                return _Reach("named", match.group("verb"), _words_after(text, match.end("verb")))
    if loose is None:
        loose = _reaches_guard(command, cwd, root, plugin) is not None
    path_hint, module_hint, word_hint = (
        (_PLUGIN_CLI_HINT, _PLUGIN_MODULE_CLI_HINT, _PLUGIN_WORD_CLI_HINT) if plugin
        else (_PROJECT_CLI_HINT, _MODULE_CLI_HINT, _WORD_CLI_HINT))
    for text in texts:
        for match in path_hint.finditer(text):
            # A plugin keeps the reading it shipped with, so no project it gates is refused
            # anything it was not refused before.
            if _may_be_own_cli(match.group("path") + "cli.py", text, cwd, owns,
                               strict=not (plugin or loose)):
                verb = match.group("verb").split()[0]
                return _Reach("named" if plugin else "path", verb,
                              _words_after(text, match.start("verb") + len(verb)))
        for match in module_hint.finditer(text):
            if _module_may_be_own(match.group("module"), text, cwd, owns, loose=loose):
                verb = match.group("verb").split()[0]
                return _Reach("module", verb, _words_after(text, match.start("verb") + len(verb)))
        for match in word_hint.finditer(text):
            path = match.group("path")
            if (not path.lower().endswith("cli.py") and not path.startswith("-")
                    and _may_be_own_cli(path, text, cwd, owns, strict=True)):
                verb = match.group("verb").split()[0]
                return _Reach("path", verb, _words_after(text, match.start("verb") + len(verb)))
    if _inline_reach(command, cwd, owns, loose):
        return _Reach("inline", None, ())
    return None


_REACH_HOW = {
    "path": "by a path other than the one Package Guard prints (a relative path, a directory "
            "change into its folder, a link or a copy of it)",
    "module": "as a Python module (`-m`)",
}


def _reach_tail(reach: _Reach) -> list:
    """The words after the verb, quotes removed and without `--root X` (the printed form
    adds its own)."""
    words = [_SHELL_QUOTING.sub("", word) for word in reach.after]
    if "--root" in words:
        at = words.index("--root")
        words = words[:at] + words[at + 2:]
    return words


def _reach_decision(reach: _Reach, root, transcript_path=None) -> dict:
    """The refusal for a `_Reach` other than "named". A form that is the person's alone
    (`env dev`, `git-owners add`) keeps its own refusal, so the agent is never told to
    run it by itself instead; the hook's decisions for these verbs only read."""
    tail = _reach_tail(reach)
    if (reach.how != "inline" and reach.verb in _RAW_TAIL_VERBS
            and not any(_PATH_UNKNOWN.search(word) for word in tail)):
        own = _handle_cli((reach.verb, tail), root, transcript_path)
        if own["hookSpecificOutput"]["permissionDecision"] == "deny":
            return own
    return _decision("deny", _reach_refusal(reach, root))


def _reach_refusal(reach: _Reach, root) -> str:
    """The refusal for a `_Reach` other than "named": what was wrong, and the exact command
    to run instead, with the subcommand and review ids the line shows."""
    if reach.how == "inline" or reach.verb is None:
        return ("PACKAGE_GUARD_UNSUPPORTED: this Python code loads Package Guard's own CLI or "
                "modules from its folder. Package Guard cannot read what such code does, and it "
                "could change what Package Guard allows with no permission prompt.\n"
                "- To read Package Guard's files, use the Read tool, or `cat`, `grep` or `jq` with "
                f"their path from the project root ({root}), with no interpreter.\n"
                "- To run its CLI, run it as its own command, exactly as:\n  "
                f"{store.cli_command(root, '<subcommand>', '...').rstrip()}\n"
                f"- {_OWN_PROGRAM}")
    words = _reach_tail(reach)
    if reach.verb in ("approve", "decline", "undecline", "revoke"):
        ids = [word for word in words if _REVIEW_ID_TOKEN.match(word)]
        args = " ".join(dict.fromkeys(ids)) or "<review-id> ..."
    elif reach.verb in ("reconcile", "audit"):
        args = ""
    elif any(_PATH_UNKNOWN.search(word) for word in words):
        args = "..."
    else:
        args = shlex.join(words)
    return (f"PACKAGE_GUARD_UNSUPPORTED: this runs Package Guard's own CLI {_REACH_HOW[reach.how]}, "
            "where Package Guard cannot show the user its permission prompt first. Run it as its "
            "own command, with nothing before or after it, exactly as:\n  "
            f"{store.cli_command(root, reach.verb, args).rstrip()}\n"
            f"{_OWN_PROGRAM}")


# ---------------------------------------------------------------------------
# The line rule: a line that may run code and reaches the guard's files is refused
#
# Reading each spelling of the guard's CLI does not converge: `from store import *`,
# `import(`, `__import__("cli")`, `run_module(mod_name=...)`, `pkgutil.resolve_name`,
# `-m cli $V`, `$(echo approve)`, globs, `C=<path>; python3 $C`, `find -exec`, `for f in`,
# `cat cli.py | python3 -`, `CDPATH=... cd`. So a Bash line is refused, whatever it spells,
# when it may run code (`_runs_code`) and reaches the guard's code or state
# (`_reaches_guard`): the shell is, or the line changes, into one of their folders, or the
# line's text names one of them. The precise readings above stay, for lines that reach
# the guard only through the file system (a link, a copy) and to choose the message.
# ---------------------------------------------------------------------------

# Command words that run a program, a script or code given to them, or run another
# command. Python, PyPy and GraalPy by any version suffix are matched by pattern.
_RUNNERS = frozenset({
    "py", "uv", "uvx", "sh", "bash", "zsh", "dash", "ksh", "mksh", "fish", "csh", "tcsh",
    "node", "nodejs", "deno", "bun", "perl", "ruby", "php", "lua", "tclsh", "osascript",
    "eval", "source", ".", "exec", "xargs", "env", "parallel", "command", "builtin", "nohup",
    "timeout", "watch", "sudo", "doas", "time", "nice", "ionice", "stdbuf", "script", "expect",
    "setsid", "unbuffer", "chroot"})
_PYTHON_HEAD = re.compile(r"(?:python|pypy|graalpy|jython)[\w.-]*", re.IGNORECASE)
_FIND_RUNS = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
# Interpreters that take code on the line (`-c`, `-e`) or on standard input.
_INLINE_FLAGS = re.compile(r"-[A-Za-z]*[ce]\Z|-\Z")
_OWN_PROGRAM = ("If this is your project's own program, not Package Guard's, run it from the "
                "project root by its path, in one command, with no Package Guard path or folder on "
                "the line.")
# Wrappers that run another command: they hand no code of their own to an interpreter.
_WRAPPERS = frozenset({"xargs", "env", "exec", "command", "builtin", "nohup", "time", "timeout",
                       "watch", "sudo", "doas", "nice", "ionice", "stdbuf", "setsid", "unbuffer",
                       "chroot", "parallel"})


@functools.lru_cache(maxsize=16)
def _lexed(command: str):
    """`shell.segment(command)`, read once per command for the line rule's checks, which
    only read the segments."""
    return pg_shell.segment(command)


def _is_runner(name: str) -> bool:
    return name in _RUNNERS or bool(_PYTHON_HEAD.fullmatch(name))


def _runs_code(command: str, depth: int = 0) -> bool:
    """The line may run a program or code: a command word that runs one (`_RUNNERS`, any
    Python), `find` with `-exec`, a path run directly, a command word built at run time, or
    a substitution that runs one. A line the lexer cannot read may. `grep -rn python`,
    `git`, `ssh host '...'` and `docker compose run web python ...` do not run code here."""
    segments, lexed = _lexed(command)
    if not lexed or depth > 4:
        return True
    for segment in segments:
        for inner in segment.substitutions:
            if inner is None or _runs_code(inner, depth + 1):
                return True
        _assignments, words = pg_shell.strip_assignments(segment.words)
        words = pg_shell.strip_keywords(words)
        if not words:
            continue
        head = words[0]
        if head.dynamic:
            return True
        name = os.path.basename(_SHELL_QUOTING.sub("", head.text))
        if _is_runner(name):
            return True
        if name == "find" and _find_runs(words):
            return True
        if "/" in head.text and name not in pg_parser.verbs.READ_ONLY_HEADS:
            return True
    return False


def _find_runs(words) -> bool:
    """`find ... -exec <program>` (or `-execdir`, `-ok`) with a program that is not a reader:
    `find . -exec grep -l x {} \\;` only reads."""
    for index, word in enumerate(words[1:], start=1):
        if word.text in _FIND_RUNS:
            program = words[index + 1] if index + 1 < len(words) else None
            if program is None or program.dynamic:
                return True
            name = os.path.basename(_SHELL_QUOTING.sub("", program.text))
            if name not in pg_parser.verbs.READ_ONLY_HEADS:
                return True
    return False


def _guard_places(root, plugin) -> tuple:
    """(code folders, state folders, the project's `.claude`): where the guard's files are.
    In a plugin the code folder is the guard's own `guard/package_guard`; the plugin's
    other folders (skills, scripts) are not the guard's, but its launcher files are
    (`_guard_files`)."""
    code = [os.path.dirname(own) for own in _own_clis(root, plugin)]
    home = Path.home()
    state = [os.path.realpath(str(home / ".config" / "package-guard")),
             os.path.realpath(str(store.approvals_dir().parent))]
    near = []
    if root is not None:
        state.insert(0, os.path.realpath(os.path.join(str(root), ".claude", "package-guard")))
        near.append(os.path.realpath(os.path.join(str(root), ".claude")))
    return tuple(dict.fromkeys(code)), tuple(dict.fromkeys(state)), tuple(near)


def _guard_files(plugin) -> tuple:
    """The plugin's own files outside its guard folder that run the guard."""
    plugin_root = store.plugin_root() if plugin else None
    if not plugin_root:
        return ()
    return (os.path.join(plugin_root, "scripts", "pg-run"), os.path.join(plugin_root, "install.py"))


# Options that run a command from another folder: `env -C dir`, `env --chdir=dir`,
# `uv run --directory dir`, `bun --cwd dir`.
_RUN_IN_FOLDER = frozenset({"--chdir", "--directory", "--cwd"})


def _cdpath(text: str) -> list:
    """The CDPATH entries the line sets, and the one this hook was started with."""
    entries = []
    for match in re.finditer(r"(?:^|[\s;&|(])(?:export[ \t]+)?CDPATH=([^\s;&|()]*)", text):
        entries += match.group(1).split(os.pathsep)
    entries += os.environ.get("CDPATH", "").split(os.pathsep)
    return [entry for entry in entries if entry]


def _landings(command: str, cwd) -> list:
    """Every folder the line may run something in after a directory change, links resolved:
    each `cd`/`pushd`/`chdir` to a literal folder, read from the one before (and through
    CDPATH), and the folder of `env -C`, `--chdir`, `--directory` or `--cwd`. A change the
    text does not settle (`cd "$X"`, `cd -`, `popd`) is not followed: what it reaches is
    the business of the text checks."""
    segments, lexed = _lexed(command)
    if not lexed:
        return []
    cdpath = _cdpath(_SHELL_QUOTING.sub("", command))
    current = os.path.realpath(str(cwd)) if cwd else None
    found = []

    def resolve(target, base, through_cdpath):
        if target.startswith("~"):
            target = os.path.expanduser(target)
        if os.path.isabs(target):
            return [os.path.realpath(target)]
        bases = []
        if through_cdpath and not target.startswith(("./", "../")) and target not in (".", ".."):
            bases += [entry if os.path.isabs(entry) else os.path.join(base or "", entry)
                      for entry in cdpath]
        bases.append(base)
        return [os.path.realpath(os.path.join(where, target)) for where in bases if where]

    for segment in segments:
        _assignments, words = pg_shell.strip_assignments(segment.words)
        words = pg_shell.strip_keywords(words)
        if not words:
            continue
        name = os.path.basename(words[0].text)
        if name in pg_parser.verbs.CD_COMMANDS:
            operands = [w for w in words[1:] if not w.text.startswith("-") or w.text == "-"]
            if operands and operands[0].dynamic and _GLOB_ONLY.fullmatch(operands[0].text):
                places = _glob_paths(operands[0].text, current)
                found += places
                current = places[0] if len(places) == 1 else None
                continue
            if name == "popd" or (operands and (operands[0].dynamic or operands[0].text == "-")):
                current = None
                continue
            target = operands[0].text if operands else str(Path.home())
            places = resolve(target, current, True)
            found += places
            current = next((p for p in places if os.path.isdir(p)), places[-1] if places else None)
            continue
        for index, word in enumerate(words[1:], start=1):
            option, _sep, value = word.text.partition("=")
            folder = None
            if option in _RUN_IN_FOLDER:
                folder = value or (words[index + 1].text if index + 1 < len(words) else None)
            elif name == "env" and word.text.startswith("-C"):
                folder = word.text[2:] or (words[index + 1].text if index + 1 < len(words) else None)
            if folder and not pg_shell.is_dynamic(folder):
                found += resolve(folder, current, False)
    return found


def _within_any(path, folders) -> bool:
    return any(_within(path, folder) for folder in folders)


# A word that may expand to a guard location from where the line runs: `.claude` or
# `package-guard` with a glob, a variable or a substitution in it.
_EXPANDS = re.compile(r"[$`*?\[{]")
_ASSIGNED = re.compile(r"(?:^|[\s;&|(])([A-Za-z_]\w*)=(\S*)")


def _set_to_claude_and_used(text: str) -> str | None:
    """A variable the line sets to a `.claude` path and then expands."""
    for match in _ASSIGNED.finditer(text):
        if ".claude" in match.group(2).lower() and re.search(
                r"\$\{?" + re.escape(match.group(1)) + r"\b", text):
            return match.group(1)
    return None


def _reaches_guard(command: str, cwd, root, plugin):
    """Why the line reaches Package Guard's own code or state, or None.

    Only the guard's own folders count: its code folder and its state folders, never the
    rest of `.claude`, another plugin or skill, or a folder that merely has `package_guard`
    in its name. The line reaches them when the shell is in one, or a directory change on
    the line lands in one; a literal path on it resolves into one (links followed, from
    the working directory and every folder the line changes into), or is a copy of the
    guard; a glob on it matches one; a path built at run time has a literal part that
    leads into one; `find -exec` searches a folder that holds one; a `PYTHONPATH` entry
    is the folder that holds the code; or code on the line holds a string that is the
    start of a path into one. `$HOME`, `~` and `$CLAUDE_PROJECT_DIR` are read as their
    values, and in a plugin `$CLAUDE_PLUGIN_ROOT` too."""
    code, state, _near = _guard_places(root, plugin)
    folders = code + state
    files = _guard_files(plugin)
    base = cwd or (None if plugin else root)
    if base and _within_any(base, folders):
        return "the working directory is inside Package Guard's folders"
    landings = _landings(command, base)
    for place in landings:
        if _within_any(place, folders):
            return "the line changes directory into Package Guard's folders"
    if _finds_and_runs_in(command, base, folders):
        return "`find` runs a program on what it finds in a folder that holds Package Guard's"
    text = command.replace("\\\n", "")
    tokens = _line_words(command)
    bases = [where for where in [base] + landings if where]
    anchors = {os.path.realpath(str(where)) for where in bases} | {os.path.realpath(str(Path.home()))}
    if root is not None:
        anchors.add(os.path.realpath(str(root)))
    plugin_root = store.plugin_root() if plugin else None
    if plugin_root:
        anchors.add(plugin_root)
    owns = _own_clis(root, plugin)
    parents = tuple(os.path.dirname(folder) for folder in code)
    checked = 0
    for token in tokens[:4096]:
        name, sep, value = token.partition("=")
        if not sep or not re.fullmatch(r"[A-Za-z_]\w*", name):
            name, value = "", token
        for part in value.split(os.pathsep) if name else [value]:
            # A word with no `/`, `.`, `~` or glob in it is a name, not a path (a link with
            # a bare name is the precise readings' business): `w12`, `echo`, `approve`.
            if not part or len(part) > 4096 or not _MAY_BE_PATH.search(part) or checked > 512:
                continue
            checked += 1
            expanded = _expand_known(part, root, plugin)
            # In a plugin, its root followed by a path the text does not show may be the guard.
            if (plugin_root and expanded.startswith(plugin_root + os.sep)
                    and _UNSETTLED.search(expanded[len(plugin_root):])):
                return f"`{part[:60]}` may be Package Guard's own folder in this plugin"
            why = _path_reaches(expanded, bases, folders, files, owns, anchors,
                                parents if name in _SEARCH_PATHS else ())
            if why:
                return why
    code_text = " ".join(_inline_code_texts(command))
    if code_text:
        looked = 0
        for token in _CODE_TOKENS.split(_SHELL_QUOTING.sub("", code_text.replace("\\\n", ""))):
            if not token or len(token) > 4096 or not ("/" in token or ".claude" in token.lower()
                                                      or token.startswith("~")):
                continue
            looked += 1
            if looked > 512:
                break
            if _leads_into(_expand_known(token, root, plugin), bases, folders, anchors):
                return f"code on the line names `{token[:60]}`, which leads into Package Guard's folders"
    return None


# Words of a line, with quotes removed: the shell's separators and a substitution's brackets
# end a word, so `$(echo .claude/hooks/package_guard)` shows the path inside.
_PATH_TOKENS = re.compile(r"[\s;&|()<>`]+")
# The same for code on the line, where commas, `+`, brackets and `=` separate strings too.
_CODE_TOKENS = re.compile(r"[\s;&|()<>`,+\[\]{}=:]+")
# Variables that name the folders Python imports from: the folder that holds the guard's
# code counts there (`PYTHONPATH=.claude/hooks python3 -m package_guard.cli`).
_SEARCH_PATHS = frozenset({"PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE"})
_MAY_BE_PATH = re.compile(r"[/.~*?\[]")
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_UNSETTLED = re.compile(r"[$`*?\[{]")
_GLOB_ONLY = re.compile(r"[^$`{}]*[*?\[][^$`{}]*")
_KNOWN = re.compile(r"\$(?:\{(HOME|CLAUDE_PROJECT_DIR|CLAUDE_PLUGIN_ROOT)\}|(HOME|CLAUDE_PROJECT_DIR|CLAUDE_PLUGIN_ROOT)"
                    r"(?![A-Za-z0-9_]))")


def _line_words(command: str, depth: int = 0) -> list:
    """The words the line runs with, quotes removed: each command's words, its redirection
    targets and, read the same way, the text of each substitution. A heredoc body is data
    and not among them (code handed to an interpreter is read by `_inline_code_texts`). A
    line the lexer cannot read is split on the shell's separators."""
    segments, lexed = _lexed(command)
    if not lexed or depth > 4:
        return [token for token in _PATH_TOKENS.split(_SHELL_QUOTING.sub("", command.replace("\\\n", "")))
                if token]
    words = []
    for segment in segments:
        for word in segment.words:
            words += [token for token in _PATH_TOKENS.split(_SHELL_QUOTING.sub("", word.text)) if token]
        words += [_SHELL_QUOTING.sub("", target.text) for _op, target in segment.redirects if target.text]
        for inner in segment.substitutions:
            if inner:
                words += _line_words(inner, depth + 1)
    return words


def _expand_known(word: str, root, plugin) -> str:
    """`word` with `~`, `$HOME`, `$CLAUDE_PROJECT_DIR` and, in a plugin, `$CLAUDE_PLUGIN_ROOT`
    read as their values; any other variable stays."""
    values = {"HOME": str(Path.home())}
    if root is not None:
        values["CLAUDE_PROJECT_DIR"] = os.path.realpath(str(root))
    plugin_root = store.plugin_root() if plugin else None
    if plugin_root:
        values["CLAUDE_PLUGIN_ROOT"] = plugin_root
    if word == "~" or word.startswith("~/"):
        word = values["HOME"] + word[1:]
    return _KNOWN.sub(lambda m: values.get(m.group(1) or m.group(2), m.group(0)), word)


def _resolved(word: str, bases) -> list:
    if os.path.isabs(word):
        return [word]
    return [os.path.join(str(where), word) for where in bases]


def _path_reaches(word, bases, folders, files, owns, anchors, parents=()):
    """Why `word`, one word of the line, reaches the guard's folders, or None."""
    # bash drops a NUL that zsh keeps, and other control characters hide a path the same
    # way: the word is read without them too.
    plain = _CONTROL_CHARACTERS.sub("", word)
    if plain != word:
        found = _path_reaches(plain, bases, folders, files, owns, anchors, parents)
        if found:
            return found
        word = plain
    if "`" in word or "$" in word or "{" in word:
        return f"`{word[:60]}` may expand into Package Guard's folders" if _leads_into(
            word, bases, folders, anchors, partial=True) else None
    if _GLOB_ONLY.fullmatch(word):
        candidates = [path for where in bases or [None] for path in _glob_paths(word, where)]
    else:
        candidates = _resolved(word, bases)
        if re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", word):
            candidates += _resolved(word.replace(".", "/") + ".py", bases)  # a dotted module
    for path in candidates[:512]:
        try:
            resolved = os.path.realpath(path)
        except (OSError, ValueError):
            continue
        if (_within_any(resolved, folders) or any(_same_file(resolved, f) for f in files if os.path.exists(f))
                or resolved in parents or _guard_copy(path, owns)):
            return f"`{word[:60]}` is, links followed, Package Guard's"
    return None


def _glob_paths(pattern: str, base) -> list:
    """What a glob matches from `base`, at most 512 paths."""
    full = pattern if os.path.isabs(pattern) or not base else os.path.join(str(base), pattern)
    found = []
    try:
        for path in glob.iglob(full):
            found.append(os.path.realpath(path))
            if len(found) >= 512:
                break
    except (OSError, ValueError, RecursionError):
        return []
    return found


def _leads_into(word: str, bases, folders, anchors, partial=False) -> bool:
    """The literal start of `word` is the start of a path into one of `folders`, strictly
    inside the project, home or plugin it is read from: `.claude/hooks/$X` leads into the
    guard's code, `.claude/package-` into its state; `.claude/settings.json`, `$APP/x`,
    `./$X`, `../$X` and `/Users/$USER/x` lead nowhere."""
    literal = re.split(r"[$`*?\[{]", word, maxsplit=1)[0] if partial else word
    if not literal or literal in (".", "./", "/", "~"):
        return False
    whole = literal.endswith("/")  # the next component starts after it
    for start in _resolved(literal, bases):
        start = os.path.normpath(start)
        head, tail = os.path.split(start)
        try:
            start = os.path.realpath(start) if whole or os.path.exists(start) else os.path.join(
                os.path.realpath(head), tail)
        except (OSError, ValueError):
            continue
        if not any(start != anchor and _within(start, anchor) for anchor in anchors):
            continue
        folded = start.casefold()
        for folder in folders:
            target = folder.casefold()
            if (target == folded or target.startswith(folded + os.sep) or folded.startswith(target + os.sep)
                    or (not whole and target.startswith(folded))):
                return True
    return False

def _finds_and_runs_in(command: str, base, folders, depth: int = 0) -> bool:
    """`find <folder> ...` whose finds are run, where the folder searched holds, or is
    inside, one of `folders`: `find -exec <program>`, a `find` inside a substitution
    (`python3 $(find . -name cli.py)`), or one piped into `xargs` or another runner."""
    segments, lexed = _lexed(command)
    if not lexed or depth > 4:
        return False
    for index, segment in enumerate(segments):
        if any(inner and _finds_and_runs_in(inner, base, folders, depth + 1, )
               or (inner and _finds_in(inner, base, folders)) for inner in segment.substitutions):
            return True
        _assignments, words = pg_shell.strip_assignments(segment.words)
        words = pg_shell.strip_keywords(words)
        if not words or os.path.basename(words[0].text) != "find":
            continue
        following = segments[index + 1] if index + 1 < len(segments) else None
        feeds = bool(following and following.piped and following.words
                     and _is_runner(os.path.basename(following.words[0].text)))
        if (_find_runs(words) or feeds) and _find_roots_hold(words, base, folders):
            return True
    return False


def _finds_in(command: str, base, folders) -> bool:
    """`command` (a substitution's text) is a `find` that searches a folder holding one of
    `folders`: its output is a path the line goes on to use."""
    segments, lexed = _lexed(command)
    for segment in segments if lexed else ():
        _assignments, words = pg_shell.strip_assignments(segment.words)
        words = pg_shell.strip_keywords(words)
        if words and os.path.basename(words[0].text) == "find" and _find_roots_hold(words, base, folders):
            return True
    return False


def _find_roots_hold(words, base, folders) -> bool:
    roots = []
    for word in words[1:]:
        if word.text.startswith(("-", "(", "!")):
            break
        roots.append(word)
    for word in roots or [pg_shell.Word(".")]:
        if word.dynamic:
            continue
        try:
            searched = os.path.realpath(os.path.join(str(base or "."), word.text))
        except (OSError, ValueError):
            continue
        if any(_within(folder, searched) or _within(searched, folder) for folder in folders):
            return True
    return False


# ---------------------------------------------------------------------------
# A `find` that deletes
#
# `find . -name 'vetted.json' -delete` names no guard path and runs no program, so the
# text rules and the line rule both passed it. A `find` with a deleting action of its own
# (`-delete`, and the `-rm` of bfs, which Claude Code's Bash runs as `find`) is refused
# unless the hook can tell that no file of the guard's goes (`_find_spares`).
# ---------------------------------------------------------------------------
_FIND_HEADS = frozenset({"find", "gfind", "bfs"})
_FIND_DELETES = frozenset({"-delete", "-rm"})
# Words that make an expression more than tests joined by "and".
_FIND_BREAKS = frozenset({"-o", "-or", "!", "-not", "(", ")", ","})
# Options that follow links, or take a folder to search in a way this hook does not read:
# `-f` with its folder apart or attached (BSD `-f..`), and every `-f...` primary.
_FIND_FOLLOWS = re.compile(r"-f.*|-[PEXdsx]*[HL][HLPEXdsx]*")
# Primaries that do not delete, with the words each takes. A word built at run time that one
# of them takes is a value (a pattern, a file); any other such word may be an action.
_FIND_ARITY = {
    **dict.fromkeys(
        ("-type", "-xtype", "-maxdepth", "-mindepth", "-mtime", "-mmin", "-atime", "-amin", "-ctime",
         "-cmin", "-newer", "-anewer", "-cnewer", "-size", "-name", "-iname", "-path", "-ipath",
         "-wholename", "-iwholename", "-regex", "-iregex", "-lname", "-ilname", "-perm", "-user",
         "-group", "-uid", "-gid", "-links", "-inum", "-samefile", "-used", "-fstype", "-printf",
         "-regextype", "-context"), 1),
    **dict.fromkeys(
        ("-print", "-print0", "-ls", "-prune", "-quit", "-true", "-false", "-empty", "-xdev", "-depth",
         "-mount", "-a", "-and", "-readable", "-writable", "-executable", "-nouser", "-nogroup",
         "-noleaf", "-daystart", "-ignore_readdir_race", "-noignore_readdir_race", "-warn",
         "-nowarn"), 0),
}
_FIND_NEWER = re.compile(r"-newer[aBcmt][aBcmt]")
# A deleting word of find's own as a word of text (`--delete` and `--rm` are not).
_FIND_DELETING = re.compile(r"(?<![\w-])-(?:delete|rm)(?![\w-])")
# A folder the hook reads as typed: plain characters only (a space only inside quotes). A
# bracket, `#`, `^`, `<`, `!` and the like may be a pattern the shell expands.
_FIND_SAFE_START = re.compile(r"[\w@%+=:,./~ -]*")
# What may stand before a `find` that the rule reads through: for each word, the flags that
# take no value, the flags that take one, and the operands after its flags. A word not here
# before a `find` is a program the rule does not know.
_FIND_PREFIXES = {
    "command": ({"-p", "--"}, (), 0), "builtin": ((), (), 0), "exec": ((), (), 0),
    "eval": ((), (), 0), "nohup": ((), (), 0), "noglob": ((), (), 0), "nocorrect": ((), (), 0),
    "busybox": ((), (), 0), "coproc": ((), (), 0), "-": ((), (), 0), "unbuffer": ((), (), 0),
    "time": ({"-p", "--"}, (), 0), "setsid": ({"-w", "-f"}, (), 0), "repeat": ((), (), 1),
    "arch": ({"-arm64", "-arm64e", "-x86_64", "-i386"}, (), 0),
    "sudo": ({"-E", "-n", "-H", "-S", "-A", "-b", "--"}, ("-u", "-g"), 0),
    "doas": ({"-n"}, ("-u",), 0),
    "env": ({"-i", "-0", "--"}, ("-u", "-C"), 0),
    "nice": ({"--"}, ("-n",), 0),
    "timeout": ({"--preserve-status", "--foreground", "-v", "--"}, ("-k", "-s"), 1),
    "xargs": ({"-0", "-r", "-t", "-p", "-x", "-o", "--", "--null", "--no-run-if-empty",
               "--verbose", "--exit", "--open-tty", "--interactive"},
              ("-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a", "-J", "-R", "-S"), 0),
}
# Words after which a `cd` (or the text of one) changes the directory of the shell itself.
_FIND_CD_CARRIERS = frozenset(_FIND_PREFIXES) | {"source", ".", "trap"}
_FIND_CD_WORD = re.compile(r"(?<![\w./-])(?:cd|pushd|popd|chdir)(?![\w./-])")
_ANSI_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b",
                 "f": "\f", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}
# Tests an expression may open with before the one that decides it, and the words each takes.
_FIND_TESTS = {"-type": 1, "-maxdepth": 1, "-mindepth": 1, "-mtime": 1, "-mmin": 1, "-atime": 1,
               "-ctime": 1, "-size": 1, "-newer": 1, "-empty": 0, "-xdev": 0, "-depth": 0,
               "-a": 0, "-and": 0}
_FIND_GLOBS = frozenset({"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename"})
# A pattern that Python's fnmatch reads as find does: plain characters, `*`, `?` and sets
# of plain characters.
_FIND_PLAIN = re.compile(r"(?:[^\[\]\\]|\[!?[A-Za-z0-9_.]+\])*")
_FIND_REFUSAL = (
    "PACKAGE_GUARD_UNSUPPORTED: this `find` deletes what it finds, and Package Guard cannot tell "
    "that its own files are left out. Nothing was run. Clean a named folder that holds none of "
    "them (`find ./build -type f -delete`), or delete by one name pattern that matches none of "
    "them (`find . -name '*.pyc' -delete`). Package Guard's files are deleted only by the user, "
    "outside Claude: do not look for another way.")


def _guard_owned(root, plugin) -> tuple:
    """`(files, folders)`: every file of Package Guard's on disk, and where they are kept:
    its state, its code, the installer files it wrote for a bench and, where the project is
    locked, the vetter, the skill and both settings files. Not `__pycache__`, `.pyc` or
    `.DS_Store`, which are written back."""
    code, state, _near = _guard_places(root, plugin)
    folders = list(state) + list(code)
    if root is not None and pg_parser.FRAPPE_ENABLED:
        folders += [os.path.realpath(str(path)) for path in bench_config.recorded_paths(root)]
    if root is not None and _guard_locked(root):
        folders += [os.path.join(os.path.realpath(str(root)), path) for path in _SOURCE_PATHS]
        if store.plugin_root():
            folders.append(store.plugin_root())
    # Each as it is named and as its links resolve: a link is itself a file to keep.
    folders = list(dict.fromkeys(folders + [os.path.realpath(kept) for kept in folders]))
    files = []
    for kept in folders:
        if os.path.isdir(kept) and not os.path.islink(kept):
            for folder, inner, names in os.walk(kept):
                inner[:] = [name for name in inner if name != "__pycache__"]
                files += [os.path.join(folder, name) for name in names
                          if not name.endswith(".pyc") and name != ".DS_Store"]
        elif os.path.lexists(kept):
            files.append(kept)
    return files, tuple(folders)


def _find_shown(held, files):
    """Each file of the guard's as a `find` of `held` (a folder as typed, and resolved)
    prints it. Under a folder whose place is not known, or typed in another letter case,
    it gives a name that is not ASCII, which no pattern is read against."""
    for typed, real in held:
        stem = (real or "\x80").rstrip(os.sep) + os.sep
        for path in files:
            if real is None:
                yield "\x80"
            elif path == real:
                yield typed
            elif path.startswith(stem):
                below = "/" + path[len(stem):].replace(os.sep, "/")
                yield typed.rstrip("/") + below
                yield typed + below
                # GNU find and bfs add no slash after one the folder ends in: `.//x` for `.//`.
                if typed.endswith("/"):
                    yield typed + below[1:]
            elif (path.casefold() + os.sep).startswith(stem.casefold()):
                yield "\x80"


def _find_expression_word(word) -> bool:
    """The word starts a `find`'s expression: a primary or an operator, not a folder."""
    return (word.text.startswith("-") and word.text != "-") or word.text in _FIND_BREAKS


class _AllNames:
    """Every variable name: the line runs code the hook cannot read (`source`, `eval`)."""

    def __contains__(self, name) -> bool:
        return True


def _find_hides(word, assigned) -> bool:
    """A word built at run time in the place of a folder may be a whole option instead,
    unless it is a simple variable (`$NAME`, `${NAME}`, alone or before `/…` or `.…`) that
    the line may not set (`assigned`). Any other form that starts with the run-time part
    (`$(…)`, a backtick, `${NAME:-…}`, `$((…))`, `$1`, `$@`, `$'…'`, `$"…"`, `{a,b}`) may be
    one."""
    text = word.text
    if not word.dynamic:
        return False
    if text.startswith(("{", "`", "$")):
        simple = re.match(r"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})(?=[/.]|\Z)", text)
        return not simple or (simple.group(1) or simple.group(2)) in assigned
    return False


def _find_reads(args, assigned=frozenset()):
    """`(starts, implicit, deletes, acts, runs)` for the words of a `find` after its name:
    the words that may be a folder it searches (those before its expression and, for bfs,
    any left over after it); whether none stands before the expression, so that the working
    directory is searched; a deleting action of its own; a word that may be one (built at
    run time, and not the value of a primary that takes one); `-exec` and its kin."""
    at = 0
    while at < len(args) and not args[at].dynamic and re.fullmatch(r"-[PEXdsx]+|-O\d", args[at].text):
        at += 1
    starts = []
    while at < len(args) and not _find_expression_word(args[at]):
        starts.append(args[at])
        at += 1
    implicit = not starts
    deletes, runs = False, False
    acts = any(_find_hides(word, assigned) for word in starts)
    while at < len(args):
        word = args[at]
        text = word.text
        at += 1
        if word.dynamic or "{}" in text:
            acts = True
        elif text in _FIND_DELETES:
            deletes = True
        elif text in _FIND_RUNS:
            runs = True
            while at < len(args) and args[at].text not in (";", "+"):
                deletes = deletes or args[at].text in _FIND_DELETES
                at += 1
            at += 1
        elif text in _FIND_ARITY or _FIND_NEWER.fullmatch(text):
            at += _FIND_ARITY.get(text, 1)
        elif not _find_expression_word(word):
            starts.append(word)
    return starts, implicit, deletes, acts, runs


def _find_start(word):
    """The folder a word names when it is a plain literal (`//`, `.` and `..` are settled by
    resolving it), else None: a word built at run time, a bracket, `#`, `^`, `<` and the
    like, and a `~name`."""
    text = word.text
    if (word.dynamic or "{}" in text or not _FIND_SAFE_START.fullmatch(text)
            or (" " in text and not word.quoted)
            or re.match(r"~[^/]+/" if word.quoted else r"~[^/]", text)):
        return None
    return text


def _find_prefix(words):
    """`(understood, unread)` for the words before a `find`: every one is a wrapper
    `_FIND_PREFIXES` knows with options it knows. `unread` when a word is built at run time
    or `xargs` adds words of its own: either may add an action."""
    unread, xargs, at = False, False, 0
    while at < len(words):
        word = words[at]
        name = os.path.basename(_SHELL_QUOTING.sub("", word.text))
        at += 1
        if word.dynamic:
            unread = True
            continue
        if name == "parallel":
            return False, True
        spec = _FIND_PREFIXES.get(name)
        if spec is None:
            return False, unread
        flags, valued, operands = spec
        xargs = xargs or name == "xargs"
        while at < len(words):
            text = words[at].text
            if words[at].dynamic:
                unread = True
                at += 1
            elif name in ("env", "sudo", "doas") and re.match(r"[A-Za-z_]\w*=", text):
                at += 1
            elif text in flags or re.fullmatch(r"-\d+", text) or (
                    name == "env" and text.startswith("--chdir=")):
                at += 1
            elif text in valued:
                unread = unread or (at + 1 < len(words) and words[at + 1].dynamic)
                at += 2
            elif (text.startswith("-") and not text.startswith("--") and len(text) > 2
                  and text[:2] in valued):
                at += 1
            elif text.startswith("-") and text != "-":
                return False, unread
            else:
                break
        at += operands
    # `xargs` adds words of its own, with `-I` too (`xargs -I X find X -type f -delete`).
    return True, unread or xargs


def _find_looks(args) -> bool:
    """The words read like a `find`'s: a primary it has, or a deleting action."""
    return any(word.text in _FIND_ARITY or word.text in _FIND_DELETES or word.text in _FIND_RUNS
               or _FIND_NEWER.fullmatch(word.text) for word in args)


def _find_in(words):
    """`(find words, understood)` for the `find` a command runs, or None. A `find` after a
    program the rule does not know counts when what follows reads like a `find`'s words, and
    so does a command word built at run time (`$F . -type f -delete`)."""
    names = [os.path.basename(_SHELL_QUOTING.sub("", word.text)).casefold() for word in words]
    at = next((index for index, name in enumerate(names)
               if name in _FIND_HEADS and not words[index].dynamic), None)
    if at is None:
        if words and words[0].dynamic and _find_looks(words[1:]):
            return list(words), False
        return None
    if at == 0:
        return list(words), True
    understood, unread = _find_prefix(words[:at])
    if not understood and not _find_looks(words[at + 1:]):
        return None
    # `xargs` and `parallel` add words of their own, and a word built at run time before the
    # `find` may say where it runs: one such word stands for them.
    return list(words[at:]) + ([pg_shell.Word("-$@", dynamic=True)] if unread else []), understood


def _find_cd_through_link(operand: str, bases) -> bool:
    """`cd operand`, from any of `bases`, goes through a link, or goes up from a folder that is
    reached by a link: the shell (without `-P`) drops the link's name at `..`, `_landings`
    resolves the folder first and lands elsewhere (`cd ../lnk/..`)."""
    operand = os.path.expanduser(operand)
    for base in bases:
        if not base:
            continue
        try:
            real_base = os.path.realpath(str(base))
            joined = os.path.join(real_base, operand)
            if (os.path.normpath(joined) != os.path.realpath(joined)
                    or (str(base) != real_base and ".." in operand.split("/"))):
                return True
        except (OSError, ValueError):
            return True
    return False


def _find_cwd_unsettled(lines, bases=()) -> bool:
    """The line changes directory in a way `_landings` does not follow exactly: `popd`, a
    bare `pushd`, two operands (zsh `cd old new`), `-`, `-1`, `+1`, `~-`, `~name`, a word
    built at run time, a folder reached through a link (`_find_cd_through_link`, from any of
    `bases`), or a `cd` that is not the command itself (`builtin cd ..`, `eval 'cd ..'`,
    `trap 'cd ..' DEBUG`)."""
    cds = pg_parser.verbs.CD_COMMANDS
    for words in lines:
        if not words:
            continue
        names = [os.path.basename(_SHELL_QUOTING.sub("", word.text)) for word in words]
        if names[0] in cds:
            operands = [word for word in words[1:] if word.text not in ("-L", "-P", "-e", "-@", "--", "-n")]
            if (names[0] == "popd" or len(operands) > 1 or (names[0] == "pushd" and not operands)
                    or any(word.dynamic or re.match(r"[-+]", word.text) or "[" in word.text
                           or (word.text.startswith("~") and word.text != "~" and not word.text.startswith("~/"))
                           or _find_cd_through_link(word.text, bases)
                           for word in operands)):
                return True
        elif names[0] in _FIND_CD_CARRIERS:
            if any(name in cds for name in names[1:]) or (
                    names[0] in ("eval", "source", ".", "trap")
                    and any(_FIND_CD_WORD.search(word.text) for word in words[1:])):
                return True
    return False


def _unansi(text: str) -> str:
    """The text a `$'...'` word becomes (`$"..."` as it is written); other text as it is."""
    if text.startswith('$"') and text.endswith('"') and len(text) >= 3:
        return text[2:-1]
    if not (text.startswith("$'") and text.endswith("'") and len(text) >= 3):
        return text

    def one(match):
        code = match.group(1)
        try:
            if code[0] in "xuU":
                return chr(int(code[1:], 16))
            if code[0].isdigit():
                return chr(int(code, 8) & 0xFF)
        except ValueError:
            return match.group(0)
        return _ANSI_ESCAPES.get(code, match.group(0))
    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|.)", one,
                  text[2:-1], flags=re.DOTALL)


def _find_flat(text: str) -> list:
    """What a command prints, read as the line it may be fed to a shell as: its words run
    together (`echo 'find . -type f -delete'` is `echo find . -type f -delete`), and a
    heredoc's body."""
    segments, lexed = _lexed(text)
    if not lexed:
        return [text]
    found = []
    for segment in segments:
        found += _find_joined(segment)
    return found


def _find_joined(segment) -> list:
    """A command's words run together, with and without its name, as printed by `echo -e` or
    `printf` (a backslash escape read as the shell reads `$'...'`); and its heredoc bodies."""
    texts = [word.text for word in segment.words]
    rest = texts[1:]
    if texts and os.path.basename(texts[0]) in ("echo", "printf", "print"):
        # What `echo` and `printf` print: no flags, no format, and each word apart as well.
        while rest and rest[0].startswith("-"):
            rest = rest[1:]
        if texts[0] != "echo" and rest and "%" in rest[0]:
            rest = rest[1:]
        joined = [" ".join(rest)] + rest
    else:
        joined = [" ".join(texts), " ".join(rest)]
    joined += [_unansi("$'" + text.replace("'", "\\'") + "'") for text in joined if "\\" in text]
    return joined + [body for body, _expands in segment.heredocs]


def _find_handed_code(segments, index, words) -> list:
    """Text the command hands to a shell, `eval` or a wrapper that `_inline_code_texts` does
    not give: any word with a blank in it (a tab too), a `$'...'` word as the shell reads it,
    the operands of `eval` run together, a substitution's output, and what the command
    before a pipe prints, with its heredoc."""
    # Any word with a blank in it and a deleting word, whatever the command: it may be code
    # (`awk 'BEGIN{system("…")}'`, `env -S"…"`). Also with a glued option or `NAME=` removed.
    texts = []
    for word in segments[index].words:
        raw = _unansi(word.text)
        if re.search(r"\s", raw) and _FIND_DELETING.search(raw):
            texts += [raw, re.sub(r"^(?:-[A-Za-z]|--[\w-]+=|\w+=)", "", raw)]
            if "\\" in raw:  # as `printf` and `echo -e` print it
                texts.append(_unansi("$'" + raw.replace("'", "\\'") + "'"))
    names = [os.path.basename(_SHELL_QUOTING.sub("", word.text)) for word in words]
    if not any(name not in _FIND_HEADS and (
            _is_runner(name) or name in _WRAPPERS or name in _EXECUTORS or name in ("trap", "busybox"))
            for name in names):
        return texts
    texts += [_unansi(word.text) for word in words
             if re.search(r"\s", word.text) or word.text.startswith("$'")]
    if "eval" in names:
        texts.append(" ".join(_unansi(word.text) for word in words[names.index("eval") + 1:]))
    for inner in segments[index].substitutions:
        texts += _find_flat(inner) if inner else []
    if segments[index].piped and index:
        texts += _find_joined(segments[index - 1])
    return texts


def _find_spares(words, base, files, folders, understood=True, assigned=frozenset()) -> bool:
    """The `find` in `words`, run from `base`, has no deleting action, or one that takes no
    file of Package Guard's:

    - no folder it may search holds one or is inside one of the guard's folders. Every
      word that is not an option may be a folder to search (bfs takes them after the
      expression too), and the working directory is one unless a folder is the first
      word; or
    - its tests are joined by "and" only and, after tests this hook knows (`_FIND_TESTS`),
      come to `-type d` (find deletes a directory only when it is empty) or to a name or
      path test whose pattern matches none of them.

    A `find` is spared only when the hook understands all of it. A word it cannot read as
    a plain literal (built at run time, `{}` under `xargs -I{}`, a glob, a bracket, a
    `~name`), an option that follows links, a program the `find` runs, a program before it
    that `_FIND_PREFIXES` does not know (`understood` is False) and an action that may be
    hidden (`_find_reads`) can each make it search or delete somewhere else: none is
    spared. `base` is False when the line changes directory to a place its text does not
    settle: a relative folder then counts as holding the guard's files."""
    args = words[1:]
    texts = [word.text for word in args]
    starts, implicit, deletes, acts, runs = _find_reads(args, assigned)
    if not (deletes or acts):
        return True
    if (not understood or acts or runs or any(word.dynamic or "{}" in word.text for word in args)
            or any(_FIND_FOLLOWS.fullmatch(text) for text in texts)):
        return False
    # `~/x` both as the shell expands it and, for a quoted `~`, as a folder of that name.
    typed = []
    for word in starts:
        text = _find_start(word)
        if text is None:
            return False
        typed += dict.fromkeys((text, os.path.expanduser(text)))
    # With no folder first, the working directory is searched: `find , -delete` too.
    if implicit:
        typed.insert(0, ".")
    held = []
    for text in typed:
        if base is False and not os.path.isabs(text):
            held.append((text, None))
            continue
        try:
            real = os.path.realpath(os.path.join(str(base or "."), text))
        except (OSError, ValueError):
            return False
        stem = real.casefold().rstrip(os.sep) + os.sep
        if (any((path.casefold() + os.sep).startswith(stem) for path in files)
                or any(stem.startswith(kept.casefold().rstrip(os.sep) + os.sep) for kept in folders)):
            held.append((text, real))
    if not held:
        return True
    if _FIND_BREAKS & set(texts):
        return False
    # Only the guard's files below a folder it searches can go.
    stems = tuple(real.casefold().rstrip(os.sep) + os.sep for _text, real in held if real)
    if len(stems) == len(held):
        files = [path for path in files if (path.casefold() + os.sep).startswith(stems)]
    at = next(index for index, text in enumerate(texts) if text.startswith("-"))
    while at < len(texts):
        text, value = texts[at], texts[at + 1] if at + 1 < len(texts) else ""
        if text == "-type" and value == "d":
            return True
        if text in _FIND_GLOBS:
            fold = text.startswith("-i")
            seen = (_find_shown(held, files) if "path" in text or "whole" in text
                    else {os.path.basename(path) for path in files})
            if value.isascii() and _FIND_PLAIN.fullmatch(value) and not any(
                    not each.isascii() or fnmatch.fnmatchcase(
                        each.lower() if fold else each, value.lower() if fold else value)
                    for each in seen):
                return True
            at += 2
        elif text in _FIND_TESTS:
            at += 1 + _FIND_TESTS[text]
        else:
            return False
    return False


def _find_deletes_guard(command: str, cwd, root, plugin, depth: int = 0) -> bool:
    """A `find` on the line may delete and is not spared (`_find_spares`): the line is refused
    unless the hook understands the whole of it. Every command of the line is read, whatever
    stands before its `find` (`_find_in`), inside a substitution and in code the line hands a
    shell (`_find_handed_code`), from the working directory and each folder the line changes
    into. A directory change `_landings` does not follow exactly (`_find_cwd_unsettled`), a
    program before the `find` that `_FIND_PREFIXES` does not know, a link made on the same
    line and a line the lexer cannot read, with a `find` and a deleting word in its text,
    give no pass."""
    command = command.replace("\\\n", "")
    text = _SHELL_QUOTING.sub("", command)
    if not re.search(r"find|bfs|[$`]|-delete|-rm", text, re.IGNORECASE):
        return False
    segments, lexed = _lexed(command)
    if not lexed or depth > 4:
        # A deleting word in text that is not read: whatever the program is called.
        return bool(_FIND_DELETING.search(command) or (
            re.search(r"\b(?:g?find|bfs)\b", text, re.IGNORECASE)
            and re.search(r"\$['\"]|\\x[0-9a-fA-F]|\\[0-7]{3}", command)))
    base = cwd or (None if plugin else root)
    bases = [where for where in [base] + _landings(command, base) if where] or [None]
    lines = [pg_shell.strip_keywords(pg_shell.strip_assignments(segment.words)[1]) for segment in segments]
    # `cd "$X"`, `cd -`, `popd` and the like land where the text does not say: `cwd` is False
    # for code that runs after one.
    if cwd is False or _find_cwd_unsettled(lines, bases):
        bases.append(False)
    # A variable the line sets to something that may be an option (`A=-delete`, `A=$X`), or a
    # loop variable over such words; a link the line makes may lead anywhere.
    assigned = {match.group(1) for match in _ASSIGNED.finditer(text)
                if not re.fullmatch(r"[\w./~][^$`]*", match.group(2))} | {
        name for name, items in re.findall(r"\bfor\s+(\w+)\s+in\s+([^;\n]*)", command)
        if re.search(r"(?:^|\s)[\"']?(?:-|\$')", items)}
    # Names the line may set otherwise: `read A`, `printf -v A`, `${A:=x}`; and any name when
    # it runs code the hook does not read.
    for match in re.finditer(r"\b(?:read|mapfile|readarray|getopts|select)\b([^;&|\n]*)", text):
        assigned.update(re.findall(r"[A-Za-z_]\w*", match.group(1)))
    assigned.update(re.findall(r"printf\s+-v\s+([A-Za-z_]\w*)", text))
    assigned.update(re.findall(r"\$\{([A-Za-z_]\w*):?=", text))
    if any(words and os.path.basename(words[0].text) in ("source", ".", "eval") for words in lines):
        assigned = _AllNames()
    linked = any("ln" in [os.path.basename(word.text) for word in words[:3]] for words in lines)
    owned, code = None, list(_inline_code_texts(command))
    for index, (segment, words) in enumerate(zip(segments, lines)):
        code += segment.substitutions + _find_handed_code(segments, index, words)
        found = _find_in(words)
        if found is None:
            # A deleting word of find's own in a command that is not a `find` the hook reads:
            # a copy or link of find under another name, a name built by a glob or a brace.
            if any(word.text in _FIND_DELETES for word in words):
                return True
            continue
        find, understood = found
        if not any(_find_reads(find[1:], assigned)[2:4]):
            continue
        owned = owned or _guard_owned(root, plugin)
        if not all(_find_spares(find, where, *owned, understood and not linked, assigned)
                   for where in bases):
            return True
    return any(inner and _find_deletes_guard(inner, where, root, plugin, depth + 1)
               for inner in code for where in bases)


def _links_to_guard(words, base, folders, owns):
    """A path on the line that is, links followed, inside the guard's folders, or a copy of
    its CLI: at most 256 path-like words, each read once. An error reading one is no
    evidence either way, and a path that cannot be read is not followed."""
    checked = 0
    for word in words:
        candidates = [part for part in word.split("=", 1)[-1].split(os.pathsep)
                      if "/" in part or part.endswith((".py", ".pyz", ".zip"))]
        if re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", word):
            candidates.append(word.replace(".", "/") + ".py")  # a dotted module name
        for candidate in candidates:
            checked += 1
            if checked > 256:
                return None
            if len(candidate) > 4096 or _EXPANDS.search(candidate):
                continue
            path = candidate if os.path.isabs(candidate) or not base else os.path.join(str(base), candidate)
            try:
                resolved = os.path.realpath(path)
            except (OSError, ValueError):
                continue
            if _within_any(resolved, folders) or _guard_copy(path, owns):
                return f"`{candidate[:60]}` is, links followed, Package Guard's"
    return None


def _inline_code_texts(command: str) -> list:
    """The text the line hands an interpreter as code: the word after `-c` or `-e`, a
    heredoc's body, a here-string, and the words of a command piped into it. A script it
    reads from a file (`python3 x.py < in.json`) is no text of the line. A line the lexer
    cannot read is all code."""
    segments, lexed = _lexed(command)
    if not lexed:
        return [command]
    texts = []
    for index, segment in enumerate(segments):
        _assignments, words = pg_shell.strip_assignments(segment.words)
        words = pg_shell.strip_keywords(words)
        if not words:
            continue
        name = os.path.basename(words[0].text)
        if not _is_runner(name) or name in _WRAPPERS:
            continue
        for at, word in enumerate(words[1:], start=1):
            if _INLINE_FLAGS.fullmatch(word.text) and word.text != "-" and at + 1 < len(words):
                texts.append(words[at + 1].text)
        texts += [body for body, _expands in segment.heredocs]
        texts += [target.text for op, target in segment.redirects if op == "<<<"]
        if segment.piped and index:
            texts += [word.text for word in segments[index - 1].words]
    return texts


def _inline_code(command: str) -> bool:
    """A segment hands code to an interpreter on the line or on standard input: `-c`, `-e`,
    `-`, a heredoc, a here-string, a redirection in or a pipe."""
    segments, lexed = _lexed(command)
    if not lexed:
        return True
    for segment in segments:
        _assignments, words = pg_shell.strip_assignments(segment.words)
        words = pg_shell.strip_keywords(words)
        if not words:
            continue
        name = os.path.basename(words[0].text)
        if not _is_runner(name) or name in _WRAPPERS:
            continue
        if (segment.had_heredoc or segment.piped or len(words) == 1
                or any(op in ("<", "<<<") for op, _target in segment.redirects)
                or any(_INLINE_FLAGS.fullmatch(word.text) for word in words[1:])):
            return True
    return False


def _cd_into_guard(command: str, cwd, root, plugin):
    """The guard's code folder, when the line changes directory into it, or None: a literal
    or glob target that lands there, or a target built at run time (`$(...)`, a variable)
    on a line that reaches the guard (`_reaches_guard`). The state folder is not refused
    here: a line run from it that runs code or writes is refused by those checks."""
    code, _state, _near = _guard_places(root, plugin)
    base = cwd or (None if plugin else root)
    for place in _landings(command, base):
        if _within_any(place, code):
            return place
    segments, lexed = _lexed(command)
    for segment in segments if lexed else ():
        _assignments, words = pg_shell.strip_assignments(segment.words)
        words = pg_shell.strip_keywords(words)
        if not words or os.path.basename(words[0].text) not in pg_parser.verbs.CD_COMMANDS:
            continue
        operands = [w for w in words[1:] if not w.text.startswith("-")]
        if (operands and operands[0].dynamic and not _GLOB_ONLY.fullmatch(operands[0].text)
                and _reaches_guard(command, cwd, root, plugin)):
            return operands[0].text
    return None


def _read_only_cli_line(command: str, cwd, root, plugin) -> bool:
    """The guard's CLI showing something, given by a literal path to its `cli.py` (or `-m cli`
    from its folder): `python3 cli.py show <id>`, `cd /tmp && uv run ... <path>/cli.py status`.
    Every other command on the line is a plain reader or a `cd` to a literal folder that is
    not the guard's, and nothing on the line is built at run time."""
    segments, lexed = _lexed(command)
    if not lexed or not segments:
        return False
    owns = _own_clis(root, plugin)
    code, state, _near = _guard_places(root, plugin)
    base = cwd or (None if plugin else root)
    calls = 0
    for segment in segments:
        if (segment.redirects or segment.substitutions or segment.had_heredoc or segment.background
                or any(word.dynamic or word.assign for word in segment.words)):
            return False
        words = [word.text for word in segment.words]
        if words and words[0] == "cd" and len(words) == 2:
            if not _landings(f"cd {shlex.quote(words[1])}", base) or any(
                    _within_any(place, code + state) for place in _landings(f"cd {shlex.quote(words[1])}", base)):
                return False
            continue
        if pg_parser.pure_reader(segment):
            continue
        if calls or not _read_only_cli_call(words, command, base, owns):
            return False
        calls += 1
    return calls == 1


def _read_only_cli_call(words, command, base, owns) -> bool:
    if words[:2] == ["uv", "run"] and len(words) > 5 and set(words[2:5]) == _REQUIRED_CLI_FLAGS:
        script, rest = words[5], words[6:]
    elif words and _PYTHON_HEAD.fullmatch(os.path.basename(words[0])):
        if words[1:3] == ["-m", "cli"]:
            script, rest = "cli.py", words[3:]
        elif len(words) > 1:
            script, rest = words[1], words[2:]
        else:
            return False
    else:
        return False
    if not rest or not _may_be_own_cli(script, command, base, owns, strict=True):
        return False
    verb, tail = rest[0], rest[1:]
    if len(tail) >= 2 and tail[0] == "--root":
        tail = tail[2:]
    if verb == "show":
        return bool(tail) and all(_REVIEW_ID_TOKEN.match(word) for word in tail)
    return verb == "status" and not tail


def _line_refusal(why: str, root) -> str:
    """The refusal of a line that may run code and reaches the guard."""
    inside = why.startswith("the working directory")
    lead = ("PACKAGE_GUARD_UNSUPPORTED: this line runs a program, and the shell is inside Package "
            "Guard's own folders, which are not a place to work. " if inside else
            f"PACKAGE_GUARD_UNSUPPORTED: this line runs a program and reaches Package Guard's own "
            f"files ({why}). ")
    return (lead + "Package Guard cannot tell what such a line does to its approvals, so it refuses "
            "it, whatever it was for.\n"
            "- To read Package Guard's files, use the Read tool, or `cat`, `grep` or `jq` with their "
            f"path from the project root ({root}), with no interpreter.\n"
            "- To run Package Guard's CLI, run it as its own command, exactly as it prints it:\n  "
            f"{store.cli_command(root, '<subcommand>', '...').rstrip()}\n"
            f"- {_OWN_PROGRAM}")


def _cd_refusal(place: str, root) -> str:
    return ("PACKAGE_GUARD_UNSUPPORTED: this line changes directory into Package Guard's own "
            f"folder ({place}). Nothing is done from inside it: read Package Guard's files with "
            "the Read tool, or with `cat`, `ls`, `grep` or `jq` and their path from the project "
            f"root ({root}), and run its CLI exactly as it prints it:\n  "
            f"{store.cli_command(root, '<subcommand>', '...').rstrip()}")


# Command words that write the files they are given: a write whose target the text does
# not show is read by `_hidden_state_write`.
_WRITERS = frozenset({"tee", "cp", "mv", "ln", "install", "rsync", "dd", "truncate", "touch", "rm",
                      "unlink", "tar", "unzip", "cpio", "patch", "chmod", "chown", "sponge"})
# Of those, the ones that write only their last operand.
_COPIERS = frozenset({"cp", "mv", "ln", "install", "rsync"})


def _hidden_state_write(command: str, cwd, root, plugin) -> bool:
    """A write to Package Guard's state whose path the text does not show: a redirection or a
    writer (`cp`, `tee`, `tar`, ...) given a word built at run time, on a line that names
    the state (`package-guard`, `package_guard`, a `.claude` word that expands, a variable
    set to a `.claude` path); or any write while the shell is, or the line changes, into
    the state folder or the project's `.claude`."""
    segments, lexed = _lexed(command)
    if not lexed:
        return False
    text = _SHELL_QUOTING.sub("", command)
    lowered = text.lower()
    names_state = ("package-guard" in lowered or "package_guard" in lowered
                   or any(".claude" in word.lower() and _EXPANDS.search(word) for word in text.split())
                   or _set_to_claude_and_used(text) is not None)
    _code, state, near = _guard_places(root, plugin)
    base = cwd or (None if plugin else root)
    in_state = bool((base and _within_any(base, state + near))
                    or any(_within_any(place, state + near) for place in _landings(command, base)))
    if not (names_state or in_state):
        return False
    for segment in segments:
        _assignments, words = pg_shell.strip_assignments(segment.words)
        words = pg_shell.strip_keywords(words)
        writes = [target for op, target in segment.redirects
                  if op in pg_shell.WRITE_REDIRECTS and not _harmless_redirect(op, target)]
        name = os.path.basename(words[0].text) if words else ""
        if name in _WRITERS:
            operands = [word for word in words[1:] if not word.text.startswith("-") or word.dynamic]
            writes += operands[-1:] if name in _COPIERS else operands
        if in_state and any(target.dynamic or not os.path.isabs(target.text)
                            or _within_any(target.text, state + near) for target in writes):
            return True
        if names_state and any(target.dynamic for target in writes):
            return True
    return False

# Guard state -- vetted.json, declined.json, the reports, the identity
# catalogs -- is written only by the guard CLI behind its prompts. In a project
# whose settings carry the installer's lock rules, the guard's own files (hook
# source, vetter, skill, both settings files) are written only by the human,
# outside Claude.
#
# Two layers. The coarse match -- a protected name together with a write-shaped
# verb, a redirect into it, or an inline interpreter carrying a write token --
# is the default, and it never needs to understand the command. The precise
# pass splits plain commands, follows `cd`, and resolves each written path; it
# may ALLOW only a command it fully understands (copying the catalog out is a
# read), and it may DENY on its own (relative and no-slash forms of a write).
# Neither is a shell parser: a script file or an interpreter the text does not
# show is out of reach; the sandbox closes that gap.
_GUARD_STATE_SEGMENT = ".claude/package-guard/"
_GUARD_LOCK_RULE = "Edit(.claude/hooks/package_guard/**)"
_STATE_MARKERS = (".claude/package-guard", ".config/package-guard", "trusted-packages.json",
                  ".local/state/package-guard", "package-guard/approvals")
# `.claude` covers a write to a directory containing the locked files when the
# command is not understood (`rm -rf "$PWD/.claude"`).
_SOURCE_MARKERS = ("package_guard", "package-vetter", "skills/package-guard",
                   "settings.json", "settings.local.json", ".claude")
_STATE_PATHS = (".claude/package-guard", ".claude/hooks/package_guard/trusted-packages.json")
_SOURCE_PATHS = (".claude/hooks/package_guard", ".claude/agents/package-vetter.md",
                 ".claude/skills/package-guard", ".claude/settings.json",
                 ".claude/settings.local.json")
_GUARD_STATE_WRITERS = re.compile(
    r"(?:^|[\s;&|(`'\"{,])"
    r"(?:tee|cp|mv|rm|rmdir|truncate|touch|ln|chmod|chown|dd|sponge|install|unlink|shred|"
    r"sed|perl|sort|uniq|tree|xxd|base64|awk|gawk|find|curl|wget|rsync|scp|tar|unzip|patch|"
    r"git\s+(?:\S+\s+)*?(?:checkout|restore|rm|mv|apply|stash|reset|clean|am|switch|pull|merge|"
    r"rebase|cherry-pick|revert|read-tree|checkout-index)"
    r"|git\s.*--output\S*)"
    r"(?=[\s'\",};&|)]|$)"
)
# An inline interpreter is a writer only when its code says so: reading the
# JSON with `python3 -c` is the ordinary way to inspect guard state.
_GUARD_STATE_INLINE = re.compile(
    r"(?:^|[\s;&|(`])(?:python3?\s+-c(?=\s)|node\s+-e(?=\s)|(?:python3?|node)\s*(?:-\s*)?<<)")
_GUARD_STATE_INLINE_WRITE = re.compile(
    r"[\"'][wax]b?\+?[\"']|\.write\(|\.dump\(|os\.replace|os\.rename|unlink|\bremove\(|"
    r"rename\(|writeFile|truncate|rmSync|renameSync|shutil\."
)
# The guard's installer, run by Claude in a locked project, would take the lock
# off in one command that names no protected path.
_GUARD_INSTALLER = re.compile(r"install\.(?:py|sh)\b")

# Commands the precise pass understands. Anything else hands the decision back
# to the coarse match.
_READERS = {"cat", "ls", "grep", "egrep", "fgrep", "rg", "head", "tail", "jq", "wc", "diff",
            "echo", "printf", "less", "more", "stat", "file", "test", "[", "true", "false",
            "pwd", "cut", "tr", "find", "du", "realpath",
            "basename", "dirname", "shasum", "sha256sum", "md5", "mkdir", "which", "type"}
_GIT_READS = {"status", "diff", "log", "show", "blame", "grep", "ls-files", "rev-parse", "add",
              "commit", "branch", "tag", "fetch", "describe", "shortlog", "reflog", "push",
              "ls-tree", "cat-file", "merge-base", "rev-list", "show-ref", "remote"}
# Git subcommands that can rewrite the work tree. In a repository that tracks
# guard files the hook asks git itself whether they would change (_git_write).
_GIT_TREE = {"checkout", "switch", "restore", "reset", "stash", "apply", "am", "rm", "mv",
             "clean", "merge", "pull", "rebase", "cherry-pick", "revert", "read-tree",
             "checkout-index", "filter-branch", "filter-repo"}
_ALL_OPERANDS = {"tee", "rm", "rmdir", "touch", "truncate", "chmod", "chown", "unlink", "shred",
                 "sponge"}
_COPIERS = {"cp", "ln", "install"}
_TAKES_VALUE = {"truncate": {"-s", "--size", "-r", "--reference"}, "install": {"-m", "-o", "-g"}}
# Commands that run another command, or a script, from their arguments or
# stdin. Their segment is never judged on its own text.
_EXECUTORS = {"xargs", "sudo", "doas", "su", "env", "command", "builtin", "exec", "eval", "source",
              ".", "nohup", "nice", "ionice", "timeout", "time", "stdbuf", "watch", "parallel",
              "flock", "chroot", "unshare", "taskset", "caffeinate", "script", "sh", "bash",
              "zsh", "dash", "ksh", "fish", "csh", "tcsh"}
_SHELL_PREFIX = {"if", "then", "else", "elif", "do", "while", "until", "!"}
_SHELL_END = {"fi", "done", "esac"}
_SHELL_UNREAD = {"for", "case", "select", "function", "coproc", "trap", "alias"}


def _guard_locked(root) -> bool:
    """The installer's lock rules are in this project's settings.

    A plugin cannot ship deny rules; the guard's own Edit hook is its lock, so a
    plugin project is always locked."""
    if store.plugin_mode():
        return True
    path = Path(root) / ".claude" / "settings.json"
    try:
        settings = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return True
    deny = (settings.get("permissions") or {}).get("deny") if isinstance(settings, dict) else None
    return isinstance(deny, list) and _GUARD_LOCK_RULE in deny


# A heredoc fed to `cat` is data (a commit message); where cat's output goes is
# outside the body and still matched.
_CAT_HEREDOC = re.compile(r"(\bcat\s+<<-?\s*['\"]?(\w+)['\"]?[^\n]*\n).*?\n\s*\2\b", re.DOTALL)


def _coarse_guard_write(command: str, locked: bool):
    command = _CAT_HEREDOC.sub(lambda m: m.group(1) + m.group(2), command)
    markers = _STATE_MARKERS + (_SOURCE_MARKERS if locked else ())
    named = [m for m in markers if m in command]
    if not named:
        return None
    kind = "state" if any(m in _STATE_MARKERS for m in named) else "source"
    alternatives = "|".join(re.escape(m) for m in named)
    if re.search(r">>?\|?\s*[\"']?\S*(?:%s)" % alternatives, command):
        return kind
    if _GUARD_STATE_WRITERS.search(command):
        return kind
    if _GUARD_STATE_INLINE.search(command) and _GUARD_STATE_INLINE_WRITE.search(command):
        return kind
    return None


class _NotUnderstood(Exception):
    pass


# A heredoc body is stdin data. It is cut out and replaced by an input
# redirect, so a commit message that mentions `reset` and `settings.json` is
# not read as a command; a command that would EXECUTE stdin (an interpreter,
# a shell) is not understood and goes back to the coarse match.
_HEREDOC = re.compile(r"(?<!<)<<(-?)[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")
_HEREDOC_DATA = "__package_guard_heredoc__"
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_BRACE_EXPANSION = re.compile(r"\{[^{}]*(?:,|\.\.)[^{}]*\}")


def _strip_heredocs(command: str) -> str:
    while True:
        match = _HEREDOC.search(command)
        if not match:
            return command
        line_end = command.find("\n", match.end())
        if line_end < 0:
            raise _NotUnderstood
        word, dash, pos = match.group(3), match.group(1), line_end + 1
        while True:
            nxt = command.find("\n", pos)
            line = command[pos:nxt if nxt >= 0 else len(command)]
            if (line.lstrip("\t") if dash else line) == word:
                end = nxt if nxt >= 0 else len(command)
                break
            if nxt < 0:
                raise _NotUnderstood
            pos = nxt + 1
        command = (command[:match.start()] + "< " + _HEREDOC_DATA
                   + command[match.end():line_end] + command[end:])


# `shlex` reads a line one character at a time in Python, which made a 200,000-character
# word cost the hook a second per reading. Text with no backslash (and, for the
# punctuated reading, no `#`) and with every quote closed is split by these patterns
# into exactly the tokens shlex gives; anything else goes to shlex.
_QUOTED_SPAN = r"'[^']*'|\"[^\"]*\""
_SHLEX_WORDS = re.compile(r"(?:[^ \t\r\n'\"]+|" + _QUOTED_SPAN + r")+")
_SHLEX_PUNCTUATED = re.compile(r"[();<>|&]+|(?:[^ \t\r\n'\"();<>|&]+|" + _QUOTED_SPAN + r")+")
_SHLEX_BLANKS = re.compile(r"[ \t\r\n]*")
_UNQUOTE = re.compile(_QUOTED_SPAN)


def _fast_tokens(pattern, text: str):
    """The tokens `pattern` reads, quotes removed, or None when it does not read all of
    `text` (an unclosed quote)."""
    tokens, index, length = [], 0, len(text)
    while True:
        index = _SHLEX_BLANKS.match(text, index).end()
        if index >= length:
            return tokens
        match = pattern.match(text, index)
        if match is None:
            return None
        word = match.group(0)
        tokens.append(_UNQUOTE.sub(lambda m: m.group(0)[1:-1], word) if ("'" in word or '"' in word)
                      else word)
        index = match.end()


def _split(command: str) -> list:
    """`shlex.split(command)`: raises ValueError as it does."""
    if "\\" not in command:
        tokens = _fast_tokens(_SHLEX_WORDS, command)
        if tokens is not None:
            return tokens
    return shlex.split(command)


def _punctuated_tokens(text: str):
    """The tokens of a posix `shlex.shlex(text, punctuation_chars=True)` with whitespace
    split, or None when it cannot read them."""
    if "\\" not in text and "#" not in text:
        tokens = _fast_tokens(_SHLEX_PUNCTUATED, text)
        if tokens is not None:
            return tokens
    lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        return list(lexer)
    except ValueError:
        return None


def _segments(command: str):
    """[("seg", words, out-redirects, in-redirects, piped) | ("push",) | ("pop",)].

    `{ ...; }` groups are read through; `( ... )` subshells scope a `cd`."""
    command = _strip_heredocs(command)
    if any(s in command for s in ("$(", "${", "`", "<(", ">(")):
        raise _NotUnderstood
    tokens = _punctuated_tokens(command.replace("\n", " ; "))
    if tokens is None:
        raise _NotUnderstood
    items = []
    state = {"words": [], "out": [], "in": [], "piped": False}

    def flush(next_piped):
        if state["words"] or state["out"] or state["in"]:
            items.append(("seg", state["words"], state["out"], state["in"], state["piped"]))
        state.update(words=[], out=[], piped=next_piped)
        state["in"] = []

    expect = None
    for token in tokens:
        punct = bool(token) and set(token) <= set("<>&|;()")  # '' is a quoted empty word
        if expect:
            if punct:
                raise _NotUnderstood
            state[expect].append(token)
            expect = None
        elif punct and ">" in token:
            if state["words"] and state["words"][-1].isdigit():
                state["words"].pop()
            expect = "out"
        elif punct and "<" in token:
            if set(token) != {"<"} or len(token) == 2:
                raise _NotUnderstood
            if state["words"] and state["words"][-1].isdigit():
                state["words"].pop()
            expect = "in"
        elif token in ("(", ")"):
            flush(False)
            items.append(("push",) if token == "(" else ("pop",))
        elif punct:
            if "(" in token or ")" in token:
                raise _NotUnderstood
            flush(token in ("|", "|&"))
        elif token in ("{", "}") and not state["words"]:
            continue
        else:
            state["words"].append(token)
    if expect:
        raise _NotUnderstood
    flush(False)
    return items


def _glob_matches(pattern: str, path: str, ancestors: bool) -> bool:
    """The glob can name `path`, something inside it, or (with `ancestors`)
    a directory containing it."""
    import fnmatch
    pat, parts = pattern.split("/"), path.split("/")
    if len(pat) < len(parts) and not ancestors:
        return False
    depth = min(len(pat), len(parts))
    for p, part in zip(pat[:depth], parts[:depth]):
        if part.startswith(".") and not p.startswith("."):
            return False
        if not fnmatch.fnmatchcase(part, p):
            return False
    return True


def _hits(target: str, protected, ancestors: bool) -> bool:
    """target and protected are absolute, normalised. A glob target matches by pattern."""
    for path in protected:
        if any(c in target for c in "*?["):
            if _glob_matches(target, path, ancestors):
                return True
            continue
        if target == path or target.startswith(path + "/"):
            return True
        if ancestors and path.startswith(target.rstrip("/") + "/"):
            return True
    return False


def _git(args, cwd):
    """(returncode, stdout) of a read-only git query; None when git cannot run."""
    try:
        done = subprocess.run(["git", *args], cwd=cwd, capture_output=True, timeout=10,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.returncode, done.stdout.decode("utf-8", "replace")


# `git -c` keys that change only output or identity, never which tree is
# written. Any other key makes the command opaque.
_GIT_INERT_CONFIG = ("color.", "advice.", "user.", "core.quotepath", "commit.gpgsign",
                     "init.defaultbranch", "pager.", "column.")


_GIT_VALUE_FLAGS = {
    "checkout": {"-b", "-B", "--orphan", "--conflict"},
    "switch": {"-c", "-C", "--orphan", "--conflict"},
    "restore": {"-s", "--source", "--conflict"},
    "merge": {"-m", "-s", "-X", "-F", "--strategy", "--strategy-option", "--file",
              "--into-name"},
    "rebase": {"-s", "-X", "--strategy", "--strategy-option", "--onto", "-x", "--exec"},
    "cherry-pick": {"-m", "--mainline", "-X", "--strategy", "--strategy-option"},
    "revert": {"-m", "--mainline", "-X", "--strategy", "--strategy-option"},
    "stash": {"-m", "--message"},
    "clean": {"-e", "--exclude"},
}


def _git_write(sub, args, here, protected, inside, opaque=False, config=()) -> bool:
    """Would this git command change a tracked or untracked guard file? `inside(word)` resolves a pathspec and tells whether
    it is in (True), above ("above") or outside (False) the guard files.
    Anything git cannot answer counts as a write; so does any tree-changing
    command run with GIT_* variables the hook cannot see through (`opaque`).
    `config` is the command's `-c safe.directory=...` options, passed to every
    query so a mount git distrusts is seen as git will see it. Any other
    config is never forwarded (core.fsmonitor and friends run commands);
    the caller marks it opaque instead."""
    if sub in ("rm", "mv") and not opaque:
        return any(inside(a) for a in args if not a.startswith("-"))
    # A pathspec inside the guard files is a write whatever git would make of it.
    if any(inside(a) is True for a in args if not a.startswith("-")):
        return True
    found = _git([*config, "rev-parse", "--show-toplevel"], here)
    if found is None:
        return True
    if found[0] != 0:
        # Not a repository here: git refuses and writes nothing, unless
        # GIT_* variables the hook cannot see point it at one.
        return opaque
    top = os.path.realpath(found[1].strip())
    real = [os.path.realpath(p) for p in protected]
    guard = [os.path.relpath(p, top) for p in real if p == top or p.startswith(top + "/")]
    if not guard:
        return False
    if opaque:
        return True

    # The directories that hold the guard files. A tree that tracks one of them as a file (or
    # a link, or a submodule) replaces the directory, and the file in it goes with it, which
    # a diff of the guard files' own paths does not show.
    ancestors = sorted({Path(*Path(g).parts[:i]).as_posix() for g in guard
                        for i in range(1, len(Path(g).parts))})

    def replaces(*revs) -> bool:
        if not ancestors:
            return False
        for rev in revs or (None,):
            if rev is not None and ".." in rev:
                rev = rev.rsplit("..", 1)[1].lstrip(".") or "HEAD"
            # One query for each directory: a pathspec that is a directory is listed by what
            # is inside it, and the entry for the directory itself is what is wanted.
            for ancestor in ancestors:
                if rev is None:
                    listed = _git([*config, "ls-files", "-s", "-z", "--", ancestor], top)
                else:
                    listed = _git([*config, "ls-tree", "-z", rev, "--", ancestor], top)
                if listed is None or listed[0] != 0:
                    return True
                for entry in filter(None, listed[1].split("\0")):
                    meta, _, path = entry.partition("\t")
                    if path != ancestor:
                        continue  # (the index lists the files under a directory, not it)
                    if rev is None or not meta.startswith("040000"):
                        return True  # a file, a link or a submodule where the directory is
        return False

    def differs(*revs) -> bool:
        result = _git([*config, "diff", "--quiet", *revs, "--", *guard], top)
        return result is None or result[0] != 0 or replaces(*revs)

    def untracked(*extra) -> bool:
        result = _git([*config, "ls-files", "--others", *extra, "--", *guard], top)
        return result is None or result[0] != 0 or bool(result[1].strip())

    def commit(rev) -> bool:
        result = _git([*config, "rev-parse", "--verify", "--quiet", rev + "^{commit}"], top)
        return result is not None and result[0] == 0

    def remote(name) -> str | None:
        """The remote branch `git checkout/switch <name>` would create from."""
        listed = _git([*config, "for-each-ref", "--format=%(refname)", "refs/remotes/*/" + name], top)
        refs = listed[1].split() if listed and listed[0] == 0 else []
        return refs[0] if len(refs) == 1 else None

    flags = [a for a in args if a.startswith("-")]
    values = _GIT_VALUE_FLAGS.get(sub, set())
    operands, paths, skip = [], [], False
    for i, a in enumerate(args):
        if skip:
            skip = False
        elif a == "--":
            paths = args[i + 1:]
            break
        elif a in values:
            skip = True
        elif not a.startswith("-"):
            operands.append(a)
    if sub in ("checkout", "switch", "restore"):
        source = None
        for i, a in enumerate(args):
            if a in ("-s", "--source") and i + 1 < len(args):
                source = args[i + 1]
            elif a.startswith("--source="):
                source = a.split("=", 1)[1]
        if sub == "checkout":
            if "--" in args:
                source = operands[0] if operands else None
            elif operands and commit(operands[0]):
                source, paths = operands[0], operands[1:]
            elif (len(operands) == 1 and not os.path.lexists(os.path.join(here, operands[0]))
                  and remote(operands[0])):
                source = remote(operands[0])
            else:
                paths = operands
        elif sub == "switch":
            if "--orphan" in flags:
                tracked = _git([*config, "ls-files", "--", *guard], top)
                return tracked is None or tracked[0] != 0 or bool(tracked[1].strip())
            source = operands[0] if operands else None
            if source and not commit(source):
                source = remote(source) or source
        else:
            paths = paths or operands
            if "--staged" in flags and "--worktree" not in flags and "-W" not in flags:
                return False
        if paths:
            where = [inside(p) for p in paths]
            if True in where:
                return True
            if "above" not in where:
                return False
            return differs(source) if source else differs()
        if not source:
            return False
        forced = any(f in ("-f", "--force", "--discard-changes", "-m", "--merge") for f in flags)
        return differs("HEAD", source) or (forced and differs("HEAD"))
    if sub == "reset":
        if not any(f in ("--hard", "--merge", "--keep") for f in flags):
            return False
        return differs(operands[0] if operands else "HEAD")
    if sub == "stash":
        verb = operands[0] if operands else "push"
        if verb in ("list", "show", "drop", "clear", "create", "store"):
            return False
        if verb in ("push", "save"):
            if differs("HEAD"):
                return True
            if any(f in ("-a", "--all") for f in flags):
                return untracked()
            if any(f in ("-u", "--include-untracked") for f in flags):
                return untracked("--exclude-standard")
            return False
        ref = operands[1] if len(operands) > 1 else "stash@{0}"
        if verb in ("pop", "apply", "branch"):
            if verb == "branch":
                ref = operands[2] if len(operands) > 2 else "stash@{0}"
            if differs(ref + "^1", ref):
                return True
            third = _git([*config, "ls-tree", "-r", "--name-only", ref + "^3", "--", *guard], top)
            return third is not None and third[0] == 0 and bool(third[1].strip())
        return True
    if sub == "clean":
        if any(f in ("-n", "--dry-run") or (not f.startswith("--") and "n" in f) for f in flags):
            return False
        if any(f == "-x" or (not f.startswith("--") and "x" in f) for f in flags):
            return untracked()
        if any(f == "-X" or (not f.startswith("--") and "X" in f) for f in flags):
            return untracked("--ignored", "--exclude-standard")
        return untracked("--exclude-standard")
    if sub in ("merge", "rebase"):
        if any(f in ("--continue", "--edit-todo", "--show-current-patch") for f in flags):
            return False
        if any(f in ("--abort", "--quit", "--skip") for f in flags):
            return differs("ORIG_HEAD") or differs("HEAD")
        if sub == "rebase":
            # --exec runs commands between picks; --root rewrites everything.
            if "--root" in flags or any(f in ("-x", "--exec") or f.startswith("--exec=")
                                        for f in flags):
                return True
            onto = [args[i + 1] for i, a in enumerate(args[:-1]) if a == "--onto"]
            onto += [a.split("=", 1)[1] for a in args if a.startswith("--onto=")]
            bases = onto + operands[:1] or ["@{upstream}"]
        else:
            bases = operands or ["@{upstream}"]
        return any(differs("HEAD..." + base) if commit(base) else True for base in bases)
    if sub in ("cherry-pick", "revert"):
        if "--continue" in flags:
            return False
        if any(f in ("--abort", "--quit", "--skip") for f in flags):
            return differs("HEAD")
        if not operands:
            return True
        for rev in operands:
            pair = rev.split("..", 1) if ".." in rev and "..." not in rev else (rev + "^", rev)
            if not all(commit(r) for r in pair) or differs(*pair):
                return True
        return False
    if sub == "apply" and not any(f in ("--index", "--3way", "-3", "--apply") for f in flags) \
            and any(f in ("--check", "--stat", "--numstat", "--summary", "--cached")
                    for f in flags):
        return False
    if sub in ("apply", "am"):
        if any(f in ("--abort", "--quit", "--skip") for f in flags):
            return differs("HEAD")
        if "--continue" in flags or "--resolved" in flags:
            return False
        if not operands or any(f.startswith(("-p", "--directory", "--include", "--exclude"))
                               for f in flags):
            return True
        listed = _git([*config, "apply", "--numstat", "-z", *[os.path.join(here, o) for o in operands]],
                      top)
        if listed is None or listed[0] != 0:
            return True
        touched = []
        for field in listed[1].split("\0"):
            touched.append(field.split("\t")[-1])
        return any(t and (inside(os.path.join(top, t)) or inside(t)) for t in touched)
    return True


_ARCHIVE_EXTRACTORS = {"tar", "bsdtar", "gtar", "gnutar", "unzip", "7z", "7za", "7zr", "7zz",
                       "cpio", "pax"}


def _short_flags(args) -> str:
    """The letters of the short-option clusters in `args` (`-xzf` gives `xzf`), before `--`."""
    letters = ""
    for a in args:
        if a == "--":
            break
        if a.startswith("-") and not a.startswith("--"):
            letters += a[1:]
    return letters


def _tree_copy_writes(sources, directory, resolve, tree_overwrites, delete=False) -> bool:
    """Whether a recursive copy of `sources` into `directory` (the destination operand)
    can overwrite a recorded installer file. Each source is copied to `directory/<name>`
    when `directory` is a directory that is there, to `directory` itself when it is not,
    and as its contents into `directory` when it ends in `/.` (and, for BSD cp and rsync,
    in `/`: both are tried). A source a remote host holds is not known."""
    target = resolve(directory)
    is_dir = os.path.isdir(target)
    for source in sources:
        if re.match(r"^[^/]*:", source) and not source.startswith(("/", ".", "~")):
            return tree_overwrites(os.devnull, target, True)  # `host:path`: contents unknown
        contents = source.endswith("/.")
        folded = source[:-2] if contents else source
        trailing = folded.endswith("/") and not contents
        src = resolve(folded.rstrip("/") or "/")
        roots = [target]
        if not contents and (is_dir or len(sources) > 1):
            roots = [os.path.join(target, os.path.basename(src))] + ([target] if trailing else [])
        if any(tree_overwrites(src, root, delete) for root in roots):
            return True
    return False


def _tree_command_writes(name, args, here, resolve, extraction_covers, tree_overwrites) -> bool:
    """True when this archive extraction, `ditto` or `rsync` can write a recorded installer
    file. An archive's members are not read, so extracting into a directory that holds one
    counts, whatever the archive is; a tree copy is judged by the source that is on disk."""
    letters = _short_flags(args)
    operands = [a for a in args if not a.startswith("-")]
    if name in ("tar", "bsdtar", "gtar", "gnutar"):
        # `tar xf a.tar` (no dash) is an option bundle too
        old_style = bool(operands) and not args[0].startswith("-") and "x" in operands[0]
        if not ("x" in letters or old_style
                or any(a in ("--extract", "--get") or a.startswith("--extract") for a in args)):
            return False
        dirs = [a[2:] for a in args if a.startswith("-C") and len(a) > 2]
        dirs += [b for a, b in zip(args, args[1:]) if a in ("-C", "--directory")]
        dirs += [a.split("=", 1)[1] for a in args if a.startswith("--directory=")]
        return any(extraction_covers(d) for d in (dirs or [here]))
    if name == "unzip":
        # unzip's mode flags, as whole option words (`-dDIR` is a directory, not flags)
        if any(re.fullmatch(r"-[lvtpZcnoqjLUCa]+", a) and set(a[1:]) & set("lvtpZc") for a in args):
            return False
        dirs = [b for a, b in zip(args, args[1:]) if a == "-d"] + [
            a[2:] for a in args if a.startswith("-d") and len(a) > 2]
        return any(extraction_covers(d) for d in (dirs or [here]))
    if name.startswith("7z"):
        verb = operands[0] if operands else ""
        if verb not in ("x", "e"):
            return False
        dirs = [a[2:] for a in args if a.startswith("-o") and len(a) > 2]
        return any(extraction_covers(d) for d in (dirs or [here]))
    if name == "cpio":
        if "i" not in letters and "p" not in letters:
            return False
        dirs = [b for a, b in zip(args, args[1:]) if a in ("-D", "--directory")]
        if "p" in letters and operands:
            dirs = dirs or [operands[-1]]
        return any(extraction_covers(d) for d in (dirs or [here]))
    if name == "pax":
        if "r" not in letters or "w" in letters:
            return False
        return extraction_covers(operands[-1] if operands and "p" in letters else here)
    if name == "ditto":
        if "c" in letters and "x" not in letters:
            return False
        if len(operands) < 2:
            return False
        if "x" in letters:
            return extraction_covers(operands[-1])
        # ditto merges each source directory's contents into the destination
        return _tree_copy_writes([s.rstrip("/") + "/." for s in operands[:-1]], operands[-1],
                                 resolve, tree_overwrites)
    if name == "rsync":
        if len(operands) < 2:
            return False
        recursive = any(a in ("--recursive", "--archive", "--dirs") for a in args) or bool(
            set(letters) & set("rad"))
        if not recursive:
            return False
        delete = any(a.startswith(("--delete", "--remove")) for a in args)
        destination = operands[-1]
        if re.match(r"^[^/]*:", destination) and not destination.startswith(("/", ".", "~")):
            return False  # the destination is a remote host
        return _tree_copy_writes(operands[:-1], destination, resolve, tree_overwrites, delete)
    return False


def _output_option_values(args):
    """The words an output option names: `-o f`, `-of`, `-nro f`, `-nrof`, `--output=f`,
    `--output f` and its GNU abbreviations (`--out=f`, `--o f`)."""
    targets = []
    for i, arg in enumerate(args):
        following = args[i + 1] if i + 1 < len(args) else ""
        if arg.startswith("--"):
            name, eq, value = arg[2:].partition("=")
            if name and "output".startswith(name):
                targets.append(value if eq else following)
        elif arg.startswith("-") and "o" in arg[1:]:
            rest = arg[arg.index("o", 1) + 1:]
            targets.append(rest or following)
    return [t for t in targets if t]


def _precise_guard_write(command: str, root, cwd, locked: bool):
    """Return (understood, kind-or-None)."""
    home = str(Path.home())
    root = os.path.normpath(str(root))
    state = [os.path.join(root, p) for p in _STATE_PATHS] + [
        os.path.join(home, ".config/package-guard"), os.path.join(home, ".local/state/package-guard"),
        str(store.approvals_dir().parent)]
    source = [os.path.join(root, p) for p in _SOURCE_PATHS] if locked else []
    if locked and store.plugin_root():
        source.append(store.plugin_root())
    real_state = [os.path.realpath(p) for p in state]
    real_source = [os.path.realpath(p) for p in source]
    # The installer files the CLI wrote for a bench (pip.conf, uv.toml, .yarnrc): folded as
    # NTFS compares names, and only once the CLI has recorded any.
    installer_files = bench_config.config_paths(root) if pg_parser.FRAPPE_ENABLED else []
    installer_paths = ([os.path.normpath(str(p)) for p in bench_config.recorded_paths(root)]
                       if installer_files else [])
    here = os.path.normpath(str(cwd or root))
    stack, moved = [], False

    def resolve(word: str, base=None) -> str:
        # `stash@{0}` is a word; `{a,b}` and `{1..3}` are shell expansions.
        if "$" in word or "\\" in word or _BRACE_EXPANSION.search(word):
            raise _NotUnderstood
        if word == "~" or word.startswith("~/"):
            word = home + word[1:]
        elif word.startswith("~"):
            raise _NotUnderstood
        return os.path.normpath(os.path.join(base or here, word))

    def kind_of(target: str, ancestors: bool):
        # An existing symlink is followed too: an alias made before the lock
        # is the same file.
        real = None if any(c in target for c in "*?[") else os.path.realpath(target)
        if _hits(target, source, ancestors) or (real and _hits(real, real_source, ancestors)):
            return "source"
        if _hits(target, state, ancestors) or (real and _hits(real, real_state, ancestors)):
            return "state"
        if installer_files and (
                _hits(bench_config.fold_path(target), installer_files, ancestors)
                or (real and _hits(bench_config.fold_path(real), installer_files, ancestors))):
            return "config"
        return None

    def check(words, ancestors=True, base=None):
        for word in words:
            if not word:
                continue
            found = kind_of(resolve(word, base), ancestors)
            if found:
                return found
        return None

    def inside(word):
        target = resolve(word)
        if kind_of(target, False):
            return True
        return "above" if kind_of(target, True) else False

    def recorded_under(root_path):
        """[(recorded file, its path below `root_path` as parts)] for each recorded installer
        file at or below `root_path`, which a copy onto `root_path` can overwrite."""
        found = []
        for recorded in installer_paths:
            for candidate, base in ((recorded, root_path),
                                    (os.path.realpath(recorded), os.path.realpath(root_path))):
                at, under = bench_config.fold_path(candidate), bench_config.fold_path(base)
                if at == under or at.startswith(under.rstrip(os.sep) + os.sep):
                    found.append((recorded, Path(candidate).parts[len(Path(base).parts):]))
                    break
        return found

    def tree_overwrites(source, root_path, delete=False):
        """Would copying the tree at `source` onto `root_path` overwrite, or (`delete`: an
        rsync that removes what the source lacks) remove, a recorded file? True unless the
        source is a directory on disk that has no such member: what a source that is not
        there yet holds is not known."""
        hits = recorded_under(root_path)
        if not hits:
            return False
        if delete or not os.path.isdir(source):
            return True
        return any(not parts or os.path.lexists(os.path.join(source, *parts)) for _p, parts in hits)

    def extraction_covers(directory):
        """An archive's members are not read: extracting into a directory that holds a
        recorded file may overwrite it."""
        return bool(recorded_under(resolve(directory)))

    try:
        for item in _segments(command):
            if item[0] == "push":
                stack.append(here)
                continue
            if item[0] == "pop":
                if not stack:
                    raise _NotUnderstood
                here = stack.pop()
                continue
            _, words, redirects, inputs, piped = item
            found = check(redirects)
            if found:
                return True, found
            while words and words[0] in _SHELL_PREFIX:
                words = words[1:]
            if not words:
                continue
            if words[0] in _SHELL_END:
                if len(words) > 1:
                    raise _NotUnderstood
                continue
            assigned = []
            while words and _ASSIGNMENT.match(words[0]):
                assigned.append(words[0].split("=", 1)[0])
                words = words[1:]
            if not words:
                continue
            if (words[0] in _SHELL_UNREAD or words[0].startswith("-")
                    or "=" in words[0] or "$" in words[0] or "\\" in words[0]):
                raise _NotUnderstood
            name = os.path.basename(words[0])
            args = words[1:]
            operands = [a for a in args if not a.startswith("-")]
            if installer_paths and (name in _ARCHIVE_EXTRACTORS or name in ("ditto", "rsync")) and (
                    _tree_command_writes(name, args, here, resolve, extraction_covers,
                                         tree_overwrites)):
                return True, "config"
            if name in ("cd", "pushd"):
                if len(operands) != 1 or len(args) != 1:
                    raise _NotUnderstood
                here, moved = resolve(operands[0]), True
                continue
            if name == "git":
                at, config, opaque_config = here, [], False
                while args and args[0].startswith("-"):
                    if args[0] == "-C" and len(args) > 1:
                        at, args = resolve(args[1]), args[2:]
                    elif args[0] == "-c" and len(args) > 1:
                        key = args[1].split("=", 1)[0].lower()
                        if key == "safe.directory":
                            config += args[:2]
                        elif not key.startswith(_GIT_INERT_CONFIG):
                            opaque_config = True
                        args = args[2:]
                    elif args[0] in ("--no-pager", "-P", "--paginate", "--no-optional-locks",
                                     "--literal-pathspecs", "--no-replace-objects"):
                        args = args[1:]
                    else:
                        raise _NotUnderstood
                if not args or any(a.startswith(("--output", "-o")) for a in args[1:]):
                    raise _NotUnderstood
                if args[0] in _GIT_READS:
                    continue
                if args[0] not in _GIT_TREE:
                    raise _NotUnderstood
                saved, here = here, at
                opaque = opaque_config or any(n.startswith("GIT_") for n in assigned)
                wrote = _git_write(args[0], args[1:], here, source + state + installer_paths,
                                   inside, opaque, config)
                here = saved
                if wrote:
                    return True, "git"
                continue
            if name == "sed":
                if not any(a.startswith("-i") or a.startswith("--in-place") or
                           (a.startswith("-") and not a.startswith("--") and "i" in a)
                           for a in args):
                    # A sed script can write with its own `w` command.
                    if any(re.search(r"(?:^|[;{}\s/])[wW]\s*\S", a) for a in args):
                        raise _NotUnderstood
                    continue
                found = check(operands)
            elif _venv_creation(name, args) is not None:
                # `uv venv`, `python -m venv`, `virtualenv`: with `--clear` (or over an existing env) they
                # remove the guard's `env/pip.conf`, and `--seed` fetches pip and setuptools unreviewed.
                # A target the shell builds (`$PWD/env`, `` `pwd`/env ``) may be the env: a guard write.
                targets = _venv_creation(name, args)
                found = ("config" if any(re.search(r"[$`{\\]", t) or (t.startswith("~") and t != "~"
                                                                      and not t.startswith("~/"))
                                         for t in targets)
                         else check(targets or [".venv"]))
            elif name in _READERS:
                if name == "find":
                    for i, a in enumerate(args):
                        if a == "-delete" or a.startswith(("-fprint", "-fls")):
                            raise _NotUnderstood
                        if a in ("-exec", "-execdir", "-ok", "-okdir"):
                            run = os.path.basename(args[i + 1]) if i + 1 < len(args) else ""
                            if run not in _READERS or run in ("find", "mkdir"):
                                raise _NotUnderstood
                continue
            elif name in _ALL_OPERANDS:
                skip = _TAKES_VALUE.get(name, set())
                kept, drop = [], False
                for a in args:
                    if drop:
                        drop = False
                    elif a in skip:
                        drop = True
                    elif not a.startswith("-"):
                        kept.append(a)
                found = check(kept)
            elif name == "mv":
                # A move removes each source, so a source that is or holds a guard file writes it.
                # The destination gains only the sources' own names, as a copy's does: `mv a b .`
                # writes ./a and ./b, not everything under `.`.
                kept, drop, directory = [], False, None
                for a in args:
                    if drop is True:
                        drop = False
                    elif drop == "t":
                        directory, drop = a, False
                    elif a in ("-t", "--target-directory"):
                        drop = "t"
                    elif a.startswith("--target-directory="):
                        directory = a.split("=", 1)[1]
                    elif a in ("-S", "--suffix"):
                        drop = True
                    elif not a.startswith("-"):
                        kept.append(a)
                if directory is None:
                    if len(kept) < 2:
                        raise _NotUnderstood
                    directory, kept = kept[-1], kept[:-1]
                found = check(kept) or check(
                    [directory] + [os.path.join(directory, os.path.basename(k.rstrip("/"))) for k in kept],
                    ancestors=False)
            elif name in _COPIERS:
                skip = _TAKES_VALUE.get(name, set())
                kept, drop, directory = [], False, None
                for a in args:
                    if drop is True:
                        drop = False
                    elif drop == "t":
                        directory, drop = a, False
                    elif a in ("-t", "--target-directory"):
                        drop = "t"
                    elif a.startswith("--target-directory="):
                        directory = a.split("=", 1)[1]
                    elif a in skip:
                        drop = True
                    elif not a.startswith("-"):
                        kept.append(a)
                if directory is None:
                    if len(kept) < 2:
                        raise _NotUnderstood
                    directory, kept = kept[-1], kept[:-1]
                written = [directory] + [os.path.join(directory, os.path.basename(k.rstrip("/")))
                                         for k in kept]
                found = check(written, ancestors=False)
                if not found and name == "cp" and installer_paths and any(
                        a in ("--recursive", "--archive")
                        or (a.startswith("-") and not a.startswith("--") and set(a[1:]) & set("rRa"))
                        for a in args):
                    found = "config" if _tree_copy_writes(kept, directory, resolve, tree_overwrites) else None
                # A link is an alias: one made TO a guard file or directory
                # lets a later write reach it under an unprotected name.
                linking = name == "ln" or (name == "cp" and any(
                    a in ("--link", "--symbolic-link") or
                    (a.startswith("-") and not a.startswith("--") and ("l" in a or "s" in a))
                    for a in args))
                if not found and linking:
                    found = check(kept)
                    target_dir = resolve(directory)
                    if not found and not os.path.isdir(target_dir):
                        target_dir = os.path.dirname(target_dir)
                    if not found:
                        found = check(kept, base=target_dir)
            elif name == "dd":
                found = check([a[3:] for a in args if a.startswith("of=")])
            elif name in ("sort", "tree", "base64"):
                # Readers with an output-file option: `-o f`, `-of`, `-nro f`, `--output=f`,
                # `--out f` (GNU takes a long option abbreviated).
                found = check(_output_option_values(args))
            elif name in ("uniq", "xxd"):
                # `uniq [in [out]]`, `xxd [-r] [in [out]]`: every operand after the first may be
                # the output (an option's value is counted as an operand, which only refuses
                # more), and `-` is standard input, an operand too.
                found = check([a for a in args if a == "-" or not a.startswith("-")][1:])
            else:
                # A command the pass does not model. Judged on its own text
                # when nothing else can steer it: not fed by a pipe or stdin,
                # not after a `cd`, not a command that runs other commands.
                if piped or inputs or moved or name in _EXECUTORS:
                    raise _NotUnderstood
                found = (_coarse_guard_write(shlex.join(words), locked)
                         or _coarse_config_write(shlex.join(words), root))
            if found:
                return True, found
    except _NotUnderstood:
        return False, None
    return True, None


_PYTHON_NAME = re.compile(r"(?:python|pypy)[0-9.]*\Z")
_VENV_VALUE_OPTIONS = {"--python", "-p", "--prompt", "--python-preference", "--index-url", "--index",
                       "--default-index", "--extra-index-url", "-i", "--find-links", "-f", "--cache-dir",
                       "--directory", "--project", "--config-file", "--exclude-newer", "--link-mode",
                       "--python-fetch", "--app-data", "--prompt", "--creator", "--seeder",
                       "--activators", "--extra-search-dir", "--pip", "--setuptools", "--wheel",
                       "--try-first-with", "--system-site-packages-dir"}


def _python_module_args(args):
    """(module, the arguments after it) of the `-m <module>` a python command line runs, read as CPython
    reads its options (`-mvenv`, `-Imvenv`, `-X dev -m venv`; `-c`, `--` and the first operand end
    them); None when it runs no module."""
    i = 0
    while i < len(args):
        text = args[i]
        if text in ("-", "--") or not text.startswith("-"):
            return None
        if text.startswith("--"):
            i += 2 if text in pg_parser._PYTHON_VALUE_LONG else 1
            continue
        for j, flag in enumerate(text[1:], 1):
            if flag == "c":
                return None
            if flag == "m":
                attached = text[j + 1:]
                if not attached:
                    i += 1
                    if i >= len(args):
                        return None
                    attached = args[i]
                return attached.casefold(), list(args[i + 1:])
            if flag in pg_parser._PYTHON_VALUE_FLAGS:
                if j == len(text) - 1:
                    i += 1
                break
        i += 1
    return None


def _venv_creation(name, args):
    """The operands that name the directory of a virtual environment `uv venv`, `python -m venv` or
    `virtualenv` would create (every operand: one that is not the target is only checked, it is not
    mistaken for it), [] when it names none (the tool's default directory), None when this is not one."""
    if name == "virtualenv":
        rest = list(args)
    elif name == "uv":
        words = [a for a in args if not a.startswith("-")]
        if not words or words[0] != "venv":
            return None
        rest = args[args.index("venv") + 1:]
    elif _PYTHON_NAME.match(name):
        module = _python_module_args(args)
        if module is None or module[0].split(".")[0] not in ("venv", "virtualenv"):
            return None
        rest = module[1]
    else:
        return None
    targets, skip = [], False
    for word in rest:
        if skip:
            skip = False
        elif word in _VENV_VALUE_OPTIONS:
            skip = True
        elif not word.startswith("-"):
            targets.append(word)
    return targets


_VENV_CREATION_TEXT = re.compile(r"(?<![\w-])(?:virtualenv|uv\s+venv)(?![\w-])|\s-[a-z]*m\s*(?:venv|virtualenv)\b")


def _coarse_config_write(command: str, root):
    """'config' when a command that this pass cannot read names a file the CLI wrote for an
    installer and has a writer in it, as `_coarse_guard_write` does for guard state."""
    if not pg_parser.FRAPPE_ENABLED:
        return None
    names = {Path(p).name.casefold() for p in bench_config.recorded_paths(root)}
    lowered = command.casefold()
    # A virtual environment created by a command this pass cannot read (`` `pwd`/env ``, `${PWD}/env`) may
    # be the bench's env, whose `pip.conf` it removes: refused like any other write.
    if names and _VENV_CREATION_TEXT.search(lowered):
        return "config"
    named = [n for n in names if n in lowered]
    if not named:
        return None
    alternatives = "|".join(re.escape(n) for n in named)
    if (re.search(r">>?\|?\s*[\"']?\S*(?:%s)" % alternatives, lowered)
            or _GUARD_STATE_WRITERS.search(command)
            or (_GUARD_STATE_INLINE.search(command) and _GUARD_STATE_INLINE_WRITE.search(command))):
        return "config"
    return None


def _guard_write(command: str, root, cwd=None, locked: bool | None = None):
    """'state', 'source', 'git', 'config', or None: what guard file a Bash command writes."""
    if locked is None:
        locked = _guard_locked(root)
    # argparse accepts any unambiguous prefix of --uninstall.
    uninstall = any(len(t) >= 3 and "--uninstall".startswith(t.split("=")[0])
                    for t in command.split())
    if locked and _GUARD_INSTALLER.search(command) and (
            uninstall or "package-guard" in command or "package_guard" in command):
        return "source"
    understood, found = _precise_guard_write(command, root, cwd, locked)
    if found:
        return found
    if not understood:
        found = _coarse_guard_write(command, locked) or _coarse_config_write(command, root)
        if found:
            return found
    # The precise pass reads `> $F` as a write to a file named `$F`: a write whose path the
    # text does not show is read here, after both passes have had their say.
    if _hidden_state_write(command, cwd, root, store.plugin_mode()):
        return "state"
    return None


def _writes_guard_state(command: str, root=None, cwd=None) -> bool:
    return _guard_write(command, root or Path.cwd(), cwd, locked=False) in ("state", "git")


def _decision(value: str, reason: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": value,
            "permissionDecisionReason": reason,
        }
    }


# ---------------------------------------------------------------------------
# Package Guard's own CLI (show / approve)
# ---------------------------------------------------------------------------

def _guard_cli_call(tokens):
    """Return (subcommand, [review ids]) when tokens are the Package Guard CLI."""
    if len(tokens) < 4 or tokens[0] != "uv" or tokens[1] != "run":
        return None
    flags = {t for t in tokens[2:] if t.startswith("--")}
    positional = [t for t in tokens[2:] if not t.startswith("--")]
    if not _REQUIRED_CLI_FLAGS <= flags or not positional:
        return None
    script = positional[0].replace("\\", "/")
    if not script.endswith(store.CLI_SUFFIX):
        return None
    subcommand = positional[1] if len(positional) > 1 else None
    arguments = []
    for rid in positional[2:]:
        if rid not in arguments:
            arguments.append(rid)
    return subcommand, arguments


def _clean_project_cli(tokens, root, cwd) -> bool:
    """`uv run` + exactly the three flags + this project's own cli.py.

    An installed project's sandbox lets the CLI's writing verbs run outside it,
    matched on command text. Another option can swap the interpreter or add a
    dependency (`--python=`, `--with=`), and a cli.py elsewhere is not the
    guard, so either would run unsandboxed behind a guard-looking prompt.
    """
    if len(tokens) < 6 or set(tokens[2:5]) != _REQUIRED_CLI_FLAGS:
        return False
    script = Path(tokens[5]).expanduser()
    if not script.is_absolute():
        script = Path(cwd or root) / script
    return os.path.realpath(script) == os.path.realpath(Path(root) / store.CLI_SUFFIX)


_CLI_VERBS = ("show", "approve", "decline", "undecline", "revoke", "reconcile", "audit", "mode",
              "baseline", "git-owners", "bench-config", "env", *pg_mode.FRIENDLY_VERBS)
# These take their raw tokens, like `mode`: a parsed argument list drops every `--flag`,
# and nothing a person alone may do is told apart by a flag. The short names of `mode`
# (`status`, `on`, `warn`, `off`) take the same path, so they are read the same way.
_RAW_TAIL_VERBS = ("mode", "baseline", "git-owners", "bench-config", "env", *pg_mode.FRIENDLY_VERBS)
_REVIEW_ID_TOKEN = re.compile(r"[0-9a-f]{32}\Z")
# A path token must mean the same to the shell as to this parser.
_UNSAFE_PATH_TOKEN = re.compile(r"[$`*?\[\]{}()<>|&;!\n\x00]")


def _plain_abs_path(token: str) -> bool:
    return os.path.isabs(token) and not _UNSAFE_PATH_TOKEN.search(token)


def _plugin_cli_call(tokens, root):
    """A plugin's guard CLI call: None when these tokens are not one, a refusal
    decision when they look like one but are not exactly the permitted form, else
    (subcommand, [review ids]) -- for `mode`, (mode, [the raw tokens after
    --root X]), which `_mode_cli_decision` reads.

    The form, and nothing else:
      uv run <the three flags> <abs path of THIS guard's cli.py> <verb> --root <abs project root> [ids]
    """
    if len(tokens) < 6 or tokens[0] != "uv" or tokens[1] != "run":
        return None
    own = os.path.realpath(store.own_cli())
    looks = False
    for i, token in enumerate(tokens[2:], start=2):
        slashed = token.replace("\\", "/")
        if slashed.rsplit("/", 1)[-1] != "cli.py":
            continue
        following = tokens[i + 1] if i + 1 < len(tokens) else None
        if "package_guard" in slashed or (
                _plain_abs_path(token) and os.path.realpath(token) == own) or (
                following in _CLI_VERBS and (_REQUIRED_CLI_FLAGS <= set(tokens)
                                             or _may_be_own_cli(token, " ".join(tokens), None))):
            looks = True
            break
    if not looks:
        return None
    verb = tokens[6] if len(tokens) > 6 else None
    form = store.cli_command(root, verb if verb in _CLI_VERBS else "<approve|decline>",
                             "" if verb in ("reconcile", "audit") + _RAW_TAIL_VERBS else "<review-id> ...")

    def refuse(why):
        return _decision(
            "deny",
            f"PACKAGE_GUARD_CLI_REFUSED: {why}. Package Guard accepts only its own CLI, "
            f"with no other option, exactly as:\n  {form.rstrip()}")

    flags = tokens[2:5]
    if len(set(flags)) != 3 or set(flags) != _REQUIRED_CLI_FLAGS:
        return refuse("`uv run` takes exactly --no-project --no-config --no-python-downloads")
    if not _plain_abs_path(tokens[5]) or os.path.realpath(tokens[5]) != own:
        return refuse("that is not this Package Guard's own cli.py")
    if verb not in _CLI_VERBS:
        return refuse("the subcommand must come directly after cli.py")
    if len(tokens) < 9 or tokens[7] != "--root":
        return refuse("`--root <project root>` must come directly after the subcommand")
    if not _plain_abs_path(tokens[8]) or os.path.realpath(tokens[8]) != os.path.realpath(str(root)):
        return refuse("`--root` is not this project's root")
    if verb in _RAW_TAIL_VERBS:
        return verb, list(tokens[9:])
    ids = []
    for rid in tokens[9:]:
        if verb in ("reconcile", "audit") or not _REVIEW_ID_TOKEN.match(rid):
            return refuse("only review ids may follow; no other option or shell syntax")
        if rid not in ids:
            ids.append(rid)
    return verb, ids


# The guard CLI forms that change no guard state and need no person. Each is allowed
# standalone, and only these may share a line with plain readers after them (`_cli_chain`).
# `mode` is not here although a bare `mode` only shows: its name is a mode verb, which the
# self-protection refuses in any line that is not the CLI alone. `status` and `env` are not
# here either: an installed project's sandbox lets `cli.py status *` and `cli.py env *` run
# outside it (install.SANDBOX_EXCLUDED), matched on text, and that text could match a whole
# compound line, taking its readers out of the sandbox with it. `reconcile` and `audit`
# are not here: they write reports and the audit cache. Read from the raw tokens after the
# verb, never a parsed list that drops `--flags`.
def _read_only_cli_form(verb, tail) -> bool:
    tail = list(tail)
    if verb == "show":
        return all(_REVIEW_ID_TOKEN.match(token) for token in tail)
    if verb == "git-owners":
        return tail == ["list"]
    if verb == "baseline":
        return tail in (["list"], ["trust"]) or (
            len(tail) == 2 and tail[0] in ("show", "export") and bool(_BASELINE_ID_TOKEN.match(tail[1])))
    if verb == "bench-config":
        return tail[:1] == ["check"]
    return False


# What may join a reader to the guard command, or to the reader before it.
_CHAIN_JOINS = ((";",), ("&&",), ("|",))


def _harmless_redirect(operator, target) -> bool:
    """`2>&1`, `>&2`, `>/dev/null`: nothing is read in and no file is written."""
    if target.dynamic:
        return False
    if operator == ">&":
        return target.text.isdigit() or target.text == "-"
    return operator in pg_shell.WRITE_REDIRECTS and target.text == "/dev/null"


def _project_allow_problem(command, tokens):
    """Why a standalone project CLI call the hook would allow is not the plain form the guard
    prints, or None. An allow skips the person, so it is given only to the exact form: the
    absolute path of cli.py with no `~`, `.` or `..`, the verb written plainly right after it,
    and for `show` only review ids, for `audit` and `reconcile` nothing. The plugin form holds
    the same rule in `_plugin_cli_call`."""
    script = tokens[5]
    if (not os.path.isabs(script) or _UNSAFE_PATH_TOKEN.search(script) or "~" in script
            or any(part in (".", "..") for part in script.replace("\\", "/").split("/"))):
        return "the path to cli.py must be the plain absolute path Package Guard prints"
    segments, lexed = pg_shell.segment(command)
    words = segments[0].words if lexed and len(segments) == 1 else []
    if len(words) != len(tokens) or len(tokens) < 7 or words[6].quoted or words[6].text != tokens[6]:
        return "the subcommand must be written plainly, directly after cli.py"
    verb, rest = tokens[6], tokens[7:]
    if verb == "show" and not all(_REVIEW_ID_TOKEN.match(token) for token in rest):
        return "only review ids may follow `show`"
    if verb in ("audit", "reconcile") and rest:
        return f"`{verb}` takes nothing after it"
    return None


# ---------------------------------------------------------------------------
# Rule P: what an allow may cover
#
# An allow skips Claude Code's own permission prompt for the WHOLE line. So the hook allows
# a line only when the lexer read all of it with certainty and every command the shell will
# run on it is (a) a package command the guard checked, (b) the guard's own CLI alone, in
# its printed form, or (c) a plain reader from the table's `chain_readers`. Every allow the
# hook computes passes `_rule_p_problem` in `evaluate`, the one place the rule lives; a line
# that fails it gets no decision, so Claude Code's own permission flow judges the whole line.
# Refusals are unaffected: they were decided before the allow was.
# ---------------------------------------------------------------------------

# What may join two commands of an allowed line. Grouping (`(`, `{`), `;;`, a background `&`
# and anything else is not on it.
_RULE_P_JOINS = frozenset({";", "&&", "||", "|", "|&", "\n"})
# Heads that run, or change how they run, another command: never a package segment's head.
_RULE_P_NOT_HEADS = (pg_parser.verbs.PEEL_WRAPPERS | pg_parser.verbs.RECURSIVE_WRAPPERS
                     | pg_shell.KEYWORDS | set(pg_parser.verbs.STRING_RUNNERS)
                     | set(pg_parser.verbs.STDIN_SHELLS))


def _rule_p_controls(command) -> bool:
    """A control character other than tab and newline: the shells differ on them (bash drops
    a NUL, zsh keeps it; `\\r` is a word character), and no honest command holds one."""
    return any((ord(c) < 32 and c not in "\t\n") or c == "\x7f" for c in command)


def _rule_p_guard_cli(segment, command, tokens, root, cwd, plugin) -> bool:
    """(b): the line is the guard's own CLI and nothing else, in the form it prints."""
    if (segment.redirects or segment.substitutions or segment.had_heredoc or segment.background
            or not set(segment.opened_by + segment.closed_by) <= {"\n"}
            or any(word.dynamic for word in segment.words)):
        return False
    if tokens is None or [word.text for word in segment.words] != list(tokens):
        return False
    if plugin:
        return isinstance(_plugin_cli_call(tokens, root), tuple)
    return bool(_guard_cli_call(tokens) and _clean_project_cli(tokens, root, cwd)
                and len(tokens) > 6 and _project_allow_problem(command, tokens) is None)


# Installer settings that change how a run looks or how long it waits, and nothing about
# which package, binary, cache or directory it uses. The installer tables pass more names
# than these without a refusal (`UV_PYTHON_INSTALL_DIR`, `UV_RESOLUTION`, a cache folder);
# such a name is not refused here either, it only does not get the allow.
_RULE_P_SETTINGS = re.compile(
    r"(?:UV_(?:NO_PROGRESS|NO_WRAP|LOG_CONTEXT|HTTP_[A-Z_]+|REQUEST_TIMEOUT|CONCURRENT_[A-Z_]+"
    r"|NO_CACHE|REQUIRE_HASHES|COMPILE_BYTECODE(?:_TIMEOUT)?)"
    r"|PIP_(?:DISABLE_PIP_VERSION_CHECK|NO_CACHE_DIR|NO_COLOR|NO_INPUT|NO_WARN_SCRIPT_LOCATION"
    r"|PROGRESS_BAR|QUIET|RETRIES|TIMEOUT|REQUIRE_VIRTUALENV)"
    r"|(?:NPM|PNPM)_CONFIG_(?:AUDIT|FUND|LOGLEVEL|PROGRESS|UPDATE_NOTIFIER|YES|IGNORE_SCRIPTS"
    r"|SAVE_EXACT|MAXSOCKETS|FETCH_[A-Z_]+)"
    r"|BUN_CONFIG_(?:DNS_RESULT_ORDER|HTTP_RETRY_COUNT|MAX_HTTP_REQUESTS|VERBOSE_FETCH)"
    r"|BENCH_(?:DISABLE_UV|USE_UV)|COREPACK_ENABLE_DOWNLOAD_PROMPT)")


def _rule_p_variable(word, head) -> bool:
    """A `NAME=value` in front of a package command that the guard checked: a literal value
    set (not appended) to a name the command's own installer reads and its table passes as
    `allow`, `locked` or `path`, a `YARN_` setting, which the parser holds to the rc
    rules, or uv's `VIRTUAL_ENV`, which the parser reads as the target. Any other name (`PATH`, `NODE_OPTIONS`, `CI`) is one the guard did not read."""
    name, _value, appends = pg_parser._assignment(word)
    if word.quoted or word.dynamic or appends:
        return False
    installer = pg_parser.verbs.lookup(pg_parser._executable(head)) or {}
    families = installer.get("env") or ()
    for family in [families] if isinstance(families, str) else families:
        if family == "yarn" and pm_config.yarn_env_key(name):
            return True
        if family == "uv" and name == "VIRTUAL_ENV":
            return True
        kind = pg_parser.verbs.classify_env(family, name)
        if kind in ("locked", "path"):
            return True
        if kind == "allow" and _RULE_P_SETTINGS.fullmatch(name.upper().replace("-", "_")):
            return True
    return False


def _inside_project(path, root, cwd) -> bool:
    """A command word with a `/` that names a file inside the project (`.venv/bin/pip`,
    `./node_modules/.bin/x`), links followed."""
    if root is None:
        return False
    try:
        project = os.path.realpath(str(root))
        target = os.path.realpath(os.path.join(str(cwd or root), path))
        return os.path.commonpath([project, target]) == project
    except (OSError, ValueError):
        return False


def _rule_p_package(segment, command, root=None, cwd=None) -> bool:
    """(a): a package command, written plainly: its command word an unquoted literal that
    is no wrapper, shell or keyword, no word built at run time, no stdin fed to it, every
    assignment in front of it one the guard checked (`_rule_p_variable`), and what the
    parser reads from it alone is a package operation. Only an allow the gate computed
    reaches this check, so the operation it reads was checked."""
    assignments, words = pg_shell.strip_assignments(segment.words)
    if not words or segment.piped:
        return False
    head = words[0]
    if (head.quoted or head.dynamic or head.assign or head.glued_op or not head.text
            or "\\" in head.text):
        # A backslash is a path separator to the parser (`$$\npm` read as `npm`), never
        # to the shell: such a word is not a plain command word.
        return False
    if any(word.dynamic for word in segment.words):
        return False
    if pg_parser._executable(head.text) in _RULE_P_NOT_HEADS or head.text in _RULE_P_NOT_HEADS:
        return False
    if "/" in head.text and not _inside_project(head.text, root, cwd):
        # The installer is known by its file name: `/tmp/x/npm` is not the user's npm.
        return False
    if not all(_rule_p_variable(word, head.text) for word in assignments):
        return False
    try:
        result = pg_parser.parse_command(shlex.join(word.text for word in segment.words))
    except Exception:  # noqa: BLE001 - what cannot be read is not plain
        return False
    return result.kind == "package"


def _rule_p_problem(command, root, cwd, plugin, decision) -> str | None:
    """Why the allow `decision` may not stand for `command` under Rule P, or None."""
    out = (decision or {}).get("hookSpecificOutput") or {}
    if out.get("permissionDecision") != "allow":
        return None
    if not isinstance(command, str) or not command.strip():
        return "the line is empty"
    if _rule_p_controls(command):
        return "the line holds a control character"
    segments, lexed = pg_shell.segment(command)
    if not lexed or not segments:
        return "the line could not be read with certainty"
    try:
        tokens = _split(command)
    except ValueError:
        tokens = None
    if len(segments) == 1 and _rule_p_guard_cli(segments[0], command, tokens, root, cwd, plugin):
        return None
    packages = 0
    for segment in segments:
        joins = set(segment.opened_by) | set(segment.closed_by)
        if not joins <= _RULE_P_JOINS or segment.background or segment.had_heredoc:
            return "the line groups, backgrounds or feeds a command"
        if segment.substitutions or not all(
                _harmless_redirect(op, target) for op, target in segment.redirects):
            return "a command on the line carries a substitution or a redirection"
        if _rule_p_package(segment, command, root, cwd):
            packages += 1
            continue
        if pg_parser.pure_reader(segment):
            continue
        return f"`{' '.join(w.text for w in segment.words)[:60]}` is not a package command or a plain reader"
    if not packages:
        return "the line holds no package command"
    return None


def _without_allow(decision: dict, why: str) -> dict:
    """The allow taken back: no decision, so Claude Code's own permission flow judges the
    line. What the allow told the agent or the person stays."""
    out = decision.get("hookSpecificOutput") or {}
    context = ("Package Guard checked the package command(s) on this line and has nothing "
               f"against them, but it gives no allow to a line with other parts ({why}); "
               "Claude Code's own permission rules decide it. To have the install go through "
               "on Package Guard's check alone, run it as its own command.")
    reply = {"hookSpecificOutput": {"hookEventName": "PreToolUse"}}
    reply["hookSpecificOutput"]["additionalContext"] = "\n\n".join(
        part for part in (context, out.get("additionalContext")) if part)
    if decision.get("systemMessage"):
        reply["systemMessage"] = decision["systemMessage"]
    return reply


def _cli_chain(command, tokens, root, cwd, plugin, transcript_path=None):
    """A line whose first command is Package Guard's own CLI, or that `shlex`
    reads as one, but which is not that command alone.

    None: the line is not the CLI, or it is the CLI alone and plain, and the standalone
    path decides it as before. "reader": a read-only form (`_read_only_cli_form`) followed
    by `;`, `&&` or `|` and pure readers (`parser.pure_reader`, the table's read-only heads)
    and nothing else; the rest of the hook then judges the line like any other, and no
    allow is given for it. Otherwise the refusal, which tells the agent to run the guard
    command as its own command.

    The standalone path reads the whole line with `shlex`, which takes `&&`, `|` and the
    words after them for review ids, so `show && <anything>` used to be allowed. It now
    runs only when the shell lexer and `shlex` read the same single plain command."""
    segments, lexed = pg_shell.segment(command)
    first = segments[0] if segments else None
    first_tokens = [word.text for word in first.words] if first is not None else []

    def looks(candidate):
        if not candidate:
            return False
        if plugin:
            return _plugin_cli_call(candidate, root) is not None
        return bool(_guard_cli_call(candidate))

    if not (looks(tokens) or looks(first_tokens)):
        return None
    plain = (lexed and len(segments) == 1 and first_tokens == list(tokens or ())
             and not (first.redirects or first.substitutions or first.had_heredoc or first.background)
             and not any(word.dynamic for word in first.words))
    if plain:
        return None
    # A mode verb anywhere in such a line gets the mode refusal, as before.
    if _MODE_DOWN_HINT.search(command) or _MODE_DOWN_HINT.search(_SHELL_QUOTING.sub("", command)):
        return _mode_cli_decision(None, root)

    verb, tail, call = None, None, None
    if lexed and first is not None and not any(word.dynamic for word in first.words):
        if plugin:
            outcome = _plugin_cli_call(first_tokens, root)
            if isinstance(outcome, dict):
                return outcome
            if outcome:
                verb, tail, call = outcome[0], first_tokens[9:], outcome
        else:
            outcome = _guard_cli_call(first_tokens)
            if (outcome and _clean_project_cli(first_tokens, root, cwd) and len(first_tokens) > 6
                    and first_tokens[6] == outcome[0]):
                verb, tail = outcome[0], first_tokens[7:]
                call = (verb, tail if verb in _RAW_TAIL_VERBS else outcome[1])
    if call is None and plugin and tokens:
        # A plugin call that `shlex` already reads as malformed keeps its own refusal.
        whole = _plugin_cli_call(tokens, root)
        if isinstance(whole, dict):
            return whole

    def refuse(why):
        if verb in _CLI_VERBS and tail is not None:
            form = store.cli_command(root, verb, shlex.join(tail))
        else:
            form = store.cli_command(root, "<subcommand>", "...")
        return _decision(
            "deny",
            f"PACKAGE_GUARD_UNSUPPORTED: {why}. Run the Package Guard command as its own command, "
            "with nothing before or after it, exactly as:\n  "
            f"{form.rstrip()}\n"
            "Only a command that just shows something (show, baseline list, baseline show, baseline "
            "export, baseline trust, git-owners list, bench-config check) may be followed by `;`, `&&` "
            "or `|` and one of the readers ls, cat, grep, head, tail, wc or jq.")

    if call is None:
        return refuse("this line joins Package Guard's CLI to other shell syntax it cannot read")
    if not _read_only_cli_form(verb, tail):
        if verb in _RAW_TAIL_VERBS:
            # A form that is the person's alone keeps its own refusal, so the agent is
            # never told to run it by itself instead. These decisions only read.
            own = _handle_cli(call, root, transcript_path)
            if own["hookSpecificOutput"]["permissionDecision"] == "deny":
                return own
        return refuse(f"`{shlex.join([verb, *tail])}` is not one of the forms that only show something "
                      "(it may change what Package Guard allows, or need the user's prompt), so it may "
                      "not share a line with another command")
    if (first.opened_by or first.substitutions or first.had_heredoc or first.background
            or not all(_harmless_redirect(op, target) for op, target in first.redirects)):
        return refuse("the Package Guard command itself carries a redirection, substitution or "
                      "background `&`")
    for segment in segments[1:]:
        if segment.opened_by not in _CHAIN_JOINS:
            return refuse("only `;`, `&&` or `|` may join a reader to it")
        if not pg_parser.pure_reader(segment):
            return refuse("a command after it is not a plain reader (it may write, run another "
                          "command, or use an expansion)")
        text = " ".join(word.text for word in segment.words)
        owns = _own_clis(root, plugin)
        if (_names_cli_verb(text, plugin, cwd, root)
                or _runs_launcher(text, cwd or (None if plugin else root), owns)):
            return refuse("a command after it names Package Guard's CLI or launcher")
    decision = _handle_cli(call, root, transcript_path)
    if decision["hookSpecificOutput"]["permissionDecision"] != "allow":
        return decision
    return "reader"


def _label(identity: dict) -> str:
    return f"{identity['ecosystem']}:{identity['name']}@{identity['version']}"


def _identity_of(report: dict) -> dict:
    return report.get("resolved_identity") or {}


# A manifest can declare a dozen dependencies, and each review costs a registry
# packument plus an OSV lookup. Done one at a time, a stock Vite scaffold takes
# ~90s -- far past the hook timeout, and a timed-out PreToolUse hook lets the
# command through, so the gate would fail open exactly when it has the most to
# catch. Reviews write one file each and share no mutable state, so
# they overlap safely.
_REVIEW_WORKERS = 8

# The hook's timeout in .claude/settings.json (300s) is a security bound: past
# it the install runs unreviewed. Concurrency alone only moves the manifest size
# at which that happens, so the bound is enforced here instead of measured.
#
#   _REVIEW_BATCH          new reviews opened per invocation. A user cannot
#                          split a manifest, so the surplus is deferred, not
#                          refused: reviews already on disk are reused on the
#                          next run (store.find_open_review), so every run makes
#                          progress and a large manifest converges in a few
#                          vet -> approve -> retry cycles.
#   _REVIEW_BUDGET_SECONDS wall-clock ceiling for one batch. Reviews still
#                          running at the deadline are abandoned and counted as
#                          deferred; the ones that finished are kept.
#
# Budget arithmetic, keep it in step with settings.json: a review is at most
# _REVIEW_CALLS HTTPS calls of vetting.TIMEOUT_SECONDS (8s) each -- the
# registry and OSV plus the reputation step's vetting.REPUTATION_CALLS -- and
# the interpreter joins worker threads at exit, so the hook can outlive the
# budget by one in-flight review (~64s). 150 + 64 + 56 leaves ~30s under the
# 300s ceiling, and 10s under the watchdog below. The ceiling is the harness's, so the guard's own share is what
# moves when a review grows more calls.
#
# A mandatory call retries once after a timeout or a reset
# (vetting._mandatory_json), but only when the backoff and a whole second
# request end within _REVIEW_BUDGET_SECONDS of evaluate()'s start, a mark no
# later than any deadline below. Retries therefore spend time inside the
# budget, never after it, and add no term. The same mark bounds the waits of
# vetting._request_json: a call's turn at a paced npm endpoint (eight searches
# in ten seconds and forty download counts in a minute, so a full batch of
# twenty npm reviews waits about twenty seconds, and up to two minutes when
# an earlier command has just used the minute's download counts) and the wait
# before a call answered with HTTP 429 is sent again. Past the mark no call
# waits and none is sent twice. A review whose npm packument is
# too large to read spends two more registry calls (the dist-tags and the
# version document) and skips the repository-manifest fetches, so it
# stays within _REVIEW_CALLS.
_REVIEW_BATCH = 20
_REVIEW_BUDGET_SECONDS = 150.0
# A function deadline is not a process deadline: abandoned review threads are
# joined at interpreter exit, so the process could outlive
# the 300s ceiling and the harness would let the command through. The
# watchdog denies and exits at this mark, 20s inside the ceiling; main() also
# exits without joining once its decision is written.
_WATCHDOG_SECONDS = 280
_REVIEW_CALLS = 2 + vetting.REPUTATION_CALLS

# An approved version still inside vetting.FRESH_VERSION_DAYS is
# re-checked against OSV on every install: most malicious versions are pulled
# within days, and a MAL record that lands after the approval must still stop
# the install. One OSV call each, at most this many per invocation; the
# arithmetic above gains _RECHECK_MAX x TIMEOUT_SECONDS (24s at 3).
_RECHECK_MAX = 3

# When a command is about to be allowed, every package the
# lockfile would install -- the transitive tree the direct-dependency gate
# never sees -- is checked against OSV in batch: one POST per
# vetting.OSV_BATCH_SIZE packages, at most this many per invocation. Malware
# denies; advisories are reported on the allow. Results are cached per
# lockfile digest for _TRANSITIVE_CACHE_SECONDS so a retry costs nothing.
# The inequality above gains _TRANSITIVE_BATCH_CALLS x TIMEOUT_SECONDS (16s).
_TRANSITIVE_BATCH_CALLS = 2
_TRANSITIVE_CACHE_SECONDS = 24 * 3600

# vetted.json is committed and travels with the repo, so an approval made in
# March installs in July with no network call at all. A version can gain a
# MAL record in between. Before an allow,
# the whole approved set is re-asked of OSV in batch -- at most _AUDIT_CALLS
# calls PER ECOSYSTEM, because query_osv_batch sends one ecosystem per POST
# and a mixed vetted set would otherwise be refused forever. Cached per
# vetted.json digest for _AUDIT_CACHE_SECONDS, so this costs one call a day.
# The inequality above gains len(_OSV_ECOSYSTEM) x _AUDIT_CALLS x
# TIMEOUT_SECONDS (16s), which is the worst case an npm+PyPI set can spend.
_AUDIT_CALLS = 1
_AUDIT_CACHE_SECONDS = 24 * 3600


# Without --locked / --frozen, `uv sync` and `uv run` first re-resolve
# pyproject.toml and rewrite uv.lock, then install the new resolution -- which
# the gate, reading the lock before the command runs, has never seen.
_UV_UNLOCKED = (
    "PACKAGE_GUARD_UNSUPPORTED: in a uv project, `uv sync` and `uv run` must run with "
    "`--locked` (or `--frozen`). Without it uv re-resolves pyproject.toml and installs "
    "versions Package Guard has not reviewed. Re-run the same command with `--locked` "
    "added, e.g. `uv sync --locked` or `uv run --locked <command>`. If uv then reports "
    "that the lock is out of date, run `uv lock` as its own command first; the next "
    "`--locked` run reviews the new lock. `uv version` with a new version or `--bump` "
    "re-locks and syncs the same way, and the new version changes the lock, so `--locked` "
    "fails there: add "
    "`--no-sync` to it instead (it re-locks without installing), then run "
    "`uv sync --locked`."
)


def _uv_unlocked(scope) -> str:
    """The `--locked` refusal, naming the exact command to run instead when the parser could
    write it back (`ManifestScope.locked_retry`)."""
    if not scope.locked_retry:
        return _UV_UNLOCKED
    return ("PACKAGE_GUARD_UNSUPPORTED: in a uv project, `uv sync` and `uv run` must run with "
            "`--locked` (or `--frozen`). Without it uv re-resolves pyproject.toml and installs "
            "versions Package Guard has not reviewed. Add `--locked` right after `sync` or `run` "
            "(before the command `uv run` starts), and keep the rest of the line: "
            f"`{scope.locked_retry}`. If uv then reports that the lock is out of date, run `uv lock` as its own command "
            "first; the next `--locked` run reviews the new lock.")


_SCRIPTS_OFF_HINT = ("or install with scripts off: add `--ignore-scripts` to the same "
                     "command")
# Yarn Berry has no --ignore-scripts (the parser refuses it); its flag is --mode=skip-build.
_SCRIPTS_OFF_FLAG = {"npm": "--ignore-scripts", "pnpm": "--ignore-scripts",
                     "bun": "--ignore-scripts", "yarn": "--mode=skip-build"}


def _scripts_off_hint(manager="npm") -> str:
    if manager == "npm":
        return _SCRIPTS_OFF_HINT
    return ("or install with scripts off: add "
            f"`{_SCRIPTS_OFF_FLAG[manager]}` to the same command")


# A root lifecycle script reaches code through `npm run <x>` (and
# its aliases) in the same package.json, which is followed; through a file
# run by an interpreter, a script piped to a shell, or a path executable,
# which the gate cannot read and so refuses while scripts are on.
_NPM_RUN = {"run", "run-script", "rum", "urn"}
_NPM_RUN_FIXED = {"start": "start", "test": "test", "t": "test", "tst": "test",
                  "stop": "stop", "restart": "restart"}
_SCRIPT_INTERPRETERS = re.compile(
    r"^(?:sh|bash|zsh|dash|ksh|fish|node|nodejs|deno|bun|tsx|ts-node|perl|ruby|php|make|"
    r"python(?:\d+(?:\.\d+)?)?)$")
_INLINE_CODE_FLAGS = {"-e", "-c", "-p", "--eval", "--print", "-r", "--require", "--import"}
_SCRIPT_DEPTH = 8

# What each manager's command word means inside a lifecycle script body: the
# verbs that run a script of the same package.json, and the flags that move the
# command to another package (a body this reader cannot follow).
_RUN_MANAGERS = {"npm": "npm", "pnpm": "pnpm", "yarn": "yarn", "yarnpkg": "yarn", "bun": "bun"}
_RUN_VERBS = {"npm": _NPM_RUN, "pnpm": {"run", "run-script"}, "yarn": {"run"}, "bun": {"run"}}
_RUN_FIXED = {"npm": _NPM_RUN_FIXED, "pnpm": _NPM_RUN_FIXED, "yarn": {}, "bun": {}}
_RUN_MOVES = {
    "npm": {"--prefix", "-C", "--workspace", "-w", "--workspaces", "-ws"},
    "pnpm": {"--dir", "-C", "--filter", "-F", "--filter-prod", "-r", "--recursive", "-w",
             "--workspace-root", "--workspace", "--parallel"},
    "yarn": {"--cwd", "-A", "--all", "-W"},
    "bun": {"--cwd", "--filter", "--workspaces"},
}


def _script_steps(body: str):
    """[(words, piped)] of a script body, or None when it cannot be read."""
    if any(s in body for s in ("$(", "`", "<(", ">(", "<<")):
        return None
    tokens = _punctuated_tokens(body.replace("\n", " ; "))
    if tokens is None:
        return None
    steps, words, piped, skip = [], [], False, False
    for token in tokens:
        if skip:
            skip = False
        elif token and set(token) <= set("<>&|;()"):
            if "<" in token or ">" in token:
                skip = True
                continue
            if words:
                steps.append((words, piped))
            words, piped = [], token in ("|", "|&")
        else:
            words.append(token)
    if words:
        steps.append((words, piped))
    return steps


def _script_problem(name, body, scripts, root, chain, depth=0):
    """(kind, chain) when a lifecycle body acquires, runs code the gate
    cannot read, or delegates to a script that cannot be resolved."""
    chain = chain + [(name, body)]
    inner = pg_parser.parse_command(body)
    if any(run.script for run in inner.runs):
        # A script shorthand (`yarn build`) in a lifecycle body is not followed: it stays what it
        # was before the shorthand was read, an unknown word the install cannot vouch for.
        return "acquires", chain
    unvetted = [r for r in inner.requests if not (r.exact_version and store.is_vetted(root, {
        "ecosystem": r.ecosystem, "name": r.name, "version": r.exact_version,
        "registry": r.registry}))]
    if inner.kind != "ignore" and (inner.kind == "unsupported" or unvetted or inner.manifests):
        return "acquires", chain
    steps = _script_steps(body)
    if steps is None:
        return "unreadable", chain
    for words, piped in steps:
        while words and (_ASSIGNMENT.match(words[0]) or words[0] in ("env", "cross-env")):
            words = words[1:]
        if not words:
            continue
        command = os.path.basename(words[0])
        args = words[1:]
        manager = _RUN_MANAGERS.get(command)
        bun_run = False
        if manager == "bun":
            # `bun run <script>` follows the script. Anything else Bun takes (a file,
            # `bun test`, `bun x.ts`) runs code from a file and stays "runs-file".
            names = [a for a in args if not a.startswith("-")]
            bun_run = (len(names) >= 2 and names[0] == "run" and not piped
                       and not pg_parser._is_bun_file(names[1])
                       and not any(a.split("=", 1)[0] in _INLINE_CODE_FLAGS for a in args))
        if piped and _SCRIPT_INTERPRETERS.match(command):
            return "runs-file", chain
        if not bun_run and _SCRIPT_INTERPRETERS.match(command) and (
                command == "make" or any(not a.startswith("-") for a in args)
                or any(a.split("=", 1)[0] in _INLINE_CODE_FLAGS for a in args)):
            return "runs-file", chain
        if "/" in words[0] and not words[0].startswith("node_modules/.bin/"):
            return "runs-file", chain
        if manager is None:
            continue
        if any(a.split("=", 1)[0] in _RUN_MOVES[manager] for a in args):
            return "unresolved", chain
        verbs = [a for a in args if not a.startswith("-")]
        if not verbs:
            continue
        verb = verbs[0]
        if verb in _RUN_VERBS[manager]:
            if len(verbs) < 2:
                continue  # `npm run` alone lists the scripts
            targets = [verbs[1]]
        elif verb in _RUN_FIXED[manager]:
            targets = [_RUN_FIXED[manager][verb]]
            if targets == ["restart"] and "restart" not in scripts:
                targets = ["stop", "start"]
        elif manager == "yarn" and verb in ("workspace", "workspaces"):
            return "unresolved", chain
        else:
            continue
        for target in targets:
            if target not in scripts:
                if "--if-present" in args or target == "stop":
                    continue
                # A missing `start` runs `node server.js`.
                return ("runs-file" if target == "start" else "unresolved"), \
                    chain + [(target, None)]
            if depth >= _SCRIPT_DEPTH or any(target == seen for seen, _ in chain):
                return "unresolved", chain + [(target, scripts[target])]
            for hop in ("pre" + target, target, "post" + target):
                if isinstance(scripts.get(hop), str):
                    found = _script_problem(hop, scripts[hop], scripts, root, chain, depth + 1)
                    if found:
                        return found
    return None


def _root_scripts(directory) -> dict:
    try:
        data = json.loads(pg_manifest.manifest_path(directory).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    scripts = data.get("scripts") if isinstance(data, dict) else None
    return {k: v for k, v in scripts.items() if isinstance(v, str)} \
        if isinstance(scripts, dict) else {}


def _render_script_problem(kind, chain, manager="npm") -> str:
    (first, body), path = chain[0], " -> ".join(
        f"`scripts.{n}`" + (f" (`{b}`)" if b is not None else " (missing)") for n, b in chain[1:])
    via = f", which leads to {path}" if path else ""
    head = f"PACKAGE_GUARD_UNSUPPORTED: package.json `scripts.{first}` runs `{body}`{via}"
    flag = _SCRIPTS_OFF_FLAG[manager]
    if kind == "acquires":
        return (f"{head}. {manager} executes it during this install and it acquires packages. Run "
                "that acquisition as its own command first so it is reviewed (pin it to an exact "
                f"version in the script), {_scripts_off_hint(manager)}.")
    if kind == "runs-file":
        return (f"{head}. {manager} executes it during this install, and it runs code from a file, an "
                "inline interpreter or a pipe into a shell, which Package Guard cannot read, so "
                "it cannot tell what that code acquires. Install with scripts off: add "
                f"`{flag}` to the same command. Then tell the user that this script did "
                "not run; whether to run it is theirs to decide.")
    return (f"{head}. {manager} executes it during this install, and Package Guard cannot resolve that "
            "script in this package.json (missing, a cycle, more than "
            f"{_SCRIPT_DEPTH} levels deep, unreadable, or another directory). Install with "
            f"scripts off: add `{flag}` to the same command, and tell the user.")


def _lifecycle_check(directory, root, kind="npm"):
    """With scripts on, `npm install` / `npm ci` run code the
    gate would otherwise never see: the root package.json's own lifecycle
    scripts, the sibling scripts they reach through `npm run`, and install
    scripts of locked packages. A root script that acquires packages must
    acquire only exact vetted versions; one that runs a file the gate cannot
    read is refused; a locked package that runs an install script must itself
    be vetted. pnpm, Bun and Yarn follow the same rules for the root; which
    dependencies may build is each manager's own allow-list (design 6)."""
    if kind == "yarn" and pm_config.yarn_scripts_disabled(directory, sources.HOME):
        return None  # `enableScripts: false` stops the root's and every dependency's scripts
    lifecycle = pg_manifest.npm_root_lifecycle_scripts(directory, kind)
    scripts = _root_scripts(directory) if lifecycle else {}
    for name, body in lifecycle:
        found = _script_problem(name, body, scripts, root, [])
        if found:
            return _decision("deny", _render_script_problem(*found, manager=kind))
    if kind != "npm":
        return _dependency_builds_check(directory, root, kind)
    unreviewed = []
    for name, version in pg_manifest.npm_install_script_packages(directory):
        identity = {"ecosystem": "npm", "name": name, "version": version,
                    "registry": pg_parser.NPM_REGISTRY}
        if not store.is_vetted(root, identity):
            unreviewed.append(f"{name}@{version}")
    if unreviewed:
        listed = ", ".join(unreviewed[:10]) + (" ..." if len(unreviewed) > 10 else "")
        return _decision("deny", (
            "PACKAGE_GUARD_UNSUPPORTED: these locked packages run install scripts during "
            f"this install and were never reviewed: {listed}. Review each by naming it, e.g. "
            f"`npm install --no-save {unreviewed[0]}` (it goes through the normal review), "
            f"{_SCRIPTS_OFF_HINT}."))
    return None


_ADD_VERB = {"pnpm": "pnpm add", "bun": "bun add", "yarn": "yarn add"}


def _build_denial(kind, text, remedy) -> dict:
    return _decision("deny", f"PACKAGE_GUARD_UNSUPPORTED: {text} {remedy}")


def _dependency_builds_check(directory, root, kind, removing=False):
    """The dependency build scripts a pnpm, Bun or Yarn install would run.

    None of the three locks says reliably which locked package has an install
    script, so the rule never depends on that flag. Each manager has an explicit
    allow-list; the install is allowed when scripts are off, or when the
    allow-list exists (so the manager's default, which Package Guard cannot
    enumerate, does not apply) and every locked package on it is a reviewed exact
    version. Fail closed: an entry or setting that cannot be read denies."""
    off = _scripts_off_hint(kind)
    if removing and kind != "yarn":
        # `remove` has no scripts-off flag to offer: pnpm rejects `--ignore-scripts` on it and
        # Bun's is unverified, so the way out is the human's.
        off = ("or ask the user to remove the package themselves outside this session: this "
               "command has no flag that turns dependency scripts off")
    home = sources.HOME
    try:
        tree = pg_manifest.pm_locked_tree(directory, kind)
        if kind == "pnpm":
            settings = pm_config.pnpm_build_settings(directory, home)
            if settings.bad:
                return _build_denial(kind, "pnpm's build settings cannot be read: "
                                     + "; ".join(settings.bad[:5]) + ". Tell the user,", off + ".")
            if settings.danger:
                return _build_denial(
                    kind, "`dangerouslyAllowAllBuilds` lets every dependency run its install "
                    "scripts and Package Guard cannot review them.",
                    "The human removes it, " + off + ".")
            if settings.never:
                return _build_denial(
                    kind, "`neverBuiltDependencies` is set; pnpm then runs every dependency's "
                    "build script that it does not name.",
                    "The human replaces it with an `onlyBuiltDependencies` allow-list, "
                    + off + ".")
            if settings.allow is None:
                return _build_denial(
                    kind, "no explicit build allow-list: pnpm 9 runs every dependency's install "
                    "scripts by default, and Package Guard cannot tell what pnpm 10 would skip. "
                    "Declare `onlyBuiltDependencies` (even empty) in pnpm-workspace.yaml (the "
                    "human's to do),", off + ".")
            listed = settings.allow
        elif kind == "bun":
            package_list = pm_config.trusted_dependencies(directory)
            if package_list is None:
                return _build_denial(
                    kind, "package.json has no `trustedDependencies`, so Bun runs the install "
                    "scripts of its built-in default list (about 367 packages) and Package "
                    "Guard cannot review them. The human declares `trustedDependencies` "
                    "(even `[]`),", off + ".")
            lock_list = bun_lock.trusted_dependencies(pg_manifest.pm_lock_path(directory, "bun"))
            extra = sorted(set(lock_list) - set(package_list))
            if extra:
                return _build_denial(
                    kind, "bun.lock trusts packages that package.json `trustedDependencies` does "
                    f"not ({', '.join(extra[:5])}): the lock is out of date or was edited.",
                    "Tell the user, " + off + ".")
            listed = {n.lower() for n in package_list}
        else:
            listed = _yarn_built_names(directory)
            names = {n.lower() for n, _v in tree}
            unlocked = sorted(listed - names)
            if unlocked:
                return _build_denial(
                    kind, "`dependenciesMeta` allows builds for packages the lock does not "
                    f"contain ({', '.join(unlocked[:5])}): a stale entry would run scripts of "
                    "whatever gets installed under that name later.", "Tell the user, "
                    + off + ".")
    except (pg_manifest.ManifestError, lock_errors.LockReadError, pm_config.ConfigError) as exc:
        return _decision("deny", f"PACKAGE_GUARD_ERROR: the build-script settings for {kind} could "
                                 f"not be read ({exc}). Nothing was installed; tell the user.")
    unreviewed = []
    for name, version in tree:
        if name.lower() in listed:
            identity = {"ecosystem": "npm", "name": name, "version": version,
                        "registry": pg_parser.NPM_REGISTRY}
            if not store.is_vetted(root, identity):
                unreviewed.append(f"{name}@{version}")
    if unreviewed:
        shown = ", ".join(unreviewed[:10]) + (" ..." if len(unreviewed) > 10 else "")
        return _build_denial(
            kind, "these packages are allowed to run install scripts during this install and "
            f"were never reviewed: {shown}. Package Guard reviews only what a command names, and "
            f"{kind} has no way to name one without adding it to package.json and the lock, so "
            "do not add them as dependencies to get a review. Tell the user which packages "
            "these are; they decide whether to remove them from the build allow-list or to "
            "have them reviewed outside this session,", off + ".")
    return None


def _yarn_built_names(directory):
    """Lower-cased package names `dependenciesMeta.<pkg>.built: true` allows (package.json
    and the lock's root entry)."""
    names = set()
    for key in yarn_lock.built_allowlist(Path(directory) / "package.json"):
        match = pm_config._BUILD_NAME.match(key)
        if match is None:
            raise pm_config.ConfigError(f"package.json: dependenciesMeta key {key!r} is not a "
                                        "plain package name")
        names.add(match.group("name").lower())
    lock = yarn_lock.read_yarn_lock(pg_manifest.pm_lock_path(directory, "yarn"))
    for key, meta in lock.root.dependencies_meta.items():
        if isinstance(meta, dict) and meta.get("built") in (True, "true"):
            match = pm_config._BUILD_NAME.match(key)
            if match is None:
                raise pm_config.ConfigError(f"yarn.lock: dependenciesMeta key {key!r} is not a "
                                            "plain package name")
            names.add(match.group("name").lower())
    return names


def _git_allowed(root):
    """The acceptance of a git source in a lock (inside an approved baseline), for `sources.problems_for`:
    None while the Frappe switch is off, so every such source stays refused."""
    if not pg_parser.FRAPPE_ENABLED:
        return None
    return lambda directory, entry: baseline.git_entries_ok(root, directory, entry)


def _git_spec_allowed(root):
    """The acceptance of a git spec in a manifest; None while the switch is off."""
    if not pg_parser.FRAPPE_ENABLED:
        return None
    return lambda directory, ecosystem, name, spec: baseline.manifest_git_ok(root, directory, ecosystem, name, spec)


def _source_problems(parsed, targets, directory, root, **kwargs) -> list:
    """`sources.problems_for` for the shell's directory, as always, and again
    for every project directory an installer reads instead (`targets`): the
    manifest, lock and project configuration it finds there. npm also reads
    that project's .npmrc for the packages a command names."""
    kwargs.setdefault("git_allowed", _git_allowed(root))
    kwargs.setdefault("git_spec_allowed", _git_spec_allowed(root))
    problems = list(sources.problems_for(parsed, directory, **kwargs))
    here = os.path.realpath(directory)
    groups = {}
    for scope, path in targets:
        if os.path.realpath(path) != here:
            groups.setdefault(os.path.realpath(path), (path, [], []))[2].append(scope)
    named = [r for r in parsed.requests if r.ecosystem == "npm"]
    if named:
        home = _npm_project(directory, root)
        if os.path.realpath(home) != here:
            groups.setdefault(os.path.realpath(home), (home, [], []))[1].extend(named)
    for path, requests, scopes in groups.values():
        subset = dataclasses.replace(parsed, requests=tuple(requests), manifests=tuple(scopes))
        problems += sources.problems_for(subset, path, **kwargs)
    return list(dict.fromkeys(problems))


def _render_alternate_source(problems) -> str:
    lines = ["PACKAGE_GUARD_UNSUPPORTED: this install would fetch from somewhere other than "
             "the registry its review vets (alternate registries, indexes and direct "
             "Git/URL/path sources are not supported):"]
    lines += [f"- {p}" for p in problems[:10]]
    if len(problems) > 10:
        lines.append(f"- ... and {len(problems) - 10} more")
    lines.append("Tell the user which file or setting this is. Do not edit it yourself to "
                 "make the install pass; the user decides whether that source is acceptable.")
    return "\n".join(lines)


class _BuildRequirement(NamedTuple):
    """An unpinned `[build-system] requires` entry, with the project it is in.

    No resolver pins these and no lock records them, so the denial's remedy
    differs from a manifest's: pin the line in that project's pyproject.toml.
    `default_backend` marks a project with no `[build-system]` at all, which is
    built with setuptools' default backend."""
    requirement: str
    reason: str
    project: Path
    default_backend: bool


def _build_requires(directory):
    resolved, unresolved = pg_manifest.build_requires(directory)
    return resolved, [_BuildRequirement(spec, reason, Path(directory),
                                        (spec, reason) == pg_manifest._DEFAULT_BACKEND)
                      for spec, reason in unresolved]


# ---------------------------------------------------------------------------
# Which project a command installs
#
# npm and uv do not install the manifest of the shell's directory: they walk
# up from it to the project they find, and install that. Run from `src/`,
# `npm ci` installs the parent's package-lock.json and `uv sync --locked` the
# parent's uv.lock. The gate reads the project each installer finds. When
# nothing inside the guard root stops the walk, the installers keep climbing
# past it, and so does the gate (`_beyond`); a project found out there is not
# one the guard protects, and the command is refused (`_outside_project`).
# ---------------------------------------------------------------------------

def _upward(directory, root) -> list:
    """`directory` and each parent up to the guard root, nearest first.

    Walked on real paths, as the installers walk from the process's working
    directory, then spelled under `root` as given. A directory outside the
    guard root yields only itself.
    """
    start = Path(directory)
    try:
        relative = Path(os.path.realpath(start)).relative_to(os.path.realpath(root))
    except ValueError:
        return [start]
    parts = relative.parts
    chain = [Path(root).joinpath(*parts[:depth]) for depth in range(len(parts), -1, -1)]
    chain[0] = start
    return chain


def _within(path, root) -> bool:
    """True when `path` is the guard root or lies under it, on real paths."""
    try:
        Path(os.path.realpath(path)).relative_to(os.path.realpath(root))
    except ValueError:
        return False
    return True


def _beyond(directory, root) -> list:
    """The directories above the guard root, nearest first, on real paths:
    where npm and uv go on looking when nothing inside the guarded project
    stopped them. Empty for a `directory` outside the guard root, which is
    read alone, as before."""
    if not _within(directory, root):
        return []
    return list(Path(os.path.realpath(root)).parents)


def _read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None


def _read_toml(path):
    try:
        with open(path, "rb") as handle:
            return tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError):
        return None


def _npm_stops(candidate: Path) -> bool:
    return (candidate / "package.json").is_file() or (candidate / "node_modules").is_dir()


def _npm_workspace_takes(project: Path, workspace_root: Path, data) -> bool:
    """Whether the package.json `data` of `workspace_root` declares workspaces
    that could take `project`. npm matches each `workspaces` glob (the array,
    or its `packages` array) against the member's path; here `*` also
    crosses `/` and a `!` exclusion is not subtracted, so a doubtful match
    reads as a member. A workspaces value of any other shape counts as one."""
    if not isinstance(data, dict) or not data.get("workspaces"):
        return False
    declared = data["workspaces"]
    patterns = declared.get("packages") if isinstance(declared, dict) else declared
    if not isinstance(patterns, list):
        return True
    try:
        relative = Path(os.path.realpath(project)).relative_to(
            os.path.realpath(workspace_root)).as_posix()
    except ValueError:
        return False
    for pattern in patterns:
        if not isinstance(pattern, str):
            return True
        if pattern.startswith("!"):
            continue
        compiled = _uv_glob(pattern)
        if compiled is None or compiled.match(relative):
            return True
    return False


def _npm_project(directory, root) -> Path:
    """The directory npm acts on for a command run in `directory`.

    npm's own rule: the nearest directory at or above it holding a
    package.json or a node_modules directory. From there npm keeps climbing
    for a workspace root that lists it, and installs from that root. Inside
    the guard root, any ancestor package.json declaring workspaces is taken as
    that root, which the source check then refuses (workspaces are not
    supported). npm does not stop at the guard root, and neither does this
    walk (`_beyond`): above it, a workspace root whose globs take the project,
    or the nearest directory npm stops at when nothing inside did, is returned
    though it lies outside, and `_outside_project` refuses it. `directory`
    itself when nothing is found, where npm would create the manifest.
    """
    chain = _upward(directory, root)
    beyond = _beyond(directory, root)
    for index, candidate in enumerate(chain):
        if _npm_stops(candidate):
            for outer in chain[index + 1:]:
                data = _read_json(outer / "package.json")
                if isinstance(data, dict) and data.get("workspaces"):
                    return outer
            for outer in beyond:
                if (outer / "package.json").is_file() and _npm_workspace_takes(
                        candidate, outer, _read_json(outer / "package.json")):
                    return outer
            return candidate
    for candidate in beyond:
        if _npm_stops(candidate):
            return candidate
    return Path(directory)


def _uv_workspace(directory):
    """The `[tool.uv.workspace]` table of `directory`'s pyproject.toml, or None."""
    data = _read_toml(Path(directory) / "pyproject.toml")
    tool = data.get("tool") if isinstance(data, dict) else None
    uv = tool.get("uv") if isinstance(tool, dict) else None
    workspace = uv.get("workspace") if isinstance(uv, dict) else None
    return workspace if isinstance(workspace, dict) else None


def _uv_glob(pattern: str):
    """A compiled regex matching what uv's workspace glob matches: the glob is
    matched against the whole path, `*` and `?` crossing `/`, and a `**`
    component standing for any number of directories, none included."""
    parts = [p for p in pattern.strip().replace("\\", "/").split("/") if p not in ("", ".")]
    out = []
    for index, part in enumerate(parts):
        last = index == len(parts) - 1
        if part == "**":
            out.append(".*" if last else "(?:.*/)?")
            continue
        piece, i = "", 0
        while i < len(part):
            char = part[i]
            if char == "*":
                piece += ".*"
            elif char == "?":
                piece += "."
            elif char == "[" and "]" in part[i + 2:]:
                end = part.index("]", i + 2)
                body = part[i + 1:end]
                piece += "[" + ("^" + body[1:] if body.startswith("!") else body).replace("\\", "\\\\") + "]"
                i = end
            else:
                piece += re.escape(char)
            i += 1
        out.append(piece + ("" if last else "/"))
    try:
        return re.compile("".join(out) + r"\Z", re.DOTALL)
    except re.error:
        return None


def _uv_member(project: Path, workspace_root: Path, workspace: dict) -> bool:
    """uv's membership test: a `members` glob takes the project and no
    `exclude` glob does."""
    try:
        relative = Path(os.path.realpath(project)).relative_to(
            os.path.realpath(workspace_root)).as_posix()
    except ValueError:
        return False

    def matched(key):
        globs = workspace.get(key)
        for glob in globs if isinstance(globs, list) else []:
            compiled = _uv_glob(glob) if isinstance(glob, str) else None
            if compiled is not None and compiled.match(relative):
                return True
        return False

    return matched("members") and not matched("exclude")


def _uv_nearest(directory, root):
    """The nearest directory at or above `directory` holding a pyproject.toml,
    as uv finds its project, or None. uv does not stop at the guard root, and
    neither does this walk (`_beyond`)."""
    walk = _upward(directory, root) + _beyond(directory, root)
    return next((d for d in walk if (d / "pyproject.toml").is_file()), None)


def _uv_projects(directory, root) -> list:
    """The directories whose uv.lock a uv project command run in `directory`
    installs from, primary first; empty when uv finds no pyproject.toml.

    uv takes the nearest pyproject.toml as the project. Unless that file
    declares a workspace itself, the first pyproject.toml above it decides:
    when it declares `[tool.uv.workspace]` whose globs take the project, the
    project is a member and uv installs from the workspace root's uv.lock.
    Both searches go on past the guard root, as uv's do (`_beyond`); a
    project or workspace root found there is returned though it lies outside,
    and `_outside_project` refuses it. Inside the guard root, a lock of the
    project's own next to a workspace is read as well, so a misjudged
    membership never leaves the lock uv uses unread.
    """
    chain = _upward(directory, root)
    walk = chain + _beyond(directory, root)
    project = next((d for d in walk if (d / "pyproject.toml").is_file()), None)
    if project is None:
        return []
    if _uv_workspace(project) is not None:
        return [project]
    above = walk[walk.index(project) + 1:]
    first = next((d for d in above if (d / "pyproject.toml").is_file()), None)
    workspace = _uv_workspace(first) if first is not None else None
    if workspace is not None and _uv_member(project, first, workspace):
        own = (project / "uv.lock").is_file()
        return [first, project] if own else [first]
    if (project / "uv.lock").is_file() and project in chain:
        outer = next((d for d in chain[chain.index(project) + 1:] if _uv_workspace(d) is not None), None)
        if outer is not None:
            return [project, outer]
    return [project]


def _python_project(parsed, directory, root) -> Path:
    """Where the Python environments a command names are recorded and read:
    the uv project it acts on (`_uv_projects`) when it carries one, else the
    shell's directory. `uv pip` and pip look for no project, and a
    requirements file is reconciled from its own directory."""
    if any(scope.kind == "uv-project" for scope in parsed.manifests):
        found = _uv_projects(directory, root)
        # A project outside the guard root is refused (`_outside_project`)
        # and keys nothing.
        if found and (_within(found[0], root) or not _within(directory, root)):
            return found[0]
    return Path(directory)


def _scope_directories(scope, directory, root) -> list:
    """Every directory the installer reads `scope` from, for a command run
    in `directory`. A requirements file is named relative to the shell's
    directory. A local build is pip's `.` or uv's discovered project, so both
    are read."""
    if scope.kind in pg_parser.NPM_FAMILY_KINDS:
        return [_npm_project(directory, root)]
    if scope.kind == "uv-project":
        return _uv_projects(directory, root) or [Path(directory)]
    if scope.kind == "build-requires":
        nearest = _uv_nearest(directory, root)
        same = nearest is None or os.path.realpath(nearest) == os.path.realpath(directory)
        return [Path(directory)] if same else [Path(directory), nearest]
    return [Path(directory)]


# What each installer looks for on its way up, named in the refusal, and the
# command that gives the guarded project its own manifest so the walk stops
# inside it. Both commands acquire nothing.
_OWN_MANIFEST = {
    "npm": ("npm walks up to the nearest package.json or node_modules", "npm init -y"),
    "uv-project": ("uv walks up to the nearest pyproject.toml", "uv init --no-workspace"),
    "build-requires": ("a local build takes the nearest pyproject.toml at or above this directory",
                       "uv init --no-workspace"),
}


def _outside_project(targets, directory, root) -> dict | None:
    """A denial when an installer, run in `directory` inside the guard root,
    would act on a project outside it.

    npm and uv climb past the guard root when nothing inside it stops them,
    and a workspace above it takes a member inside it (`_npm_project`,
    `_uv_projects`). That project's manifest, lock and configuration are
    nobody's to review here, and what it installs lands where no scan of this
    project reads. A command run from outside the guard root is read where it
    runs, as before, and is not refused here."""
    if not _within(directory, root):
        return None
    for scope, path in targets:
        if _within(path, root):
            continue
        outside = os.path.realpath(path)
        guarded = os.path.realpath(root)
        lines = [f"PACKAGE_GUARD_UNSUPPORTED: this install would use {outside}, outside the "
                 f"project Package Guard protects ({guarded}); run it from inside the project, "
                 f"or install the guard at {outside}."]
        chain = _upward(directory, root)
        npm_like = scope.kind in pg_parser.NPM_FAMILY_KINDS
        stopped = (any(_npm_stops(d) for d in chain) if npm_like
                   else any((d / "pyproject.toml").is_file() for d in chain))
        walk, create = _OWN_MANIFEST.get("npm" if npm_like else scope.kind, (None, None))
        if walk and not stopped:
            lines.append(f"{walk}, and the project has none of its own, so it climbs out. To make "
                         f"this directory the project, create its manifest first, as its own "
                         f"command: `{create}`.")
        else:
            lines.append(f"{outside} is a workspace root that takes this project as a member, "
                         "so the installer works from there.")
        lines.append("Do not edit or move files outside the project to make the install pass; "
                     "tell the user which project the install would use.")
        return _decision("deny", "\n".join(lines))
    return None


_BENCH_ENV_MESSAGE = (
    "PACKAGE_GUARD_UNSUPPORTED: this installs into a Frappe bench's Python env, but {why}. "
    "`uv pip ... --python <bench>/env/bin/python` and `bench pip install` are supported "
    "only inside the bench they name: run the command from that bench's root or from "
    "`apps/<app>`, or install with `<bench>/env/bin/pip install name==version`.")


_BENCH_PIP_DIRECTORY_MESSAGE = (
    "PACKAGE_GUARD_UNSUPPORTED: `bench pip` changes to the bench root ({root}) before it runs "
    "pip, so a relative requirements file or a local project (`.`, `-e .`) is read there, "
    "not in this directory. Run it from the bench root, or name the requirements file by its "
    "absolute path.")


_BENCH_REDIRECT_MESSAGE = (
    "PACKAGE_GUARD_UNSUPPORTED: `bench pip` is not supported here: {why}. Remove that file, "
    "or install with `<bench>/env/bin/pip install name==version` from inside the bench.")


_BENCH_SOURCE_BUILD_MESSAGE = (
    "PACKAGE_GUARD_UNSUPPORTED: {flags} names packages to build from source, and inside a Frappe "
    "bench uv builds nothing from source except the packages a person allowed (`no-build = true` "
    "in the bench's uv.toml): uv lets a package named there through. Drop the flag; to allow a "
    "build, tell the user.")


_BENCH_DYNAMIC_MESSAGE = (
    "PACKAGE_GUARD_UNSUPPORTED: `{path}` runs pip or python from a path the shell expands "
    "when the command runs (a variable, a substitution, a glob), and inside a Frappe bench "
    "Package Guard cannot tell which env that installs into. Write the literal path: "
    "`env/bin/pip install name==version`, or `~/frappe-bench/env/bin/pip ...`.")


def _bench_env_problem(parsed, cwd) -> dict | None:
    """Deny an install that names a bench env (`--python <bench>/env/bin/python`,
    `bench pip`, `<bench>/env/bin/pip`) unless it is the env of the bench the shell's
    directory is in. The parser read only the shape of the path; this is where it
    meets the disk."""
    if (pg_parser.FRAPPE_ENABLED and parsed.source_build_flags
            and bench_config.bench_root(cwd) is not None):
        return _decision("deny", _BENCH_SOURCE_BUILD_MESSAGE.format(
            flags=", ".join(parsed.source_build_flags)))
    for path in parsed.executables:
        if bench_config.executable_is_dynamic(path) and bench_config.bench_root(cwd) is not None:
            return _decision("deny", _BENCH_DYNAMIC_MESSAGE.format(path=path))
        why = bench_config.executable_problem(path, cwd)
        if why:
            return _decision("deny", _BENCH_ENV_MESSAGE.format(why=why))
    for value in parsed.bench_pythons:
        if value:
            why = bench_config.python_in_env_problem(value, cwd)
        else:
            redirect = bench_config.redirect_problem()
            if redirect:
                return _decision("deny", _BENCH_REDIRECT_MESSAGE.format(why=redirect))
            root, why = bench_config.env_problem(cwd)
            if root is not None and os.path.realpath(root) != os.path.realpath(cwd) and any(
                    (scope.kind == "requirements" and not os.path.isabs(scope.path))
                    or scope.kind == "build-requires" for scope in parsed.manifests):
                # `bench` moves to the bench root before it runs pip, so a relative
                # requirements file or `.` is read there, not where the hook looks.
                return _decision("deny", _BENCH_PIP_DIRECTORY_MESSAGE.format(root=root))
        if why:
            return _decision("deny", _BENCH_ENV_MESSAGE.format(why=why))
    return None


def _bench_app_lines(parsed, targets, cwd) -> list:
    """[(where, name, bench root)] for every PyPI requirement this command would
    install, wherever it is written: named on the command line, listed in a
    requirements file, or declared in the pyproject.toml it installs. `where` is
    the file and line, or the command."""
    found = []
    here = bench_config.bench_root(cwd)
    for request in parsed.requests:
        if request.ecosystem == "pypi":
            found.append(("the command line", request.name, request.display_name, here))
    for scope, directory in targets:
        if pg_parser.scope_ecosystem(scope.kind) != "pypi":
            continue
        if scope.kind == "requirements":
            path = Path(scope.path)
            if not path.is_absolute():
                path = Path(directory) / path
            benches = {bench_config.bench_root(directory), bench_config.bench_root(path.parent)}
            for number, name, line in bench_config.requirements_file_names(path):
                for bench in benches:
                    found.append((f"{path}, line {number}", name, line, bench))
        else:
            bench = bench_config.bench_root(directory)
            path = Path(directory) / "pyproject.toml"
            # A local build with its dependencies off installs only its build requirements.
            # The other scopes read every list, selected or not (5A and 5C of Codex's P3
            # review: an extra nobody asked for, a marker that is false here): rare, and
            # a refusal is the safe error.
            for where, name in bench_config.pyproject_names(
                    path, build_only=scope.kind == "build-requires"):
                found.append((f"{path} ({where})", name, name, bench))
            if scope.kind == "uv-project":
                found.extend(_uv_lock_lines(scope, directory, bench))
    return found


def _uv_lock_lines(scope, directory, bench) -> list:
    """What a uv sync installs beyond the directory's own pyproject.toml: the uv.lock it
    installs as it stands (a frozen lock is not updated from pyproject.toml, so a stale
    entry for a bench app is installed), and the manifests of the workspace members and
    local packages it builds. An unreadable lock is the install gate's to report."""
    found = []
    try:
        for where, name in pg_manifest.uv_lock_names(directory, scope.extras):
            found.append((where, name, name, bench))
        for member in pg_manifest.uv_member_directories(directory):
            path = member / "pyproject.toml"
            for where, name in bench_config.pyproject_names(path):
                found.append((f"{path} ({where})", name, name, bench))
    except pg_manifest.ManifestError:
        pass
    return found


def _bench_app_name_problem(parsed, targets, cwd) -> dict | None:
    """A requirement that names an app of the bench is local code, and an index
    answers it with someone else's package (`frappe` is a placeholder on PyPI):
    deny, whatever is vetted, before any review."""
    apps = {}
    hits = []
    for where, name, shown, bench in _bench_app_lines(parsed, targets, cwd):
        if bench is None:
            continue
        if bench not in apps:
            apps[bench] = bench_config.app_names(bench)
            if pg_parser.FRAPPE_ENABLED:
                # The known Frappe app names are local in every bench, present or not: PyPI answers
                # several of them with someone else's package.
                for known in baseline.FRAPPE_APP_NAMES:
                    apps[bench].setdefault(bench_config._normalize(known), "a known Frappe app name")
        if name in apps[bench]:
            hits.append(f"- {where}: `{shown}` is a local bench app ({apps[bench][name]})")
    if not hits:
        return None
    hits = list(dict.fromkeys(hits))
    lines = ["PACKAGE_GUARD_UNSUPPORTED: a requirement names a local bench app, and a bench app is "
             "never installed from PyPI; an index answers its name with an unrelated package "
             "(PyPI's `frappe` is a placeholder, `frappe==0.0.1`):"]
    lines += hits[:10]
    if len(hits) > 10:
        lines.append(f"- ... and {len(hits) - 10} more")
    lines.append("Tell the user which requirement this is. Do not edit the file to make the "
                 "install pass: a bench app is installed from its own directory, by the user "
                 "or by bench.")
    return _decision("deny", "\n".join(lines))


def _read_manifest(scope, directory):
    """(resolved, unresolved, where) for one ManifestScope."""
    if scope.kind == "npm":
        resolved, unresolved = pg_manifest.direct_dependencies(directory)
        return resolved, unresolved, pg_manifest.manifest_path(directory)
    if scope.kind in pg_parser.PM_KINDS:
        resolved, unresolved = pg_manifest.pm_direct_dependencies(directory, scope.kind)
        return resolved, unresolved, pg_manifest.manifest_path(directory)
    if scope.kind == "requirements":
        path = Path(scope.path)
        if not path.is_absolute():
            path = Path(directory) / path
        resolved, unresolved = pg_manifest.requirements_dependencies(path)
        return resolved, unresolved, path
    if scope.kind == "uv-project":
        resolved, unresolved = pg_manifest.uv_project_dependencies(
            directory, scope.extras, adds_named=scope.relocks)
        for built in pg_manifest.uv_built_directories(directory):
            # Syncing builds the packaged root and every editable or
            # path member, each fetching its own backend.
            more, missing = _build_requires(built)
            resolved, unresolved = resolved + more, unresolved + missing
        return resolved, unresolved, Path(directory) / "uv.lock"
    if scope.kind == "build-requires":
        resolved, unresolved = _build_requires(directory)
        return resolved, unresolved, Path(directory) / "pyproject.toml"
    raise pg_manifest.ManifestError(f"unknown manifest kind {scope.kind!r}")


def _create_reviews(requests, root, session_id, deadline=None, project=None, environments=(),
                    uv_project=False):
    """(reports, abandoned) for PackageRequests, in the given order.

    `deadline` is a time.monotonic() value shared by every call in one hook
    invocation (None starts a fresh budget). `abandoned` counts requests whose
    review did not finish in time. Their reports are not returned; a review
    that was mid-flight may still land on disk afterwards, and the next run
    picks it up unchanged. `project` is the directory the command runs in,
    whose Python a wheel is judged against, `environments` the Python
    environments outside the tree the command names, and `uv_project` true
    for the dependencies of a uv project the command syncs, whose Python uv
    chooses when the project names none.
    """
    if not requests:
        return [], 0
    if deadline is None:
        deadline = time.monotonic() + _REVIEW_BUDGET_SECONDS
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return [], len(requests)
    extra = {"uv_project": True} if uv_project else {}

    def build(request):
        if project is None:
            return vetting.create_review(request, root, session_id=session_id, **extra)
        if environments:
            return vetting.create_review(request, root, session_id=session_id, project=project,
                                         environments=tuple(environments), **extra)
        return vetting.create_review(request, root, session_id=session_id, project=project, **extra)

    workers = min(_REVIEW_WORKERS, len(requests))
    pool = futures.ThreadPoolExecutor(max_workers=workers)
    submitted = [pool.submit(build, request) for request in requests]
    done, not_done = futures.wait(submitted, timeout=remaining)
    # Do not wait for stragglers: past the budget every extra second is a step
    # toward the harness timeout, which fails open.
    pool.shutdown(wait=False, cancel_futures=True)
    return [future.result() for future in submitted if future in done], len(not_done)


# Per manifest kind: how to let the real resolver pin the versions. The guard
# never resolves ranges itself -- a resolver that disagreed with the ecosystem's
# own would vet a different version than the one installed.
_PIN_HELP = {
    "npm": (
        "Let npm resolve them, which writes package-lock.json without installing "
        "anything and, with scripts off, runs no code:",
        "  npm install --package-lock-only --ignore-scripts",
        "Pinning the specs in package.json to exact versions works too.",
    ),
    "pnpm": (
        "Let pnpm resolve them, which writes pnpm-lock.yaml without installing anything and, "
        "with scripts off, runs no code:",
        "  pnpm install --lockfile-only --ignore-scripts",
        "The lock must record each dependency for exactly the spec package.json declares.",
    ),
    "bun": (
        "Let Bun resolve them, which writes bun.lock without installing anything and, "
        "with scripts off, runs no code:",
        "  bun install --lockfile-only --ignore-scripts",
        "The lock must record each dependency for exactly the spec package.json declares.",
    ),
    "yarn": (
        "Let Yarn resolve them, which writes yarn.lock without linking or building anything:",
        "  yarn install --mode=update-lockfile",
        "The lock must record each dependency for exactly the spec package.json declares.",
    ),
    "yarn-classic": (
        "Yarn Classic cannot write yarn.lock without also installing, and an install resolves "
        "versions nobody reviewed. Each of these goes to review by name and exact version "
        "first. Once it is approved, remove its line from package.json (a revert, not an "
        "addition) and add it in the app's own folder, which writes package.json and yarn.lock:",
        "  yarn add <name>@<exact version> --ignore-scripts",
        "The lock must have an entry for each dependency under exactly the spec package.json "
        "declares (`name@spec`).",
    ),
    "requirements": (
        "Let a resolver pin them into a fully-pinned requirements file, which "
        "installs nothing:",
        "  uv pip compile <input>.in -o <this-file>",
        "Editing every line to a bare name==version pin works too.",
    ),
    # A [build-system] requirement has no resolver to pin it: the denial names
    # the exact version to write (`_render_build_unpinned`), and for a local
    # build this is the other way out.
    "build-requires": (
        "Or build without isolation, which fetches nothing:",
        "  pip install --no-deps --no-build-isolation .   (or: uv build --no-build-isolation)",
        "",
    ),
    "uv-project": (
        "Let uv resolve the project, which writes uv.lock without installing "
        "anything into the environment:",
        "  uv lock",
        "",
    ),
}

# Unpinned build requirements whose exact version the denial looks up, one
# PyPI call each, not retried after a timeout or a reset, and only while the
# review deadline leaves room for the call. An HTTP 429 is waited out as for
# every call (vetting._request_json), and that wait ends before the earlier
# mark evaluate() set. So they end before the deadline, and the budget
# arithmetic is unchanged.
_BUILD_PIN_LOOKUPS = 3


def _build_pins(unresolved, deadline=None) -> dict:
    """requirement -> (name, version) or None, for the unpinned build
    requirements in `unresolved` (`vetting.suggest_build_pin`)."""
    pins = {}
    for entry in unresolved:
        if not isinstance(entry, _BuildRequirement) or entry.requirement in pins:
            continue
        if len(pins) >= _BUILD_PIN_LOOKUPS or (
                deadline is not None and time.monotonic() + vetting.TIMEOUT_SECONDS > deadline):
            break
        pins[entry.requirement] = vetting.suggest_build_pin(entry.requirement, pg_parser.PYPI_REGISTRY)
    return pins


def _render_build_unpinned(entries, pins, kind) -> list:
    """The remedy for unpinned `[build-system] requires`: the exact line to
    write, said to be allowed, and the project shape that needs none."""
    lines = [
        "",
        "Building this project runs the build backend its pyproject.toml names under "
        "[build-system] requires, fetched from PyPI. Package Guard reviews exact versions "
        "only, and these are not pinned:",
    ]
    for entry in entries:
        pyproject = entry.project / "pyproject.toml"
        pin = pins.get(entry.requirement)
        exact = f"{pin[0]}=={pin[1]}" if pin else None
        if entry.default_backend:
            lines += [
                f"  {entry.project}: no [build-system], so the build uses setuptools' default "
                "backend, fetched unpinned.",
                f"    fix: declare that backend, pinned, in {pyproject}:",
                "      [build-system]",
                f"      requires = [\"{exact or 'setuptools==<version>'}\"]",
                "      build-backend = \"setuptools.build_meta:__legacy__\"",
            ]
        else:
            lines.append(f"  {pyproject}: {entry.requirement}")
            lines.append(f"    fix: change `{entry.requirement}` to `{exact}`" if exact else
                         f"    fix: change `{entry.requirement}` to one exact `name==version` pin "
                         "(Package Guard could not look the version up)")
    if any(pins.get(e.requirement) for e in entries):
        lines.append("The version shown is the newest release the range allows, held back to "
                     "the newest one at least a week old when the latest is newer.")
    lines += [
        "This edit is allowed: it pins a build requirement the project already uses and adds "
        "no dependency, so the rule against hand-editing pyproject.toml to add a dependency "
        "does not apply. Change only that requirement, then re-run the same command. The pinned "
        "version is reviewed and approved like any other package.",
        "An application needs no build backend: `uv init --app --no-package` creates a project "
        "without [build-system], so this does not come up.",
    ]
    if kind == "build-requires":
        intro, fix, _extra = _PIN_HELP["build-requires"]
        lines += [intro, fix]
    return lines


def _render_unpinned(unresolved, where, kind, pins=None) -> str:
    """The manifest declares versions Package Guard cannot pin to an exact release."""
    build = [e for e in unresolved if isinstance(e, _BuildRequirement)]
    rest = [e for e in unresolved if not isinstance(e, _BuildRequirement)]
    if build and not rest:
        where = build[0].project / "pyproject.toml"
    lines = ["PACKAGE_GUARD_MANIFEST_UNPINNED", f"manifest: {where}"]
    if rest:
        lines += [
            "",
            "This command installs everything the manifest lists, so these dependencies "
            "would land without ever being named on the command line. Package Guard "
            "cannot vet them because they are not pinned to exact versions:",
        ]
        lines += [f"  {name}: {spec}" for name, spec in rest]
        intro, fix, extra = _PIN_HELP.get(kind, _PIN_HELP["npm"])
        lines += ["", intro, fix]
        directory = Path(where).parent
        lines.append(f"Run it with {directory} as the working directory, so it resolves the "
                     "manifest above and not another one: change directory in its own command "
                     "first, then run the pinning command bare -- no `cd ... &&`, no pipe, no `;`.")
        if kind == "npm":
            # The lock the pinning command writes is the first place the install
            # scripts show (`hasInstallScript`), so without this the next run is
            # refused again by `_lifecycle_check` before any review opens.
            lines += ["", "Then re-run the install with `--ignore-scripts` added, and keep it on the "
                      "install after approval too: with scripts on, the install is refused again "
                      "while any package in the new lock that runs an install script has not been "
                      "reviewed by name. Scripts off also skips package.json's own install-time "
                      "scripts and any native build; if the project needs one, tell the user it "
                      "did not run. The exact pinned versions become the reviews."]
        else:
            lines += ["", "Then re-run the install. The exact pinned versions become the reviews."]
        if extra:
            lines.append(extra)
    if build:
        lines += _render_build_unpinned(build, pins or {}, kind)
    return "\n".join(lines)


# The approval prompt is read in a yellow box by a human deciding in seconds.
# Every line is at most this wide, wrapped at spaces only, so a URL or a package
# name is never split; a wrapped line counts against the prompt's line budget.
_PROMPT_WIDTH = 100
# Claude Code shows this many lines of a hook's prompt and folds the rest behind
# "… (+N more lines)" (measured on 2.1.330). A package or a reason past
# it is one the user approves without seeing.
_PROMPT_LINES = 10
_DETAIL = "    "
_DETAIL_MORE = "      "
_OFFICIAL_REGISTRIES = {"npm": pg_parser.NPM_REGISTRY, "pypi": pg_parser.PYPI_REGISTRY}

# One approve is one prompt, and Claude Code cuts a long hook reason with "…":
# a package past the cut would be approved unseen. An approve names at most
# this many review ids; every message that hands the agent an approve command
# splits a longer list into commands of this size.
_APPROVE_BATCH_MAX = 12


def _lookalike_of(report: dict):
    """The far more downloaded name the hook found one edit away, or None."""
    reputation = (report.get("optional_checks") or {}).get("reputation")
    name = reputation.get("lookalike_of") if isinstance(reputation, dict) else None
    return name if isinstance(name, str) and name else None


def _alone_flags(report: dict, verdict: dict | None) -> list:
    """Why an id may only be approved on its own: a DO_NOT_RECOMMEND verdict,
    a TYPO_SQUAT red flag, or the hook's own lookalike signal. Such a package's
    prompt must never ride on the approval of others."""
    flags = []
    if verdict and verdict.get("verdict") == "DO_NOT_RECOMMEND":
        flags.append("DO_NOT_RECOMMEND")
    if "TYPO_SQUAT" in ((verdict or {}).get("red_flags") or []):
        flags.append("TYPO_SQUAT")
    lookalike = _lookalike_of(report)
    if lookalike:
        flags.append(f"one edit from '{lookalike}'")
    return flags


def _approval_kind(report: dict, verdict: dict | None) -> str:
    """Which prompt an id belongs on.

    `flagged`: approved alone (`_alone_flags`). `decision`: a
    NEEDS_HUMAN_REVIEW verdict, the human's call. `recommended`: a RECOMMEND
    verdict, or no verdict and the established tier. A verdict outranks the
    tier, and an id that has neither is a decision: nothing recommends it."""
    if _alone_flags(report, verdict):
        return "flagged"
    said = (verdict or {}).get("verdict")
    if said == "RECOMMEND" or (said is None and vetting.is_established(report)):
        return "recommended"
    return "decision"


_KIND_RANK = {"flagged": 0, "decision": 1, "recommended": 2}


def _approve_commands(root, ids) -> list:
    """The approve command(s) for `ids`, at most _APPROVE_BATCH_MAX ids each."""
    ids = list(dict.fromkeys(ids))
    return [store.cli_command(root, "approve", " ".join(ids[i:i + _APPROVE_BATCH_MAX]))
            for i in range(0, len(ids), _APPROVE_BATCH_MAX)]


def _ids_by_kind(reports, verdicts) -> dict:
    """kind -> review ids in the agent's order, for ids that are not flagged."""
    groups = {"recommended": [], "decision": []}
    for report in reports:
        kind = _approval_kind(report, verdicts.get(report["review_id"]))
        if kind in groups:
            groups[kind].append(report["review_id"])
    return groups


def _approve_in_order(root, reports, verdicts) -> list:
    """The approve commands for the ids that are not flagged: every recommended
    id first, then every decision id, never both kinds in one command."""
    groups = _ids_by_kind(reports, verdicts)
    return _approve_commands(root, groups["recommended"]) + _approve_commands(root, groups["decision"])


def _command_lines(commands) -> str:
    """Several commands, one per line, to run one after another."""
    return "\n".join(f"  {command}" for command in commands)


def _wrap(text: str, indent: str = "", more: str = "  ") -> list:
    return textwrap.wrap(str(text), width=_PROMPT_WIDTH, initial_indent=indent,
                         subsequent_indent=more, break_long_words=False,
                         break_on_hyphens=False) or [indent.rstrip()]


_VERSION_TEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}")


def _same_package(ecosystem: str, one: str, other) -> bool:
    if ecosystem == "pypi":
        return vetting._pypi_normalise(one) == vetting._pypi_normalise(str(other or ""))
    return one == other


def _pinned_alternative(alternative: str, report: dict | None) -> str:
    """The alternative as the human should read it.

    A vetter's verdict line loses the alternative's version, so an earlier
    release of the package itself arrives as its bare name. That release is
    the hook's own settled one: the newest at least a week old."""
    identity = (report or {}).get("resolved_identity") or {}
    ecosystem, _, name = alternative.partition(":")
    if "@" in name[1:] or ecosystem != identity.get("ecosystem") \
            or not _same_package(ecosystem, name, identity.get("name")):
        return alternative
    settled = ((report or {}).get("evidence") or {}).get("settled_release")
    if isinstance(settled, str) and _VERSION_TEXT.fullmatch(settled) and settled != identity.get("version"):
        return f"{alternative}@{settled}"
    return f"an earlier version of {alternative}"


def _names_reviewed_package(alternative: str, report: dict | None) -> bool:
    """Whether a `npm:name` or `npm:name@version` reference is the reviewed package itself."""
    identity = (report or {}).get("resolved_identity") or {}
    ecosystem, _, name = alternative.partition(":")
    if "@" in name[1:]:
        name = name[:name.index("@", 1)]
    return ecosystem == identity.get("ecosystem") and _same_package(ecosystem, name, identity.get("name"))


def _render_verdict(verdict: dict, report: dict | None = None) -> list:
    """The suggestion line under a package that needs the human's decision.

    Built only from the sanitised fields transcript.vetter_verdicts kept: the
    alternative is rendered only when it is still one `npm:` or `pypi:`
    package reference, so free text from the vetter never reaches the prompt.
    The verdict itself is the prompt's kind, and its red flags and evidence
    status are reasons (`_plain_reasons`). The hook never adds a suggestion
    the vetter did not make. When the vetter names another release of this
    same package for a version with serious advisories, the line says "use
    it" only of the checked fix, named exactly; otherwise it points at the
    lines above (`_advised_suggestion`)."""
    alternative = verdict.get("alternative")
    named = isinstance(alternative, str) and bool(transcript._PACKAGE_REF.fullmatch(alternative))
    advice = _advice(report or {})
    if named and advice and _names_reviewed_package(alternative, report):
        # The vetter chose another release of this package: the hook says which one.
        line = "Claude suggests: " + _advised_suggestion(report, advice, alternative)
    elif named:
        line = f"Claude suggests: use {_pinned_alternative(alternative, report)} instead"
    else:
        line = ("Claude suggests: approve only if you need this exact package; "
                "the vetter found no alternative")
    return _wrap(line, _DETAIL, _DETAIL_MORE)


# The hook's own unmet strings, cut to what a human needs on one line, for a
# criterion that has no plain phrase below. The full text stays in the report
# and in `cli.py show`. An unknown string keeps its words and loses only a
# trailing parenthesis.
_UNMET_SHORT = (
    (re.compile(r"package age unknown day\(s\), under \d+"), "package age unknown"),
    (re.compile(r"unknown release\(s\), under \d+"), "release count unknown"),
    (re.compile(r"version age unknown day\(s\), under \d+"), "version age unknown"),
    (re.compile(r"repository manifest does not name this package"),
     "repository manifest names a different package"),
    (re.compile(r"(one edit from '[^']*'),.*"), r"\1"),
    (re.compile(r"no wheel for this version\b.*"), "no wheel"),
)


def _short_unmet(reason) -> str:
    text = " ".join(str(reason).split())
    for pattern, short in _UNMET_SHORT:
        match = pattern.fullmatch(text)
        if match:
            return match.expand(short)
    return re.sub(r"\s*\([^()]*\)$", "", text) or text


# The approval prompt is read by people who are not package experts. Each
# reason under a package is one fixed plain phrase, keyed here from the three
# places a reason comes from: the hook's risk signals, the unmet criteria of a
# package outside the established tier, and the vetter's red-flag codes. The
# numbers in a phrase come from the report. A string or code with no key is
# shown as the hook or the vetter wrote it, so nothing is dropped, and two
# sources with the same key make one line.
_SIGNAL_KEYS = (
    (re.compile(r"version published \d+ day\(s\) ago(, no provenance attestation)?"), "fresh"),
    (re.compile(r"package declares npm lifecycle/install scripts"), "install"),
    (re.compile(r"deprecated on the registry\b.*"), "deprecated"),
    (re.compile(r"package first published \d+ day\(s\) ago"), "young"),
    (re.compile(r"only \d+ release\(s\) on the registry"), "young"),
    (re.compile(r"last publish \d+ year\(s\) ago"), "stale"),
    (re.compile(r"\d+ known OSV vulnerability record\(s\) for this exact version"), "vulns"),
    (re.compile(r"cool-down unavailable \(.*"), "partial"),
    (re.compile(r"registry history too large to read\b.*"), "history"),
    (re.compile(r"name is one edit from '[^']*', which has .*\(possible lookalike\)"), "lookalike"),
    (re.compile(r"sdist only: setup\.py may execute on install"), "sdist"),
    (re.compile(r"no wheel for this platform\b.*"), "sdist"),
    (re.compile(r"the sdist's build backend .*unreviewed"), "build"),
    (re.compile(r"version published by '[^']*', who is not a listed maintainer"), "publisher"),
)
_UNMET_KEYS = (
    (re.compile(r"version age \d+ day\(s\), under \d+"), "fresh"),
    (re.compile(r"declares install scripts"), "install"),
    (re.compile(r"deprecated on the registry"), "deprecated"),
    (re.compile(r"repository manifest (could not be read|not checked)\b.*"), "repo"),
    (re.compile(r"weekly downloads \d+ under \d+"), "few"),
    (re.compile(r"not in the top-[\d,]+ list\b.*"), "few"),
    (re.compile(r"package age \d+ day\(s\), under \d+"), "young"),
    (re.compile(r"\d+ release\(s\), under \d+"), "young"),
    (re.compile(r"\d+ OSV record\(s\) for this version"), "vulns"),
    (re.compile(r"(no weekly download count from|weekly downloads unavailable|near-name check "
                r"unavailable|reputation evidence was malformed)\b.*"), "partial"),
    (re.compile(r"registry history too large to read\b.*"), "history"),
    (re.compile(r"one edit from '[^']*', which has .*"), "lookalike"),
    (re.compile(r"no wheel for this version\b.*"), "sdist"),
    # The signal, this criterion and the vetter's code say one thing: it is said once.
    (re.compile(r"published by '[^']*', not a listed maintainer, without provenance or trusted "
                r"publishing|publisher is not a listed maintainer and has no provenance or trusted "
                r"publishing"), "publisher"),
    # Unknown because the history could not be read: the history line says so.
    (re.compile(r"(package age|version age) unknown day\(s\).*|unknown release\(s\).*"), "unknown"),
)
_CODE_KEYS = {
    "FRESH_PUBLISH": "fresh", "INSTALL_SCRIPT": "install", "DEPRECATED": "deprecated",
    "NO_REPOSITORY": "repo", "REPO_REDIRECTED": "repo", "LOW_ADOPTION": "adoption",
    "STALE": "stale", "ADVISORY": "vulns", "ADVISORY_UNFIXED": "vulns",
    "PROVIDER_UNREACHABLE": "partial", "REPORT_NOT_FOUND": "partial",
    "PURPOSE_UNCONFIRMED": "purpose", "TYPO_SQUAT": "lookalike", "SDIST_ONLY": "sdist",
    "RELEASE_DIFF": "diff",
    "PUBLISHER_NOT_MAINTAINER": "publisher", "NO_PROVENANCE": "provenance",
    "HEAVY_TREE": "tree", "REPO_MISMATCH": "mismatch",
    "INSTALL_SCRIPT_FETCH": "fetch", "MALWARE_HISTORY": "malware-history",
}
_FIXED_PHRASES = {
    "install": "runs code while installing (install script)",
    "provenance": "one maintainer, not signed, under 2 years old",
    "tree": "pulls in over 50 other packages",
    "mismatch": "its source repository does not match the one it declares",
    "fetch": "its install script downloads or runs hidden code",
    "malware-history": "had a malware report in the past year",
    "deprecated": "marked deprecated by its maintainers",
    "repo": "its source repository could not be confirmed",
    "partial": "some checks could not be completed",
    "history": "release history too large to read: age unknown",
    "purpose": "may not do what the task needs",
    "sdist": "installing builds it from source, which runs the package's own code",
    "build": "its build tool is downloaded and run while installing, unreviewed",
    "diff": "this release changed in ways worth checking against the previous one",
}


def _key_of(table, text: str):
    return next((key for pattern, key in table if pattern.fullmatch(text)), None)


def _ago(days: int) -> str:
    if days >= 730:
        return f"{days // 365} years ago"
    if days >= 365:
        return "over a year ago"
    if days >= 60:
        return f"{days // 30} months ago"
    return "today" if days == 0 else "1 day ago" if days == 1 else f"{days} days ago"


def _plural(count: int, word: str) -> str:
    return f"{count:,} {word}{'' if count == 1 else 's'}"


def _first_number(texts, pattern: str):
    for text in texts:
        match = re.fullmatch(pattern, text)
        if match:
            return int(match.group(1))
    return None


class _Phrases:
    """The plain phrase for each key, read from one package's report."""

    def __init__(self, report: dict, signals: list, unmet: list):
        self.report = report
        self.evidence = report.get("evidence") or {}
        optional = report.get("optional_checks") or {}
        reputation = optional.get("reputation")
        self.reputation = reputation if isinstance(reputation, dict) else {}
        self.signals, self.unmet = signals, unmet
        provenance = optional.get("provenance")
        # Only the hook's own evidence says "not signed": npm reports whether
        # a version is attested; PyPI's attestations are never fetched, so
        # there it is unknown, and a vetter code alone cannot tell absent
        # from not fetched.
        self.unsigned = (isinstance(provenance, dict) and provenance.get("attested") is False) or any(
            s.endswith(", no provenance attestation") for s in signals)
        mandatory = report.get("mandatory_checks") or {}
        ids = [i for i in ((mandatory.get("osv") or {}).get("ids") or []) if not str(i).startswith("MAL-")]
        known = self.evidence.get("known_vulnerabilities")
        self.vulns = len(ids) or (len(known) if isinstance(known, list) else 0) or _first_number(
            signals, r"(\d+) known OSV vulnerability record\(s\) for this exact version")

    def fresh(self):
        age = self.evidence.get("version_age_days")
        if not _is_count(age):
            age = _first_number(self.signals, r"version published (\d+) day\(s\) ago.*") or \
                _first_number(self.unmet, r"version age (\d+) day\(s\), under \d+")
        text = (f"published {_ago(age)}" if _is_count(age)
                else f"published less than {vetting.FRESH_VERSION_DAYS} days ago")
        return text + (" and not signed" if self.unsigned else "")

    def young(self):
        releases, age = self.evidence.get("release_count"), self.evidence.get("package_age_days")
        parts = []
        if _is_count(releases):
            parts.append(_plural(releases, "release"))
        if _is_count(age):
            parts.append(f"first published {_ago(age)}")
        if not parts:
            return None
        # Few releases over more than a year is not a new package.
        old = _is_count(age) and age >= vetting.ESTABLISHED_MIN_AGE_DAYS
        return ("only " if old else "new package: ") + ", ".join(parts)

    def few(self):
        downloads = self.reputation.get("weekly_downloads")
        if not _is_count(downloads):
            downloads = _first_number(self.unmet, r"weekly downloads (\d+) under \d+")
        if _is_count(downloads):
            return f"few users ({downloads:,} downloads a week)"
        for reason in self.unmet:
            match = re.fullmatch(r"not in the top-([\d,]+) list\b.*", reason)
            if match:
                return f"few users (not in PyPI's top {match.group(1)} by downloads)"
        return "few users"

    def adoption(self):
        """LOW_ADOPTION is the vetter's code for few downloads or for a young
        package; the report's own count says which one it can be."""
        downloads = self.reputation.get("weekly_downloads")
        if _is_count(downloads) and downloads >= vetting.ESTABLISHED_MIN_WEEKLY_DOWNLOADS:
            return self.young()
        return self.few()

    def stale(self):
        years = _first_number(self.signals, r"last publish (\d+) year\(s\) ago")
        if years is None:
            return f"not updated in over {vetting.STALE_PUBLISH_DAYS // 365} years"
        return f"not updated in {_plural(years, 'year')}"

    def vulns_phrase(self):
        """One line per serious advisory and one naming the fix, when the
        report parsed them; otherwise, and for an old report,
        the count."""
        advice = _advice(self.report)
        if advice and self.report.get("_compact"):
            return [_compact_line(advice)]
        if advice:
            # Both paths take three lines, so the advisories beside them take one and the count.
            limit = 1 if advice["stay"] or advice["move"] else _ADVISORY_PROMPT_LINES
            # The summary is the advisory author's text: in quotes, so it never reads as the guard's.
            return (_advisory_lines(self.report, limit, _ADVISORY_PROMPT_CHARS, quote=True)
                    + _prompt_fix_lines(self.report, advice))
        if self.vulns:
            return f"{_plural(self.vulns, 'known vulnerability report')} for this version"
        return "known vulnerability reports for this version"

    def lookalike(self):
        name = self.reputation.get("lookalike_of")
        if not isinstance(name, str) or not name:
            for text in self.signals + self.unmet:
                match = re.search(r"one edit from '([^']+)'", text)
                if match:
                    name = match.group(1)
                    break
        if isinstance(name, str) and re.fullmatch(r"[@A-Za-z0-9._/-]{1,214}", name or ""):
            return f"name is one edit away from '{name}', a far more popular package (possible typosquat)"
        return "name looks like a far more popular package (possible typosquat)"

    def publisher(self):
        """The hook's signal, its unmet criterion and the vetter's code all come
        to this one line. The account is named, and the release called unsigned,
        only on the hook's own evidence: the vetter's code alone gets the plain
        phrase, because the registry may list that account as a maintainer."""
        own = any(_key_of(_SIGNAL_KEYS, s) == "publisher" for s in self.signals)
        unsigned = any(_key_of(_UNMET_KEYS, u) == "publisher" for u in self.unmet)
        name = self.evidence.get("publisher")
        maintainers = self.evidence.get("maintainers")
        named = ((own or unsigned) and isinstance(name, str)
                 and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name)
                 and name not in (maintainers if isinstance(maintainers, list) else []))
        who = f"'{name}', not one of its maintainers" if named \
            else "an account that is not one of its maintainers"
        return f"published by {who}" + (", and not signed" if unsigned else "")

    def phrase(self, key):
        if key in _FIXED_PHRASES:
            return _FIXED_PHRASES[key]
        return {"fresh": self.fresh, "young": self.young, "few": self.few, "publisher": self.publisher,
                "adoption": self.adoption, "stale": self.stale,
                "vulns": self.vulns_phrase, "lookalike": self.lookalike}[key]()


def _plain_reasons(report: dict, verdict: dict | None = None, skip_fresh: bool = False) -> list:
    """One plain phrase per reason this package needs the human's eye, in
    order: risk signals, unmet criteria, the vetter's red flags and evidence
    status, an assumed-interpreter wheel, a license that is not permissive.

    A package with none of these gets no lines, and the summary line speaks
    for it. `skip_fresh` drops the fresh-release phrase when the package line
    already says it in its continuity suffix."""
    evidence = report.get("evidence") or {}
    reputation = (report.get("optional_checks") or {}).get("reputation")
    signals = [" ".join(str(s).split()) for s in report.get("risk_signals") or [] if str(s).strip()]
    established = vetting.is_established(report)
    unmet = [] if established else [
        " ".join(str(u).split()) for u in (reputation or {}).get("unmet") or [] if u] \
        if isinstance(reputation, dict) else []
    phrases = _Phrases(report, signals, unmet)
    # PyPI's own vulnerability list names the records OSV returned; once the
    # advisories are parsed they are said once, below, not once per id.
    parsed = evidence.get("advisories")
    if isinstance(parsed, list) and parsed:
        named = {i for a in parsed if isinstance(a, dict)
                 for i in [a.get("id"), *(a.get("aliases") or []), *(a.get("same_as") or [])]
                 if isinstance(i, str)}
        signals = [s for s in signals
                   if not (s.startswith("PyPI-reported vulnerability: ")
                           and s.removeprefix("PyPI-reported vulnerability: ") in named)]
    entries = [("signal", _key_of(_SIGNAL_KEYS, s), s) for s in signals]
    entries += [("unmet", _key_of(_UNMET_KEYS, u), u) for u in unmet]
    if not established and not unmet:
        entries.append(("unmet", None, "no reason recorded" if isinstance(reputation, dict)
                        else "reputation not checked"))
    if verdict:
        entries += [("code", _CODE_KEYS.get(code), code) for code in verdict.get("red_flags") or []]
        if verdict.get("evidence_status") in ("partial", "unavailable"):
            entries.append(("code", "partial", verdict["evidence_status"]))
    pypi = (report.get("resolved_identity") or {}).get("ecosystem") == "pypi"
    assumed = vetting.assumed_wheel(evidence) if pypi else None
    if assumed:
        entries.append(("signal", None, assumed))
    license_class = evidence.get("license_class")
    if isinstance(license_class, str) and license_class and license_class != "permissive":
        entries.append(("signal", None, f"license: {evidence.get('license') or 'none declared'} "
                                        f"({license_class} — check it fits your project)"))
    history = any(key == "history" for _source, key, _text in entries)
    out = []
    for source, key, text in entries:
        if (key == "fresh" and skip_fresh) or (key == "unknown" and history):
            continue
        phrase = phrases.phrase(key) if key not in (None, "unknown") else None
        if isinstance(phrase, list):  # the advisories, one line each
            out += [line for line in phrase if line not in out]
            continue
        if phrase is None:
            phrase = _short_unmet(text) if source == "unmet" else text
            # An unmet criterion a signal above already states in full.
            if source == "unmet" and any(phrase in line for line in out):
                continue
        if phrase not in out:
            out.append(phrase)
    return out


def _continuity_suffix(report: dict) -> str:
    """A fresh release of an established package, on its own package line.

    The facts the hook compared against the newest release at least a week
    old, in plain words: when this version was published, whether it is
    signed, and whether the same publisher released both."""
    continuity = (report.get("optional_checks") or {}).get("release_continuity")
    if not isinstance(continuity, dict) or not vetting.is_established(report):
        return ""
    parts = []
    age = (report.get("evidence") or {}).get("version_age_days")
    if _is_count(age):
        parts.append(f"published {_ago(age)}")
    attested, same = continuity.get("attested"), continuity.get("same_publisher")
    baseline = continuity.get("baseline")
    baseline = baseline if isinstance(baseline, str) and baseline else None
    publisher = None
    if baseline and same is True:
        publisher = f"the same publisher as {baseline}"
    elif baseline and same is False:
        publisher = f"a different publisher than {baseline}"
    if attested is True:
        parts.append(f"signed by {publisher}" if publisher else "signed")
    else:
        if attested is False:
            parts.append("not signed")
        if publisher:
            parts.append(f"from {publisher}")
    for key, label in (("new_install_scripts", "new install script"),
                       ("new_dependencies", "new dependency")):
        added = continuity.get(key)
        if isinstance(added, list) and added:
            parts.append(f"{label}: {', '.join(str(a) for a in added)}")
    return f"  ({', '.join(parts)})" if parts else ""


def _refresh_reports(reports, deadline=None) -> dict:
    """review_id -> vetting.gather() result, or None when abandoned.

    The prompt is the moment of decision, so it renders evidence fetched now,
    not the report written at review time: a malware record, an unpublish, a
    deprecation or a changed publisher since then all reach the human.
    Concurrent, under the same budget as review creation.
    """
    if not reports:
        return {}
    if deadline is None:
        deadline = time.monotonic() + _REVIEW_BUDGET_SECONDS
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return {r["review_id"]: None for r in reports}

    def refresh(report):
        identity = report["resolved_identity"]
        request = pg_manifest.as_request(
            identity["name"], identity["version"], "(approve-time refresh)", identity["ecosystem"])
        # The range the review looked for a fix in, and what it named, so the
        # prompt names what the denial named.
        evidence = report.get("evidence") or {}
        fix = {"range_override": evidence.get("fix_range"), "prior_evidence": evidence}
        if identity["ecosystem"] != "pypi":
            return vetting.gather(request, **fix)
        # The interpreter the review judged the wheels against, and where it
        # came from, so the prompt does not re-derive it from another
        # directory and still says when it was assumed.
        source = vetting.reviewed_python_source(report)
        if source:
            return vetting.gather(request, python=vetting.reviewed_python(report), python_source=source, **fix)
        return vetting.gather(request, python=vetting.reviewed_python(report), **fix)

    pool = futures.ThreadPoolExecutor(max_workers=min(_REVIEW_WORKERS, len(reports)))
    submitted = {report["review_id"]: pool.submit(refresh, report) for report in reports}
    done, _not_done = futures.wait(list(submitted.values()), timeout=remaining)
    pool.shutdown(wait=False, cancel_futures=True)
    return {rid: (future.result() if future in done else None) for rid, future in submitted.items()}


def _refreshed_view(report: dict, found: dict) -> dict:
    """The stored report with its evidence replaced by a fresh gather()."""
    view = dict(report)
    view["mandatory_checks"] = found["mandatory"]
    view["evidence"] = found["evidence"]
    view["optional_checks"] = dict(
        report.get("optional_checks") or {},
        provenance=found["provenance"],
        reputation=found.get("reputation"),
    )
    if "release_continuity" in found:
        view["optional_checks"]["release_continuity"] = found["release_continuity"]
    view["risk_signals"] = found["risk_signals"]
    view["refreshed_at"] = store.utcnow()
    return view


def _shows_fresh_suffix(report: dict) -> bool:
    """The package line's continuity suffix already says when it was published."""
    return bool(_continuity_suffix(report)) and _is_count(
        (report.get("evidence") or {}).get("version_age_days"))


def _package_details(report: dict, verdict: dict | None = None) -> list:
    """The reason lines under one package, wrapped: only what needs the
    human's eye (`_plain_reasons`). A package with none gets no lines, and the
    summary line speaks for it."""
    lines = []
    for reason in _plain_reasons(report, verdict, skip_fresh=_shows_fresh_suffix(report)):
        lines += _wrap(reason, _DETAIL, _DETAIL_MORE)
    return lines


def _render_package_block(report: dict, verdict: dict | None = None) -> list:
    """`ecosystem:name@version` alone on its line -- the column a human scans
    for a lookalike -- then the package's reason lines, if any, and, for a
    package that needs the human's decision, Claude's suggestion."""
    line = f"{_label(report['resolved_identity'])}{_continuity_suffix(report)}"
    lines = _wrap(line, "  ", _DETAIL_MORE) + _package_details(report, verdict)
    if verdict and _approval_kind(report, verdict) != "recommended":
        lines += _render_verdict(verdict, report)
    return lines


def _is_count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _summary_facts(report: dict, verdicts: dict) -> dict:
    """Each fixed phrase, true only when this package's own fields show it.

    A missing field is a fact not shown, never a fact assumed: an old report,
    a catalog identity that skipped the download count, or a manifest that
    could not be read all leave the phrase out of the summary."""
    identity = report.get("resolved_identity") or {}
    ecosystem = identity.get("ecosystem")
    mandatory = report.get("mandatory_checks") or {}
    registry = mandatory.get("registry") or {}
    osv = mandatory.get("osv") or {}
    evidence = report.get("evidence") or {}
    reputation = (report.get("optional_checks") or {}).get("reputation")
    reputation = reputation if isinstance(reputation, dict) else {}
    manifest = reputation.get("manifest") if isinstance(reputation.get("manifest"), dict) else {}
    scripts = evidence.get("install_scripts")
    age, downloads = evidence.get("package_age_days"), reputation.get("weekly_downloads")
    return {
        "registry": (registry.get("exists") is True and ecosystem in _OFFICIAL_REGISTRIES
                     and identity.get("registry") == _OFFICIAL_REGISTRIES[ecosystem]),
        "osv": osv.get("ok") is True and osv.get("ids") == [],
        # A wheel judged against an assumed interpreter is not "nothing runs
        # while installing": it holds only if the installer runs that one.
        "wheel": (ecosystem == "pypi" and evidence.get("distribution") == "wheel"
                  and vetting.assumed_wheel(evidence) is None),
        "scripts": ecosystem == "npm" and scripts == [],
        "age": _is_count(age) and age >= 365,
        "downloads": _is_count(downloads) and downloads >= 10_000,
        "manifest": manifest.get("names_package") is True,
    }


_REGISTRY_NAMES = {"npm": "npm", "pypi": "PyPI"}


def _render_summary(clean: list, count: int, verdicts: dict, short: bool = False) -> list:
    """The "Why" line for every package shown with nothing under it, computed
    for this batch: a phrase appears only when it held for each of them. With
    `short`, the same facts in fewer words, for a prompt whose lines are needed
    for package names."""
    if not clean:
        return []
    facts = [_summary_facts(report, verdicts) for report in clean]

    def held(key):
        return all(f[key] for f in facts)

    ecosystems = {(r.get("resolved_identity") or {}).get("ecosystem") for r in clean}
    phrases = []
    if held("registry"):
        registry = (f"official {_REGISTRY_NAMES[next(iter(ecosystems))]} registry"
                    if len(ecosystems) == 1 else "official registries")
        phrases.append(registry if short else f"from the {registry}")
    if held("age"):
        phrases.append("over a year old" if short else "first published over a year ago")
    if held("downloads"):
        phrases.append("10,000+ downloads a week" if short
                       else "widely used (10,000+ downloads a week)")
    if held("osv"):
        phrases.append("no known vulnerabilities or malware reports for "
                       f"{'this version' if len(clean) == 1 else 'these versions'} (checked today)")
    if all(f["wheel"] or f["scripts"] for f in facts):
        phrases.append("nothing runs on install" if short else "nothing runs while installing")
    if held("manifest"):
        phrases.append("own source repository" if short
                       else "published from its own source repository")
    if len(clean) == count:
        lead = "Why: "
    else:
        lead = ("Why, for the one without notes: " if len(clean) == 1
                else f"Why, for the {len(clean)} without notes: ")
    line = lead + (", ".join(phrases) + "." if phrases else "Package Guard's own checks passed.")
    return _wrap(line, "", "")


def _noun(count: int) -> str:
    return f"{count} package{'' if count == 1 else 's'}"


def _render_header(kinds: list) -> str:
    """One header per kind of prompt. The hook never mixes kinds on one
    approve (`_flagged_in_batch`, `_mixed_in_batch`); a mixed list, rendered
    directly, still says what each package is."""
    count = len(kinds)
    if set(kinds) == {"recommended"}:
        return (f"Package Guard — approve {count} recommended package{'' if count == 1 else 's'} "
                "for this project")
    if set(kinds) == {"decision"}:
        return f"Package Guard — {_noun(count)} need{'s' if count == 1 else ''} your decision"
    if set(kinds) == {"flagged"}:
        return f"Package Guard — {_noun(count)} NOT recommended"
    parts = []
    for kind, words in (("flagged", "NOT recommended"), ("decision", None),
                        ("recommended", "recommended")):
        n = kinds.count(kind)
        if n:
            parts.append(f"{n} {words or ('needs your decision' if n == 1 else 'need your decision')}")
    return f"Package Guard — approve {_noun(count)}: {', '.join(parts)}"


def _approval_blocks(reports, kinds: dict, verdicts: dict) -> list:
    """`(reports, tail)` per block of the prompt, in order. `tail` is what stands
    under the name: the package's reason lines and, for a package that needs the
    human's decision, Claude's suggestion. Packages of one kind whose tails are
    word for word the same share a block, so a reason that holds for three
    packages is read once and takes its lines once. A package whose own line
    carries a sentence (a fresh release) keeps a block to itself."""
    blocks, shared = [], {}
    for report in reports:
        verdict = verdicts.get(report["review_id"])
        kind = kinds[report["review_id"]]
        tail = _package_details(report, verdict)
        if verdict and kind != "recommended":
            tail = tail + _render_verdict(verdict, report)
        key = (kind, tuple(tail))
        alone = not tail or bool(_continuity_suffix(report))
        if not alone and key in shared:
            shared[key][0].append(report)
            continue
        block = ([report], tail)
        blocks.append(block)
        if not alone:
            shared[key] = block
    return blocks


def _block_lines(block) -> list:
    """One block: `ecosystem:name@version` alone on its line -- the column a
    human scans for a lookalike -- or, for packages that share their reasons,
    "Each of:" and the names side by side, then the reasons. The words come
    first and a second line of names is indented under the first, so the block
    never looks like the plain names of the packages that have no reasons."""
    members, tail = block
    if len(members) == 1:
        line = f"{_label(members[0]['resolved_identity'])}{_continuity_suffix(members[0])}"
        return _wrap(line, "  ", _DETAIL_MORE) + tail
    names = "   ".join(_label(r["resolved_identity"]) for r in members)
    return _wrap(names, _EACH_OF, " " * len(_EACH_OF)) + tail


_EACH_OF = "  Each of: "


def _render_approval(reports, verdicts: dict | None = None) -> str:
    """The permission prompt, in plain words for a reader who is not a
    package expert: a header that says which kind of prompt it is, one line
    per package with reason lines only where something needs the human's eye
    and Claude's suggestion under a package that needs a decision, one "Why"
    line for the recommended packages with nothing under them, and the
    question. Flagged and decision packages come first. Packages with the same
    reasons share them (`_approval_blocks`). No review ids and no
    paths: the human cannot act on them in a modal prompt, and `cli.py show`
    carries every dropped fact."""
    verdicts = verdicts or {}
    kinds = {r["review_id"]: _approval_kind(r, verdicts.get(r["review_id"])) for r in reports}
    details = {r["review_id"]: _package_details(r, verdicts.get(r["review_id"])) for r in reports}
    # A reason too long for the prompt is cut at its end, so the end is where
    # the packages with nothing to weigh go.
    reports = sorted(reports, key=lambda r: (_KIND_RANK[kinds[r["review_id"]]],
                                             0 if details[r["review_id"]] else 1))
    order = [kinds[r["review_id"]] for r in reports]
    count = len(reports)
    header = _wrap(_render_header(order), "", "  ")
    blocks = _approval_blocks(reports, kinds, verdicts)
    clean = [r for r in reports
             if kinds[r["review_id"]] == "recommended" and not details[r["review_id"]]]
    summary = _render_summary(clean, count, verdicts) if "recommended" in order else []
    anyway = "" if set(order) == {"recommended"} else " anyway"
    if count == 1:
        question = f"Approve this exact version{anyway}? Rejecting installs nothing and declines nothing."
    else:
        question = (f"Approve these exact versions{anyway}? To skip one or see details, reject and "
                    "tell Claude.")
    lines = header + [line for block in blocks for line in _block_lines(block)]
    lines += ([""] if summary else []) + summary + [question]
    if len(lines) <= _PROMPT_LINES:
        return "\n".join(lines)
    if any(_advice(r) and not r.get("_compact") for r in reports):
        # Too tall: each package's advisories and their fix take one line, as the count
        # they replace did, before anything is split (`_prompt_too_tall`).
        return _render_approval([dict(r, _compact=True) if _advice(r) else r for r in reports], verdicts)
    # Too tall to be shown whole: the names with nothing to say beside them share lines
    # and the blank line goes. If that is still too tall, the "Why" line says the same
    # facts in fewer words.
    lines, names = list(header), []
    for block in blocks:
        rendered = _block_lines(block)
        name = "  " + _label(block[0][0]["resolved_identity"])
        if block[0][0] in clean and rendered == [name]:
            names.append(name.strip())
        else:
            lines += rendered
    lines += _wrap("   ".join(names), "  ", "  ") if names else []
    if summary and len(lines) + len(summary) + 1 > _PROMPT_LINES:
        summary = _render_summary(clean, count, verdicts, short=True)
    return "\n".join(lines + summary + [question])


def _prompt_height(reports, verdicts) -> int:
    return len(_render_approval(reports, verdicts).split("\n"))


def _fitting_groups(reports, verdicts) -> list:
    """`reports` in as few groups as a first-fit pass finds, each one a prompt Claude
    Code shows whole. The packages with reasons under them are placed first, since
    they take the most lines. A package whose own prompt is too tall is a group of
    one: it cannot be split, and its prompt is asked as it is."""
    def weight(report):
        return -len(_package_details(report, verdicts.get(report["review_id"])))

    groups = []
    for report in sorted(reports, key=weight):
        for group in groups:
            if _prompt_height(group + [report], verdicts) <= _PROMPT_LINES:
                group.append(report)
                break
        else:
            groups.append([report])
    return groups


def _prompt_too_tall(root, reports, verdicts) -> dict | None:
    """A denial for an approve whose prompt Claude Code would fold: the user would
    approve a package, or a reason against one, without seeing it. It names the
    fewest approve commands found whose prompts are each shown whole, so the agent
    does not fall back to groups of two or three."""
    height = _prompt_height(reports, verdicts)
    if height <= _PROMPT_LINES or len(reports) < 2:
        return None
    groups = _fitting_groups(reports, verdicts)
    return _decision(
        "deny",
        f"PACKAGE_GUARD_UNSUPPORTED: the prompt for this approve is {height} lines and Claude "
        f"Code shows the user {_PROMPT_LINES}, so a package or a reason would be hidden. Nothing "
        f"was approved. Split it into these {len(groups)} commands, exactly as written: each "
        "one's prompt is shown whole, so do not split them further. Run them one after another, "
        "each as a simple standalone command (no `cd`, no `&&`):\n"
        + _command_lines([store.cli_command(root, "approve",
                                            " ".join(r["review_id"] for r in group))
                          for group in groups]),
    )


def _render_decline(reports) -> str:
    """Decline is permanent and records a human, so a human sees it."""
    lines = [f"Package Guard decline — PERMANENT, {len(reports)} package{'s' if len(reports) != 1 else ''}", ""]
    for report in reports:
        lines.append(f"  {_label(report['resolved_identity'])}  (review {report['review_id']})")
    lines += [
        "",
        "Never install these exact versions in this project? A declined version is refused "
        "on every future attempt. Reversal is `cli.py undecline <review-id>`, which also prompts.",
    ]
    return "\n".join(lines)


def _render_undecline(reports) -> str:
    lines = [f"Package Guard undecline — {len(reports)} package{'s' if len(reports) != 1 else ''}", ""]
    for report in reports:
        lines.append(f"  {_label(report['resolved_identity'])}  (review {report['review_id']})")
    lines += [
        "",
        "Allow these exact versions to be reviewed again? Nothing is approved by this: the next "
        "install goes through the vetter and the approve prompt as usual.",
    ]
    return "\n".join(lines)


def _render_revoke(reports) -> str:
    """Withdrawing an approval is a human act, like granting it."""
    lines = [f"Package Guard revoke — {len(reports)} package{'s' if len(reports) != 1 else ''}", ""]
    for report in reports:
        lines.append(f"  {_label(report['resolved_identity'])}  (review {report['review_id']})")
    lines += [
        "",
        "Withdraw approval for these exact versions? They are not declined: the next install "
        "needs a new review and a new approval. A copy already installed is reported as "
        "unreviewed on disk by the next command, with removal as the way out.",
    ]
    return "\n".join(lines)


def _load_for_cli(root, review_ids):
    """Every report named, or the problems that stop the whole call."""
    reports, problems = [], []
    for rid in review_ids:
        try:
            reports.append(store.load_report(root, rid))
        except store.StoreError as exc:
            problems.append(f"{rid}: {exc}")
    return reports, problems


def _oversized_approve(root, review_ids) -> dict | None:
    """A denial for an approve naming more ids than one prompt may carry."""
    if len(review_ids) <= _APPROVE_BATCH_MAX:
        return None
    return _decision(
        "deny",
        f"PACKAGE_GUARD_UNSUPPORTED: one approve takes at most {_APPROVE_BATCH_MAX} review ids "
        f"and this one names {len(review_ids)}, so its prompt could be cut before the user saw "
        "every package. Nothing was approved. Split it: run these one after another, each as a "
        "simple standalone command (no `cd`, no `&&`):\n"
        + _command_lines(_approve_commands(root, review_ids)),
    )


def _flagged_in_batch(root, reports, verdicts) -> dict | None:
    """A denial when a DO_NOT_RECOMMEND, TYPO_SQUAT or lookalike id shares an
    approve with any other id. The prompt is one accept for every package on
    it, so a flagged package in a batch is approved by the keypress meant for
    the clean ones."""
    if len(reports) < 2:
        return None
    flagged = {r["review_id"]: _alone_flags(r, verdicts.get(r["review_id"])) for r in reports}
    flagged = {rid: flags for rid, flags in flagged.items() if flags}
    if not flagged:
        return None
    labels = " | ".join(
        f"{_label(r['resolved_identity'])} ({', '.join(flagged[r['review_id']])}; "
        f"review {r['review_id']})" for r in reports if r["review_id"] in flagged)
    rest = [r for r in reports if r["review_id"] not in flagged]
    lines = [f"PACKAGE_GUARD_UNSUPPORTED: approve flagged packages alone: {labels}. "
             "Nothing was approved."]
    if rest:
        lines += ["Approve the other ids without the flagged ones, exactly as written, one "
                  "command after another (recommended ids first, then the ones that need the "
                  "user's decision):",
                  _command_lines(_approve_in_order(root, rest, verdicts))]
    lines.append(
        "Tell the user about each flagged package in one short message and offer the "
        "alternative the vetter named. Run a separate approve for one flagged id, alone, only "
        "if the user explicitly asks to approve it anyway: "
        f"{store.cli_command(root, 'approve', '<review-id>')}")
    return _decision("deny", "\n".join(lines))


def _mixed_in_batch(root, reports, verdicts) -> dict | None:
    """A denial when one approve names recommended ids and ids that need the
    user's decision. Each kind has a prompt of its own: the recommended ones
    first, then the decision ones, each package with its reasons and Claude's
    suggestion, so the keypress meant for the recommended packages never
    approves a package the vetter left to the user."""
    groups = _ids_by_kind(reports, verdicts)
    if not groups["recommended"] or not groups["decision"]:
        return None
    by_id = {r["review_id"]: r for r in reports}

    def labels(ids):
        return ", ".join(dict.fromkeys(_label(by_id[rid]["resolved_identity"]) for rid in ids))

    lines = [
        "PACKAGE_GUARD_CLI_REFUSED: cannot approve — this approve mixes recommended packages "
        f"({labels(groups['recommended'])}) with packages that need the user's decision "
        f"({labels(groups['decision'])}). Nothing was approved. Run the recommended ids first, "
        "exactly as written and as a simple standalone command (no `cd`, no `&&`):",
        _command_lines(_approve_commands(root, groups["recommended"])),
        "Then give the user ONE short chat line per package that needs a decision: its red "
        "flags in plain words and the risk they carry first, then your suggestion (use the "
        "alternative the vetter named, or approve only if the user needs this exact package; "
        "never a plain 'approve it'), and run the decision "
        "ids as a separate command, without waiting for a reply: its prompt is the question.",
        _command_lines(_approve_commands(root, groups["decision"])),
    ]
    return _decision("deny", "\n".join(lines))


# What Claude may run of `cli.py mode`: show it, or turn the guard back on. These
# are the `mode` arguments, so `status`, `on` and `on --team` are checked here too,
# after `mode.friendly_to_mode` has translated them.
_MODE_CLAUDE_FORMS = ([], ["enforce"], ["enforce", "--project"])


def _too_long(value) -> bool:
    """A well-formed duration (`366d`) longer than `mode.MAX_DURATION`."""
    match = pg_mode._DURATION.match(value)
    if not match or int(match.group(1)) == 0:
        return False
    unit = {"m": "minutes", "h": "hours", "d": "days"}[match.group(2)]
    return timedelta(**{unit: int(match.group(1))}) > pg_mode.MAX_DURATION


def _friendly_args(tokens) -> str:
    """The `mode` arguments after `warn`/`off`, said the way a person types them:
    `--project` is `--team`, `--permanent` is `forever`, `--for 8h` is `8h`. Every
    token is quoted, so what is shown cannot be read as shell syntax."""
    out, i = [], 0
    while i < len(tokens):
        token = tokens[i]
        if token in ("--reason", "--for") and i + 1 < len(tokens):
            value = tokens[i + 1]
            plain = False
            if token == "--for":
                try:
                    pg_mode.parse_duration(value)
                    plain = True
                except ValueError:
                    # A length the CLI refuses is never shown: past a year it is `forever`,
                    # and anything that is not a duration is left out.
                    if _too_long(value):
                        out.append("forever")
                    i += 2
                    continue
            out.extend([shlex.quote(value)] if plain else [token, shlex.quote(value)])
            i += 2
            continue
        out.append({"--project": "--team", "--permanent": "forever"}.get(token, shlex.quote(token)))
        i += 1
    return " ".join(out)


def _mode_cli_decision(tail, root) -> dict:
    """`tail` is the raw tokens after `mode` (after `--root X` in the plugin
    form), or None when the verb was not directly after cli.py; for `status`,
    `on`, `warn` and `off` the caller has already translated them to the `mode`
    arguments. Never the parsed argument list: that drops `--flags`, so
    `mode --reason enforce off` would read as `enforce`."""
    if tail is not None and list(tail) in _MODE_CLAUDE_FORMS:
        return _decision("allow", "Package Guard: showing the mode." if not tail else
                         "Package Guard: turning the guard back on (enforce).")
    if tail and tail[0] in ("warn", "off"):
        # The command handed to the user is the one they would type, and one the CLI
        # accepts: it asks for the reason, so none is needed here.
        command = store.human_command(root, tail[0], _friendly_args(tail[1:]))
        if any(a == "--for" and _too_long(b) for a, b in zip(tail[1:], tail[2:])):
            command += "\n  (durations stop at one year, so a longer one is shown as `forever`)"
    else:
        command = store.human_command(root, "<warn|off>", "[8h|forever] [--team]")
    return _decision(
        "deny",
        "PACKAGE_GUARD_MODE_HUMAN_ONLY: only the user can turn Package Guard down, in their "
        "own terminal -- not through Claude, and not with `!`. Do not look for another way "
        "to do this. Tell the user, and if they want it, give them this command to run "
        f"themselves from the project folder ({root}); it asks for a reason and a "
        "typed confirmation:\n"
        f"  {command}\n"
        "Claude may run only `status` (to show it) and `on [--team]` (to turn it back on), "
        "exactly as:\n  "
        f"{store.cli_command(root, 'status', '').rstrip()}\n  "
        f"{store.cli_command(root, 'on', '').rstrip()}\n"
        "(`mode` and `mode enforce [--project]` are the same and still accepted.)")

# What Claude may run of `cli.py env`: show it, or declare the bench test (which only
# tightens). Declaring it dev is the user's alone.
_ENV_CLAUDE_FORMS = ([], ["test"])


def _env_cli_decision(tail, root) -> dict:
    """`tail` is the raw tokens after `env`, or None when the verb was not directly
    after cli.py. Never a parsed argument list, which drops `--flags`."""
    if tail is not None and list(tail) in _ENV_CLAUDE_FORMS:
        return _decision("allow", "Package Guard: showing the bench's environment." if not tail else
                         "Package Guard: declaring this bench test.")
    return _decision(
        "deny",
        "PACKAGE_GUARD_BENCH_HUMAN_ONLY: only the user can declare this bench `dev`, in their own "
        "terminal -- not through Claude, and not with `!`. Do not look for another way to do "
        "this. Tell the user, and if this bench is theirs alone (an sbx VM, not a bench others "
        f"share), give them this command to run themselves from the project folder ({root}); it "
        "asks for a typed confirmation:\n"
        f"  {store.human_command(root, 'env', 'dev')}\n"
        "Claude may run only `env` (to show it) and `env test`, exactly as:\n  "
        f"{store.cli_command(root, 'env', '').rstrip()}\n  "
        f"{store.cli_command(root, 'env', 'test').rstrip()}")


# What Claude may run of `cli.py baseline` and `cli.py git-owners`. Read from the
# raw tokens after the verb, never a parsed list that drops `--flags`.
_BASELINE_ID_TOKEN = re.compile(r"bl-[0-9a-f]{12}\Z")
_BASELINE_READ_VERBS = ("show", "list", "export")


def _baseline_human_only(root, what, tail, verb="baseline") -> dict:
    """PACKAGE_GUARD_BASELINE_HUMAN_ONLY: the exact command for the
    person's own terminal, and that Claude does not retry or reword it."""
    return _decision(
        "deny",
        f"PACKAGE_GUARD_BASELINE_HUMAN_ONLY: only the user can do this, in their own terminal ({what}): "
        f"{store.human_command(root, verb, shlex.join(tail))}. Stop and tell them; do not retry or reword it, "
        "and do not look for another way.")


def _baseline_plan_tokens_problem(tail):
    """Why `baseline plan`'s tokens are not one of its two forms, or None."""
    rest, positional, i = tail[1:], [], 0
    forms = {"--app": 1, "--base": 1, "--python-version": 1}
    seen = set()
    while i < len(rest):
        token = rest[i]
        if token in forms:
            if i + 1 >= len(rest) or rest[i + 1].startswith("-"):
                return f"{token} needs a value"
            if token != "--base" and token in seen:
                return f"{token} is given twice"
            if token == "--base" and not _BASELINE_ID_TOKEN.match(rest[i + 1]):
                return "--base takes a baseline id (bl-<12 hex>)"
            seen.add(token)
            i += 2
        elif token.startswith("-"):
            return f"{token} is not an option of `baseline plan`"
        else:
            positional.append(token)
            i += 1
    if "--app" in seen and not positional:
        return None
    if "--app" not in seen and len(positional) == 2 and positional[0].startswith("https://"):
        return None
    return "name an app (--app apps/<x>) or a GitHub URL and a ref"


def _owner_trusts(root, app) -> bool:
    """The plan of this app folder may be approved by owner trust: what the
    denial tells the agent, not a decision; the plan decides."""
    return (baseline.app_origin_owner(app) == baseline.TRUSTED_APP_OWNER and baseline.owner_trust_on(root)
            and baseline.is_bench_app(app, root))


def _baseline_cli_decision(verb, tail, root) -> dict:
    """The hook's decision for `cli.py baseline ...` and `cli.py git-owners ...`
   . `tail` is the raw tokens after the verb,
    or None when the verb was not directly after cli.py."""
    def refuse(why):
        return _decision("deny", f"PACKAGE_GUARD_CLI_REFUSED: {why}. Package Guard accepts only its own CLI, "
                                 f"exactly as: {store.cli_command(root, verb, '<subcommand> ...').rstrip()}")

    if tail is None:
        return refuse("the subcommand must come directly after cli.py")
    tail = list(tail)
    if any(_UNSAFE_PATH_TOKEN.search(token) for token in tail):
        return refuse("a path, ref or id may not carry shell syntax")
    # The human-only acts, first and whatever the switch says, so the agent is never
    # told to try them another way.
    if verb == "git-owners" and tail[:1] in (["add"], ["remove"]):
        return _baseline_human_only(root, "the git-owners allowlist is a person's to edit", tail, verb)
    if verb == "baseline" and tail[:1] == ["trust"] and tail not in (["trust"], ["trust", "off"]):
        return _baseline_human_only(root, "only a person turns owner trust on", tail, verb)
    if not pg_parser.FRAPPE_ENABLED:
        return _decision("deny", "PACKAGE_GUARD_UNSUPPORTED: Frappe baselines are not enabled in this release "
                                 "of Package Guard yet (planned for v1.12.0).")
    if verb == "git-owners":
        if tail == ["list"]:
            return _decision("allow", "Package Guard: showing the git-owners allowlist.")
        return refuse("git-owners takes `list`")
    if not tail:
        return refuse("`baseline` takes plan, show, list, export, import, approve or revoke")
    sub, rest = tail[0], tail[1:]
    if sub == "plan":
        why = _baseline_plan_tokens_problem(tail)
        if why:
            return refuse(why)
        return _decision("allow", "Package Guard: planning a baseline. It fetches the commit from the app's own "
                                  "URL and compiles without building; it writes a proposal, and approves only a "
                                  "Frappe app's release while owner trust is on.")
    if sub == "trust" and rest in ([], ["off"]):
        return _decision("allow", "Package Guard: showing owner trust." if not rest else
                         "Package Guard: turning owner trust off.")
    if sub == "list" and not rest:
        return _decision("allow", "Package Guard: listing baselines.")
    if sub in ("show", "export") and len(rest) == 1 and _BASELINE_ID_TOKEN.match(rest[0]):
        return _decision("allow", "Package Guard: read-only baseline display.")
    if sub == "import" and len(rest) == 1 and not rest[0].startswith("-"):
        return _decision("allow", "Package Guard: importing a baseline as a proposal. The plan is run again from "
                                  "its URL and commit; nothing is approved.")
    if sub in ("approve", "revoke") and len(rest) == 1 and _BASELINE_ID_TOKEN.match(rest[0]):
        bid = rest[0]
        if sub == "revoke":
            try:
                doc = baseline.load(root, bid)
            except baseline.BaselineError as exc:
                return _decision("deny", f"PACKAGE_GUARD_CLI_REFUSED: cannot revoke - {exc}")
            return _decision("ask", f"Package Guard: withdraw the approval of baseline {bid} "
                                    f"({doc['app']['name']} {doc['app']['commit'][:12]}). Nothing is declined; "
                                    "its commands need a new approved baseline.")
        try:
            doc = baseline.load(root, bid, proposal=True)
        except baseline.BaselineError as exc:
            return _decision("deny", f"PACKAGE_GUARD_CLI_REFUSED: cannot approve - {exc}")
        if doc.get("approvable") is False or doc["evidence"]["osv"]["malware"]:
            return _decision("deny", f"PACKAGE_GUARD_CLI_REFUSED: cannot approve - OSV lists malware in {bid}: "
                                     + "; ".join(doc["evidence"]["osv"]["malware"][:3]))
        try:
            owners = baseline.load_owners(root)[0]
        except baseline.BaselineError as exc:
            return _decision("deny", f"PACKAGE_GUARD_CLI_REFUSED: cannot approve - {exc}")
        why = baseline.owner_problem(doc["app"]["git_url"], owners)
        if why:
            return _decision("deny", f"PACKAGE_GUARD_CLI_REFUSED: cannot approve - {why}")
        builds = baseline.all_builds(doc)
        if builds:
            return _baseline_human_only(
                root, f"{bid} lists {len(builds)} packages that will be built from source on the person's machine, "
                      "and only they confirm that list, once, by typing a word", ["approve", bid])
        return _decision("ask", baseline.prompt_text(doc, owners))
    return refuse("that is not a form of `baseline` Claude may run")



def _bench_config_cli_decision(tail, root) -> dict:
    """The hook's decision for `cli.py bench-config ...`: `check` reads and says whether the installer
    files hold; `apply` writes them, so the person's prompt is the gate. Only the documented options
    pass, read from the raw tokens, and the verb is refused while the Frappe switch is off."""
    def refuse(why):
        return _decision("deny", f"PACKAGE_GUARD_CLI_REFUSED: {why}. Package Guard accepts only its own CLI, "
                                 f"exactly as: {store.cli_command(root, 'bench-config', '<apply|check>').rstrip()}")

    if tail is None:
        return refuse("the subcommand must come directly after cli.py")
    tail = list(tail)
    if any(_UNSAFE_PATH_TOKEN.search(token) for token in tail):
        return refuse("a path or version may not carry shell syntax")
    if not pg_parser.FRAPPE_ENABLED:
        return _decision("deny", "PACKAGE_GUARD_UNSUPPORTED: Frappe support is not enabled in this release "
                                 "of Package Guard yet.")
    if not tail or tail[0] not in ("apply", "check"):
        return refuse("`bench-config` takes apply or check")
    verb, rest, i, toolchain, new_apps = tail[0], tail[1:], 0, [], []
    while i < len(rest):
        if rest[i] == "--bench" and i + 1 < len(rest) and not rest[i + 1].startswith("-"):
            i += 2
        elif verb == "apply" and rest[i] == "--toolchain" and i + 1 < len(rest) and "==" in rest[i + 1]:
            toolchain.append(rest[i + 1])
            i += 2
        elif verb == "apply" and rest[i] == "--no-symlinks":
            i += 1
        elif (verb == "apply" and rest[i] == "--new-app" and i + 1 < len(rest)
              and bench_config.NEW_APP_NAME.fullmatch(rest[i + 1])):
            new_apps.append(rest[i + 1])
            i += 2
        else:
            return refuse(f"{rest[i]!r} is not an option of `bench-config {verb}`")
    if verb == "check":
        return _decision("allow", "Package Guard: checking the bench's installer files.")
    chosen = (" The toolchain pins you chose: " + ", ".join(toolchain) + ".") if toolchain else ""
    if new_apps:
        chosen += (" It also lets uv build, from source, the app(s) `bench new-app` is about to create: "
                   + ", ".join(new_apps) + ". Allow this only if that is the name of a new app of yours and "
                   "not the name of a package from an index.")
    return _decision("ask", (
        "Package Guard: write this bench's installer files: env/pip.conf, uv.toml, the constraint files "
        "under the guard's state directory and a .yarnrc in each yarn directory. They pin what bench's "
        "installs may fetch to the approved baselines of its upstream apps (a package outside them can "
        "still install; the guard checks the disk afterwards). It also adds the .yarnrc files to each app "
        "repository's .git/info/exclude and, where the bench is a git repository, two lines to its "
        ".gitattributes." + chosen +
        " A file that is there already and was not written by the guard is never overwritten."))


def _handle_cli(call, root, transcript_path=None) -> dict:
    subcommand, review_ids = call
    if subcommand in pg_mode.FRIENDLY_VERBS:
        # Spellings of `mode`: read the raw tokens as the `mode` arguments the CLI will
        # see, so the short names are allowed and refused exactly where the long ones are.
        return _mode_cli_decision(
            None if review_ids is None else pg_mode.friendly_to_mode(subcommand, review_ids), root)
    if subcommand == "mode":
        return _mode_cli_decision(review_ids, root)
    if subcommand == "env":
        return _env_cli_decision(review_ids, root)
    if subcommand == "bench-config":
        return _bench_config_cli_decision(review_ids, root)
    if subcommand in ("baseline", "git-owners"):
        return _baseline_cli_decision(subcommand, review_ids, root)
    if subcommand == "show":
        return _decision("allow", "Package Guard: read-only review display.")
    if subcommand in ("decline", "undecline", "revoke"):
        # Every verb that changes what may install is a human act: decline is
        # permanent and stamps `declined_by: human` (ungated, it would let an
        # agent blacklist canonical packages on its own), and revoke withdraws
        # an approval a human gave.
        if not review_ids:
            return _decision("deny", f"PACKAGE_GUARD_CLI_REFUSED: '{subcommand}' requires at least one review id.")
        reports, problems = _load_for_cli(root, review_ids)
        for report in reports:
            label = f"{report['review_id']} ({_label(report['resolved_identity'])})"
            if subcommand == "undecline" and not (
                store.is_review_declined(root, report["review_id"])
                or store.is_declined(root, report["resolved_identity"])
            ):
                problems.append(f"{label} is not declined")
            if subcommand == "revoke" and not store.is_listed(root, report["resolved_identity"]):
                problems.append(f"{label} is not vetted")
        if problems:
            return _decision(
                "deny",
                f"PACKAGE_GUARD_CLI_REFUSED: cannot {subcommand} — " + " | ".join(problems)
                + ". Remove the offending id(s) and re-run with the rest.",
            )
        render = {"decline": _render_decline, "undecline": _render_undecline,
                  "revoke": _render_revoke}[subcommand]
        return _decision("ask", render(reports))
    if subcommand == "reconcile":
        # `reconcile` only OPENS reviews for packages already on disk: it can
        # write review_required reports and can never write to vetted.json, so
        # the ask-gate it feeds is still the only approval. It runs here rather
        # than in a hook because it makes network calls, and the
        # reconciliation hooks stay free of any network deadline.
        return _decision("allow", "Package Guard: opening reviews for unreviewed packages on disk.")
    if subcommand == "audit":
        # A read-only network verb, like `reconcile`:
        # it re-asks OSV about versions a human already approved and writes
        # only the audit cache. It approves nothing, declines nothing and
        # revokes nothing -- a MAL hit prints the revoke command for a human
        # to run, and that command still shows its own prompt. Nothing here
        # needs approval, so `_GUARD_CLI_HINT` does not name it.
        return _decision("allow", "Package Guard: re-checking the approved set against OSV.")
    if subcommand != "approve":
        return _decision("deny", f"PACKAGE_GUARD_CLI_REFUSED: unknown subcommand {subcommand!r}.")
    if not review_ids:
        return _decision("deny", "PACKAGE_GUARD_CLI_REFUSED: 'approve' requires at least one review id.")
    oversized = _oversized_approve(root, review_ids)
    if oversized:
        return oversized
    loaded, problems = _load_for_cli(root, review_ids)
    reports = []
    for report in loaded:
        rid = report["review_id"]
        if report["verdict"] == "hard_deny":
            findings = "; ".join(report.get("hard_findings") or []) or "deterministic hard denial"
            problems.append(f"{rid} ({_label(report['resolved_identity'])}) is hard-denied: {findings}")
        elif store.is_review_declined(root, rid) or store.is_declined(root, report["resolved_identity"]):
            problems.append(
                f"{rid} ({_label(report['resolved_identity'])}) was declined by the user; never retry it"
            )
        else:
            reports.append(report)
    if problems:
        return _decision(
            "deny",
            "PACKAGE_GUARD_CLI_REFUSED: cannot approve — nothing was vetted. "
            + " | ".join(problems)
            + ". Remove the offending id(s) and re-run approve with the rest.",
        )
    # The vetter's report exists only in the conversation, so the transcript is
    # the one copy this hook can read. No block for an id means the human would
    # be shown a prompt with no research behind it. The verdict itself is not
    # enforced: a DO_NOT_RECOMMEND still reaches the prompt, marked -- but only
    # on a prompt of its own (`_flagged_in_batch`), and a NEEDS_HUMAN_REVIEW
    # only on a prompt without recommended packages (`_mixed_in_batch`).
    # A report whose own evidence put it in the established tier needs no
    # vetter: the facts the vetter would have fetched are in the report, and
    # the prompt renders them.
    verdicts = transcript.vetter_verdicts(transcript_path, reports)
    missing = [
        r["review_id"] for r in reports
        if r["review_id"] not in verdicts and not vetting.is_established(r)
    ]
    if missing:
        return _decision(
            "deny",
            "PACKAGE_GUARD_CLI_REFUSED: cannot approve — no package-vetter verdict in this session for "
            + " ".join(missing)
            + ". Wait for the vetter's notification. If its report arrived without a verdict "
            "for ids that vetter was launched with, load the SendMessage tool first (it is "
            "deferred: ToolSearch with query `select:SendMessage`), then ask the same vetter "
            "(SendMessage to its agent id) to resend its full report with the machine blocks; "
            "launch a new vetter only if that fails. A review id never given to a vetter needs a new "
            f"{store.vetter_agent()} launch with that id; do not send it to an existing vetter. "
            f"Only a launch with subagent_type {store.vetter_agent()} is counted. "
            "Approve only after a verdict has arrived.",
        )
    flagged = _flagged_in_batch(root, reports, verdicts) or _mixed_in_batch(root, reports, verdicts)
    if flagged:
        return flagged
    # Render what is true now, not what was true at review time.
    refreshed = _refresh_reports(reports)
    abandoned = [rid for rid, found in refreshed.items() if found is None]
    if abandoned:
        return _decision(
            "deny",
            "PACKAGE_GUARD_REVIEW_BUDGET: the approve-time evidence refresh did not finish for "
            + " ".join(abandoned) + ". Nothing was approved; re-run the same approve command.",
        )
    failures, malware, lapsed, unchecked = [], [], [], []
    for report in reports:
        found = refreshed[report["review_id"]]
        label = f"{report['review_id']} ({_label(report['resolved_identity'])})"
        for finding in found["hard_findings"]:
            (failures if finding.startswith("mandatory provider failure") else malware).append(
                f"{label}: {finding}")
        # The tier must hold NOW as well as at review time. A
        # package that has since lost it (a deprecation, a new advisory, a
        # download endpoint outage) goes back through the vetter.
        if report["review_id"] not in verdicts and not found["hard_findings"]:
            fresh = {"optional_checks": {"reputation": found.get("reputation")}}
            if not vetting.is_established(fresh):
                unmet = ((found.get("reputation") or {}).get("unmet") or ["reputation not checked"])
                lapsed.append(f"{label}: {'; '.join(unmet)}")
                unchecked.append(vetting.only_unavailable(unmet))
    if lapsed and not malware and not failures and all(unchecked):
        # No criterion failed: a check could not be made. The cause is whatever
        # the provider call ended in (a limit on requests, an outage, an answer
        # that could not be read, a certificate), and each item names it after
        # "unavailable", so the words here claim none of them. Still a refusal, since
        # nothing is approved on a check that was not made; but the same command
        # a minute later is the cheap way through when the cause passes, and
        # the vetter is for the second refusal.
        return _decision(
            "deny",
            "PACKAGE_GUARD_CLI_REFUSED: cannot approve yet — the guard could not make its checks at "
            "approve time for " + " | ".join(lapsed)
            + ". No check failed, and nothing was approved. The cause follows each \"unavailable\". "
            "A registry that limits requests or did not answer usually answers a minute later: wait "
            "a minute, then run the same approve command again. "
            f"If it is refused for this reason a second time, launch the {store.vetter_agent()} with "
            "these review ids and approve after its report has arrived.",
        )
    if lapsed and not malware and not failures:
        return _decision(
            "deny",
            "PACKAGE_GUARD_CLI_REFUSED: cannot approve — the established reputation did not hold at approve time for "
            + " | ".join(lapsed)
            + f". Nothing was approved; launch the {store.vetter_agent()} with these review ids and approve "
            "after its report has arrived.",
        )
    if malware:
        return _decision(
            "deny",
            "PACKAGE_GUARD_DENIED\n" + "\n".join(malware)
            + "\nThe evidence changed since the review was opened; this cannot be approved. "
            "Tell the user and propose an alternative.",
        )
    if failures:
        return _decision(
            "deny",
            "PACKAGE_GUARD_ERROR: the approve-time evidence refresh failed — " + " | ".join(failures)
            + ". Nothing was approved; re-run the same approve command.",
        )
    views = [_refreshed_view(report, refreshed[report["review_id"]]) for report in reports]
    # Again on the live view: a lookalike the registry shows only now.
    flagged = _flagged_in_batch(root, views, verdicts) or _mixed_in_batch(root, views, verdicts)
    if flagged:
        return flagged
    return _prompt_too_tall(root, views, verdicts) or _decision("ask", _render_approval(views, verdicts))


# ---------------------------------------------------------------------------
# Package command evaluation
# ---------------------------------------------------------------------------

def _fresh_recheck(root, identity: dict, state: dict) -> dict | None:
    """A denial when an approved fresh version fails its OSV re-check.

    None means install as approved: the version is a week old or more, the
    approval predates the evidence fields, or OSV is clean. The approved
    lookup itself stays local; only fresh versions cost a call.
    """
    rid = store.vetted_review_id(root, identity)
    if rid is None:
        return None
    if not (store.reports_dir(root) / f"{rid}.json").exists():
        return None  # no report (a fresh clone: reports/ is not committed)
    try:
        report = store.load_report(root, rid)
    except store.StoreError as exc:
        # A report that exists but cannot be read must not switch the
        # fresh-version re-check off.
        return _decision(
            "deny",
            f"PACKAGE_GUARD_ERROR: the approval report for {_label(identity)} is unreadable "
            f"({exc}); its fresh-version re-check cannot run. Tell the user; do not repair "
            ".claude/package-guard/ yourself.")
    if not vetting.is_fresh_version(report):
        return None
    label = _label(identity)
    if state["done"] >= _RECHECK_MAX:
        return _decision(
            "deny",
            f"PACKAGE_GUARD_REVIEW_BUDGET: {label} is approved but under "
            f"{vetting.FRESH_VERSION_DAYS} days old and this run already re-checked "
            f"{_RECHECK_MAX} such versions. Nothing was installed. Install the fresh versions in "
            "a separate command so each is re-checked against OSV.",
        )
    state["done"] += 1
    try:
        malware = vetting.recheck_malware(identity)
    except vetting.ProviderError as exc:
        return _decision(
            "deny",
            f"PACKAGE_GUARD_ERROR: {label} is approved but under {vetting.FRESH_VERSION_DAYS} days "
            f"old, and its OSV re-check failed ({exc}). Nothing was installed; re-run the command.",
        )
    if malware:
        return _decision(
            "deny",
            f"PACKAGE_GUARD_DENIED\npackage: {label} (review {rid})\n"
            f"OSV now lists malware for this exact version: {', '.join(malware)}. It was approved "
            "before that record existed. Nothing was installed. Tell the user; do not retry this "
            f"version. Withdraw the approval with: {store.cli_command(root, 'revoke', rid)}",
        )
    return None


# ---------------------------------------------------------------------------
# pnpm, Bun and Yarn: one manager per project (design section 4)
#
# A lock the invoked manager does not own is a lock it may silently migrate
# (Bun reads yarn.lock, package-lock.json and pnpm-lock.yaml; Berry migrates a
# Classic lock), and a reviewer reading the wrong lock approves the wrong tree.
# Every rule here applies to pnpm, Bun and Yarn invocations only: npm and npx
# behave exactly as they always have, whatever else sits in the directory.
# ---------------------------------------------------------------------------

_LOCK_FAMILIES = {
    "npm": ("package-lock.json", "npm-shrinkwrap.json"),
    "pnpm": ("pnpm-lock.yaml",),
    "bun": ("bun.lock", "bun.lockb"),
    "yarn": ("yarn.lock",),
}
_NO_LOCK_REMEDY = {
    "pnpm": "Create the lock without installing anything, with scripts off, as its own "
            "command: `pnpm install --lockfile-only --ignore-scripts`.",
    "bun": "Create the lock without installing anything, with scripts off, as its own "
           "command: `bun install --lockfile-only --ignore-scripts`.",
    "yarn": "Create the lock without linking or building anything, as its own "
            "command: `yarn install --mode=update-lockfile`.",
}
_NO_LOCK_REMEDY_CLASSIC = (
    "Yarn Classic cannot create a lock without installing, and an install resolves a tree "
    "nobody reviewed. Add each dependency by name and exact version, after it is reviewed and "
    "approved, inside the app's own folder: `yarn add <name>@<exact version> --ignore-scripts` "
    "(it writes package.json and yarn.lock). Remove a dependency's line from package.json "
    "first if you wrote it there; or ask the user to run `yarn install --ignore-scripts` "
    "themselves, outside this session.")
_PM_VERSION = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?$")
_YARN_PIN = re.compile(r"^4\.(\d+)\.\d+$")
_YARN_CLASSIC_PIN = re.compile(r"^1\.\d+\.\d+$")
_PM_FIELD = re.compile(r"^(?P<name>[A-Za-z][A-Za-z0-9._-]*)@(?P<version>[^+\s]+)"
                       r"(?:\+(?P<hash>(?:sha1|sha224|sha256|sha384|sha512)\.[0-9A-Fa-f]+))?$")


def _lock_files(directory) -> dict:
    """family -> the lock files of that family present in `directory`."""
    return {family: [n for n in names if (Path(directory) / n).exists()]
            for family, names in _LOCK_FAMILIES.items()
            if any((Path(directory) / n).exists() for n in names)}


def _declares_dependencies(directory, kind=None) -> bool:
    try:
        return pg_manifest.pm_declares_dependencies(directory, kind)
    except pg_manifest.ManifestError:
        return True


def _declared_package_managers(directory) -> list:
    """[(where, name, version or None)] from package.json's `packageManager` and
    `devEngines.packageManager`. Raises ValueError for any shape not understood."""
    path = Path(directory) / "package.json"
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(f"package.json cannot be read ({exc})") from None
    if not isinstance(data, dict):
        raise ValueError("package.json is not a JSON object")
    found = []
    field = data.get("packageManager")
    if field is not None:
        match = _PM_FIELD.match(field) if isinstance(field, str) else None
        if match is None:
            raise ValueError(f"packageManager {field!r} is not name@exact-version")
        found.append(("packageManager", match.group("name"), match.group("version")))
    dev = data.get("devEngines")
    if dev is not None:
        if not isinstance(dev, dict):
            raise ValueError("devEngines is not an object")
        entries = dev.get("packageManager")
        if isinstance(entries, dict):
            entries = [entries]
        if entries is not None:
            if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
                raise ValueError("devEngines.packageManager is not an object or a list of objects")
            for entry in entries:
                name, version = entry.get("name"), entry.get("version")
                if not isinstance(name, str) or not name or not (
                        version is None or isinstance(version, str)):
                    raise ValueError("devEngines.packageManager needs a text name and version")
                found.append(("devEngines.packageManager", name, version))
    return found


def _manager_pin(directory, kind, pin_required=True):
    """(problem or None, (npm package, exact version) or None): what package.json
    says about the manager being run (Q15, D7). pnpm and Yarn are downloaded and
    switched to the pinned release, so that release is an acquisition and goes
    through review as an npm package; Bun does not act on the field."""
    try:
        declared = _declared_package_managers(directory)
    except ValueError as exc:
        return f"{exc}; a package manager pin that cannot be read cannot be reviewed", None
    classic = False
    if kind == "yarn":
        flavour = pm_config.yarn_flavour(directory)
        if flavour.conflict:
            return f"{flavour.conflict}", None
        classic = flavour.kind == pm_config.CLASSIC
    pins = set()
    for where, name, version in declared:
        if name != kind:
            return (f"{where} names {name}@{version or '*'} but this command runs {kind}; "
                    "another manager would be fetched or the project is mixed. One manager "
                    "per project."), None
        if kind == "bun":
            continue  # informational
        if version is None or not _PM_VERSION.match(version):
            return (f"{where} {kind}@{version or '(no version)'} is not an exact version; "
                    "a range, tag or URL names no release Package Guard can review"), None
        if kind == "yarn" and classic:
            if _YARN_CLASSIC_PIN.match(version) is None:
                return (f"{where} yarn@{version}: this project is Yarn Classic (1.x); the pin "
                        "must be an exact 1.X.Y"), None
            pins.add(("yarn", version))  # Corepack downloads npm's `yarn` package
        elif kind == "yarn":
            match = _YARN_PIN.match(version)
            if match is None or int(match.group(1)) < 14:
                return (f"{where} yarn@{version}: only Yarn Berry 4.14 or newer, or Yarn Classic "
                        "1.x, is supported (Berry 2.x, 3.x and older 4.x run dependency scripts "
                        "by default)"), None
            pins.add(("@yarnpkg/cli-dist", version))
        else:
            pins.add(("pnpm", version))
    if len(pins) > 1:
        return ("packageManager and devEngines.packageManager name different versions: "
                + ", ".join(sorted(v for _n, v in pins))), None
    if kind == "yarn" and not pins and pin_required and not classic:
        return ("package.json must pin Yarn with packageManager: \"yarn@4.X.Y\" (X >= 14) for "
                "Yarn Berry, or have a v1 yarn.lock (Yarn Classic); without evidence of which, "
                "Corepack or a Yarn on PATH decides which release runs"), None
    return None, (next(iter(pins)) if pins else None)


def _npm_project_problem(directory):
    """A denial when npm would install into a project another manager owns: its lock or
    its package.json pin names pnpm, Bun or Yarn. npm would write package-lock.json
    beside that lock and install a tree resolved from the manifest, which nobody reviewed.
    The reverse (pnpm, Bun or Yarn beside package-lock.json) is `_pm_project_problem`."""
    locks = _lock_files(directory)
    if "npm" in locks:
        # package-lock.json is already here: npm installs exactly what it lists, which is
        # what the gate reads and reviews, and writes no second lock. Another manager's
        # lock or pin beside it changes nothing npm does.
        return None
    present = locks
    owner = None
    if present:
        kind, files = next(iter(sorted(present.items())))
        owner = f"{kind} ({files[0]})"
    else:
        try:
            declared = _declared_package_managers(directory)
        except ValueError:
            return None  # an unreadable package.json is the manifest gate's PACKAGE_GUARD_ERROR
        for where, name, version in declared:
            if name != "npm":
                owner = f"{name} ({where} {name}@{version or '*'})"
                break
    if owner is None:
        return None
    return _decision(
        "deny",
        f"PACKAGE_GUARD_UNSUPPORTED: {directory} belongs to {owner}. npm would write "
        "package-lock.json beside it and install a tree nobody reviewed. One manager per "
        "project: use the project's own manager, or ask the user to convert the project "
        "outside this session.")


def _pm_project_problem(scope, directory):
    """(denial or None, pin or None, note or None) for one pnpm, Bun or Yarn target.

    Runs before any review is opened: a command refused for its shape must not
    cost the human an approval prompt. Reads the lock completely, so a Classic,
    malformed or unreadable one denies here and never reads as an empty tree."""
    kind = scope.kind
    classic = False
    if kind == "yarn":
        flavour = pm_config.yarn_flavour(directory)
        if flavour.conflict:
            return _decision(
                "deny", f"PACKAGE_GUARD_UNSUPPORTED: {flavour.conflict}. One Yarn per project: "
                "Package Guard will not guess which one runs. Tell the user."), None, None
        classic = flavour.kind == pm_config.CLASSIC
    present = _lock_files(directory)
    if len(present) > 1:
        names = ", ".join(sorted(n for files in present.values() for n in files))
        return _decision(
            "deny",
            f"PACKAGE_GUARD_UNSUPPORTED: one manager per project: {directory} has {names}. "
            "Which lock is authoritative is the manager's choice, and a reviewer who reads "
            "the wrong one approves the wrong tree. Tell the user; do not delete a lock "
            "yourself."), None, None
    try:
        lockless = not present and pg_manifest.no_lock_needed(directory)
    except pg_manifest.ManifestError as exc:
        return _decision(
            "deny",
            f"PACKAGE_GUARD_ERROR: package.json in {directory} could not be read ({exc}). "
            "Nothing was installed."), None, None
    if lockless:
        # B2: a project that declares nothing and has no lock has an empty tree, and no
        # lock can exist for it, so a first `add` must not wait on one.
        problem, pin = _manager_pin(directory, kind)
        if problem:
            return _decision("deny", f"PACKAGE_GUARD_UNSUPPORTED: {problem}."), None, None
        return None, pin, None
    if kind not in present:
        if present:
            other = next(iter(present.values()))[0]
            return _decision(
                "deny",
                f"PACKAGE_GUARD_UNSUPPORTED: {kind} has no lock in {directory} but {other} is "
                f"there. {kind} may migrate it into a new lock and resolve versions nobody "
                "reviewed. Use the manager the project's lock belongs to, or ask the user to "
                "convert the project outside this session."), None, None
        return _decision(
            "deny",
            f"PACKAGE_GUARD_UNSUPPORTED: {directory} has no {pg_manifest.PM_LOCKFILES[kind]}, so "
            f"the tree this {kind} install would put on disk is not known and cannot be checked. "
            + (_NO_LOCK_REMEDY_CLASSIC if classic else _NO_LOCK_REMEDY[kind])), None, None
    note = None
    if kind == "bun":
        if "bun.lock" not in present["bun"]:
            return _decision(
                "deny",
                "PACKAGE_GUARD_UNSUPPORTED: this project has only bun.lockb, Bun's binary lock, "
                "which Package Guard cannot read. Stop and ask the user to migrate it outside "
                "this session (`bun install --save-text-lockfile --frozen-lockfile "
                "--lockfile-only`, then delete bun.lockb), then re-run the command."), None, None
        if "bun.lockb" in present["bun"]:
            note = "bun.lockb is present beside bun.lock and is ignored"
    try:
        pg_manifest.pm_locked_tree(directory, kind)  # parse and validate it all, now
    except pg_manifest.ManifestError as exc:
        return _decision(
            "deny",
            f"PACKAGE_GUARD_ERROR: the lock for {kind} in {directory} could not be read ({exc}). "
            "Nothing was installed; do not edit the lock yourself, tell the user."), None, None
    problem, pin = _manager_pin(directory, kind)
    if problem:
        return _decision("deny", f"PACKAGE_GUARD_UNSUPPORTED: {problem}."), None, None
    if classic:
        # A Classic lock need not be closed (HRMS's root one is not): a spec the install would
        # reach and the lock has no entry for is resolved by Yarn itself, from the registry, as
        # whatever is newest in range. Nobody reviewed that.
        try:
            unlocked = pg_manifest.classic_unlocked_specs(directory)
        except pg_manifest.ManifestError as exc:
            return _decision(
                "deny",
                f"PACKAGE_GUARD_ERROR: the lock for yarn in {directory} could not be read ({exc}). "
                "Nothing was installed; do not edit the lock yourself, tell the user."), None, None
        if unlocked:
            shown = "; ".join(f"{spec} (needed by {parent})" for parent, spec in unlocked[:5])
            more = f" and {len(unlocked) - 5} more" if len(unlocked) > 5 else ""
            return _decision(
                "deny",
                f"PACKAGE_GUARD_UNSUPPORTED: yarn.lock in {directory} has no entry for "
                f"{len(unlocked)} dependency specs this install would reach: {shown}{more}. Yarn "
                "would resolve them itself, to versions nobody reviewed. The lock is stale; do "
                "not edit it yourself, tell the user."), None, None
    if kind == "pnpm":
        problem = _pnpm_env_lock_problem(directory, pin)
        if problem:
            return _decision("deny", f"PACKAGE_GUARD_UNSUPPORTED: {problem}."), None, None
    return None, pin, note


def _pnpm_env_lock_problem(directory, pin, strict=True) -> str | None:
    """pnpm's lock may open with an environment document naming the packages pnpm itself
    fetches before it resolves anything: `packageManagerDependencies` (the pnpm release) and
    `configDependencies` (config packages that run code). Neither is a dependency of the
    project, so no manifest reader lists them and no review saw them (A10): the pnpm
    release, when it is listed at all, must be exactly the reviewed pin, and config dependencies are refused (P3)."""
    path = pg_manifest.pm_lock_path(directory, "pnpm")
    try:
        found = pnpm_lock.env_dependency_sections(path)
    except lock_errors.LockReadError as exc:
        # An install and a `remove` read the whole lock anyway; a run or a read-only verb does
        # not need it, so a lock this reader does not understand is not a reason to refuse it.
        return f"pnpm-lock.yaml cannot be read ({exc})" if strict else None
    config = found.get("configDependencies") or []
    if config:
        names = ", ".join(f"{name}@{version}" for name, version in config[:5])
        return ("pnpm-lock.yaml lists configDependencies, which pnpm downloads and runs before "
                f"resolving anything and no review covers: {names}")
    manager = found.get("packageManagerDependencies") or []
    wanted = [("pnpm", pin[1])] if pin else []
    if manager and sorted(manager) != sorted(wanted):
        listed = ", ".join(f"{name}@{version}" for name, version in manager[:5])
        expected = f"{wanted[0][0]}@{wanted[0][1]}" if wanted else "nothing (package.json pins no pnpm)"
        return ("pnpm-lock.yaml's packageManagerDependencies "
                f"({listed}) is not the reviewed packageManager pin; it must be {expected}")
    return None


def _locked_tree(scope, directory):
    """(ecosystem, [(name, version)], lockfile path) for a gated manifest, or None.

    pnpm, Bun and Yarn read their own lock and nothing else; a lock that is
    missing or unreadable raises ManifestError, never an empty tree."""
    if scope.kind == "npm":
        return "npm", pg_manifest.npm_locked_tree(directory), Path(directory) / "package-lock.json"
    if scope.kind == "uv-project":
        return "pypi", pg_manifest.uv_locked_tree(directory), Path(directory) / "uv.lock"
    if scope.kind in pg_parser.PM_KINDS:
        return (pg_parser.scope_ecosystem(scope.kind),
                pg_manifest.pm_locked_tree(directory, scope.kind),
                pg_manifest.pm_lock_path(directory, scope.kind))
    return None  # a requirements file is already flattened: every line is direct


def _check_transitives(targets, root) -> tuple:
    """(denial or None, notes) for the trees the command installs.

    `targets` pairs each gated scope with a directory it is read from
    (`_scope_directories`). Runs only on the allow path: direct dependencies
    are all vetted, so what lands now is the tree. Vetted and declined
    identities are skipped (they were judged individually); a MAL record on
    anything else denies; other advisories become notes on the allow. Cached
    per lockfile digest.
    """
    import hashlib
    notes = []
    calls = 0
    locks = {}  # one check per lock: two segments on one project are two scopes on one lock
    for scope, directory in targets:
        try:
            tree = _locked_tree(scope, directory)
            # The root's old version of a package this segment names at a new one, when
            # nothing else in the lock needs it: the install removes it. It is
            # still queried, so the cached result stays whole for this lock; only its
            # findings are not held against this command, and only when every segment on
            # the lock replaces it.
            spared = ({f"{name}@{version}" for name, version
                       in pg_manifest.npm_root_only(directory, scope.replaces)}
                      if scope.kind == "npm" and scope.replaces else set())
        except (pg_manifest.ManifestError, lock_errors.LockReadError) as exc:
            return _decision("deny", f"PACKAGE_GUARD_ERROR: the lock for {scope.kind} could not be "
                                     f"read ({exc}). Nothing was installed."), notes
        if tree is None:
            continue
        key = os.path.realpath(tree[2])
        if key in locks:
            locks[key][3] &= spared
        else:
            locks[key] = [scope, directory, tree, spared]
    for scope, directory, tree, spared in locks.values():
        ecosystem, pairs, lock = tree
        if not pairs:
            if scope.kind in pg_parser.PM_KINDS and _declares_dependencies(directory, scope.kind):
                # The manifest declares dependencies and its lock lists none:
                # the install would resolve a tree nobody reviewed.
                return _decision(
                    "deny",
                    f"PACKAGE_GUARD_ERROR: {lock.name} lists no packages although package.json "
                    f"declares dependencies. Nothing was installed; the lock is stale or empty."), notes
            continue
        registry = "https://registry.npmjs.org" if ecosystem == "npm" else "https://pypi.org"
        candidates = [
            (name, version) for name, version in pairs
            if not store.is_vetted(root, {"ecosystem": ecosystem, "name": name,
                                          "version": version, "registry": registry})
        ]
        if not candidates:
            continue
        try:
            digest = hashlib.sha256(lock.read_bytes()).hexdigest()
        except OSError:
            digest = None
        cached = store.load_transitive_check(root, digest) if digest else None
        if cached and (time.time() - cached.get("checked_at_epoch", 0)) < _TRANSITIVE_CACHE_SECONDS:
            result = cached
        else:
            chunks = [candidates[i:i + vetting.OSV_BATCH_SIZE]
                      for i in range(0, len(candidates), vetting.OSV_BATCH_SIZE)]
            if calls + len(chunks) > _TRANSITIVE_BATCH_CALLS:
                return _decision(
                    "deny",
                    f"PACKAGE_GUARD_REVIEW_BUDGET: {lock.name} lists {len(candidates)} unvetted "
                    f"packages, more than the {_TRANSITIVE_BATCH_CALLS * vetting.OSV_BATCH_SIZE} one "
                    "run can check against OSV. Nothing was installed.",
                ), notes
            advisories = {}
            try:
                for chunk in chunks:
                    calls += 1
                    for pair, ids in vetting.query_osv_batch(ecosystem, chunk).items():
                        if ids:
                            advisories[f"{pair[0]}@{pair[1]}"] = ids
            except vetting.ProviderError as exc:
                return _decision(
                    "deny",
                    f"PACKAGE_GUARD_ERROR: the OSV check of {lock.name}'s {len(candidates)} "
                    f"transitive packages failed ({exc}). Nothing was installed; re-run the command.",
                ), notes
            result = {"checked_at": store.utcnow(), "checked_at_epoch": time.time(),
                      "packages": len(candidates), "advisories": advisories}
            if digest:
                store.record_transitive_check(root, digest, result)
        found = {pkg: ids for pkg, ids in (result.get("advisories") or {}).items()
                 if pkg not in spared}
        malware = {pkg: [i for i in ids if i.startswith("MAL-")] for pkg, ids in found.items()}
        malware = {pkg: ids for pkg, ids in malware.items() if ids}
        if malware:
            lines = [f"  {pkg}: {', '.join(ids)}" for pkg, ids in sorted(malware.items())]
            return _decision(
                "deny",
                f"PACKAGE_GUARD_DENIED\n{lock.name} would install a package with an OSV malware "
                "record:\n" + "\n".join(lines)
                + "\nNothing was installed. This is a transitive dependency: tell the user, and "
                "find which direct dependency pulls it in before changing anything.",
            ), notes
        others = {pkg: ids for pkg, ids in found.items()
                  if any(not i.startswith("MAL-") for i in ids)}
        note = (f"{lock.name}: {result.get('packages', len(candidates))} transitive packages checked "
                f"against OSV ({'cached' if result is cached else 'live'})")
        if others:
            note += "; advisories on " + ", ".join(
                f"{pkg} ({', '.join(ids)})" for pkg, ids in sorted(others.items())[:10])
            if len(others) > 10:
                note += f" and {len(others) - 10} more"
        notes.append(note)
    return None, notes


def _label_key(label: str):
    """`npm:@scope/x@1.0.0` -> ("npm", "@scope/x")."""
    ecosystem, _, rest = label.partition(":")
    name = rest[0] + rest[1:].rpartition("@")[0] if "@" in rest[1:] else rest
    return ecosystem, name


def _label_version(label: str) -> str:
    """`npm:@scope/x@1.0.0` -> "1.0.0"."""
    rest = label.partition(":")[2]
    return rest[1:].rpartition("@")[2] if "@" in rest[1:] else ""


def _audit_vetted(root, relevant=None, versions=None) -> tuple:
    """(denial or None, notes) for the approved set itself.

    Runs on the allow path, beside _check_transitives. The approved lookup
    stays local; this sits AFTER it and asks a different
    question: has anything a human already approved since become malware. A
    MAL record denies and names the revoke command; other advisories become a
    note on the allow. Cached per vetted.json digest, so the cost is one batch
    call a day, not one per install.
    """
    try:
        entries = store.load_vetted(root)["packages"]
    except store.StoreError as exc:
        return _decision(
            "deny",
            f"PACKAGE_GUARD_ERROR: the approved set could not be read for its OSV audit ({exc}). "
            "Nothing was installed.",
        ), []
    plan = vetting.audit_batches(entries)
    if not plan:
        return None, []
    checked = sum(len(chunk) for _ecosystem, chunk in plan)
    digest = store.vetted_digest(root)
    cached = store.load_transitive_check(root, digest) if digest else None
    if cached and (time.time() - cached.get("checked_at_epoch", 0)) < _AUDIT_CACHE_SECONDS:
        result = cached
    else:
        per_ecosystem = {}
        for ecosystem, _chunk in plan:
            per_ecosystem[ecosystem] = per_ecosystem.get(ecosystem, 0) + 1
        if max(per_ecosystem.values()) > _AUDIT_CALLS:
            return _decision(
                "deny",
                f"PACKAGE_GUARD_REVIEW_BUDGET: the approved set holds {checked} versions, more "
                f"than the {_AUDIT_CALLS * vetting.OSV_BATCH_SIZE} per ecosystem one run can "
                "re-check against OSV. Nothing was installed. Audit it in its own command: "
                f"{store.cli_command(root, 'audit', '')}".rstrip(),
            ), []
        try:
            advisories, _calls = vetting.audit_vetted(entries)
        except vetting.ProviderError as exc:
            return _decision(
                "deny",
                f"PACKAGE_GUARD_ERROR: the OSV audit of the {checked} approved versions failed "
                f"({exc}). Nothing was installed; re-run the command.",
            ), []
        result = {"checked_at": store.utcnow(), "checked_at_epoch": time.time(),
                  "packages": checked, "advisories": advisories}
        if digest:
            store.record_transitive_check(root, digest, result)
    found = result.get("advisories") or {}
    malware = {label: [i for i in ids if i.startswith("MAL-")] for label, ids in found.items()}
    malware = {label: ids for label, ids in malware.items() if ids}
    if malware:
        # The review id comes from the vetted entry itself, not from a rebuilt
        # identity: the entry carries the registry it was approved against and
        # guessing one would silently miss a private registry.
        by_label = {
            f"{e.get('ecosystem')}:{e.get('name')}@{e.get('version')}": e
            for e in entries if isinstance(e, dict)
        }
        lines, fixes = [], []
        for label, ids in sorted(malware.items()):
            entry = by_label.get(label) or {}
            identity = {k: entry.get(k) for k in
                        ("ecosystem", "name", "version", "registry")}
            rid = store.vetted_review_id(root, identity)
            lines.append(f"  {label} (review {rid or 'not recorded'}): {', '.join(ids)}")
            fixes.append(
                f"  {store.cli_command(root, 'revoke', rid)}" if rid else
                f"  no review id is recorded for {label} in vetted.json; ask the user to "
                "remove the approval"
            )
        return _decision(
            "deny",
            "PACKAGE_GUARD_DENIED\nOSV now lists malware for a version this project has already "
            "approved:\n" + "\n".join(lines)
            + "\nIt was approved before that record existed. Nothing was installed. Tell the user, "
            "and withdraw the approval with:\n" + "\n".join(fixes),
        ), []
    others = {label: ids for label, ids in found.items()
              if any(not i.startswith("MAL-") for i in ids)}
    count = result.get("packages", checked)
    note = (f"vetted set audited ({'cached' if result is cached else 'live'}): "
            f"{count} entr{'y' if count == 1 else 'ies'}")
    # Advisories on approved packages this command does not touch, relayed on
    # every allow, would teach the reader to skip the line that matters. They
    # become a count and a command; malware above still denies regardless.
    # `versions` maps a package this command installs to the versions it installs. An
    # approval of another version of the same package (the one an upgrade replaced) is not
    # what lands, so its advisories are counted with the rest, not listed.
    unrelated = {}
    if relevant is not None:
        installs = versions or {}
        unrelated = {label: ids for label, ids in others.items()
                     if _label_key(label) not in relevant
                     or (installs.get(_label_key(label))
                         and _label_version(label) not in installs[_label_key(label)])}
        others = {label: ids for label, ids in others.items() if label not in unrelated}
    if unrelated:
        note += (f"; {len(unrelated)} other approved package{'s' if len(unrelated) != 1 else ''} "
                 "this command does not install have known advisories (list them with "
                 f"{store.cli_command(root, 'audit', '')})".rstrip())
    if others:
        note += "; advisories on " + ", ".join(
            f"{label} ({', '.join(ids)})" for label, ids in sorted(others.items())[:10])
        if len(others) > 10:
            note += f" and {len(others) - 10} more"
    return None, [note]


def _deferred_note(deferred: int) -> str:
    return (
        f"{deferred} more package{' was' if deferred == 1 else 's were'} not reviewed in this run "
        f"(at most {_REVIEW_BATCH} new reviews per run, named or from a manifest, within a "
        f"{int(_REVIEW_BUDGET_SECONDS)}s budget). Nothing was installed. Reviews already opened are "
        "reused without network, so re-running the same install after approval reviews the rest."
    )


def _render_review_required(reports, root, deferred: int = 0) -> str:
    """One block per package, then the next action.

    The next action depends on the tier: an
    established id goes straight to the approve prompt, an unresolved id goes
    to the vetter first. Both paths are spelled out so the agent never has to
    infer one from the other.
    """
    # Claude Code prints a denial under the words "hook error", in red. The first line
    # tells the person reading it that nothing broke.
    blocks = ["PACKAGE_GUARD_REVIEW_REQUIRED: not an error. "
              + (f"{len(reports)} packages need" if len(reports) != 1 else "1 package needs")
              + " the user's approval before installing. Nothing was installed."]
    established, unresolved = [], []
    spent = [0]  # characters of advisory text so far (`_denial_advisories`)
    for report in reports:
        identity = report["resolved_identity"]
        tier = "established" if vetting.is_established(report) else "unresolved"
        (established if tier == "established" else unresolved).append(report)
        blocks += [
            f"review_id: {report['review_id']}",
            f"package: {_label(identity)}",
            "reason: Exact version is not vetted for this project.",
            *_cooldown_note(report),
            *_denial_advisories(report, spent),
            f"reputation: {tier}",
        ]
        if (report.get("request") or {}).get("operation") == "manager-pin":
            blocks.append(
                "note: this is the project's pinned package manager (package.json "
                "`packageManager`); it is downloaded and run before anything else. Approving "
                "it does not install it anywhere in the project.")
        if report.get("retry_command"):
            blocks.append(f"retry: {report['retry_command']}")
    if any(_advice(report) for report in reports):
        blocks.append(_ASK_USER)  # once, for every package above with advisory lines
    unresolved_ids = " ".join(r["review_id"] for r in unresolved)
    established_ids = " ".join(r["review_id"] for r in established)
    blocks += [
        "",
        "STOP. Do not run any other install, npx, pip, or uv package command. One exception: "
        "if the task needs packages this command did not name (a dev group, another package "
        "manager), run that install now, before any approve. It installs nothing and opens "
        "their reviews, so the user answers one prompt for all of them.",
    ]
    split = (f"At most {_APPROVE_BATCH_MAX} ids fit one approve, so run these one after another, "
             "each exactly as written and as a simple standalone command (no `cd`, no `&&`)")
    # With both kinds in one denial the user is asked once: the established ids wait for the
    # vetter and go into the same approve as its RECOMMEND ids. Only when all of them fit one
    # approve: over the cap the established ids keep their own approve, split as before.
    researched = sum(1 for r in unresolved if not _lookalike_of(r))
    together = (bool(established) and researched > 0
                and len(established) + researched <= _APPROVE_BATCH_MAX)
    if established:
        commands = _approve_commands(root, [r["review_id"] for r in established])
        intro = (
            f"ESTABLISHED ids [{established_ids}]: recommended. The hook's own "
            "checks hold (age, releases, weekly "
            "downloads, repository manifest, no near-name giant, no install script, no advisory, "
            "not fresh unless an attested release continues its publisher). No vetter is needed. "
            "State in one line per package whether "
            "it is the mainstream choice for its purpose and name a successor if you know one, then ")
        if together:
            blocks += [intro + "wait for the vetter below and approve these ids together with its "
                       "RECOMMEND ids, in ONE approve, so the user answers one prompt for all of "
                       "them. Do not approve them on their own first."]
        else:
            blocks += ([intro + "run ONE approve command with these ids, exactly as written and as a "
                        f"simple standalone command (no `cd`, no `&&`): {commands[0]}"]
                       if len(commands) == 1 else
                       [intro + f"approve them. {split}:", _command_lines(commands)])
    if unresolved:
        # The hook's own near-name signal is known now; the vetter's verdicts
        # are not. A lookalike id is kept out of the batch command, because
        # approve refuses it next to any other id.
        alone = [r["review_id"] for r in unresolved if _lookalike_of(r)]
        batch = [r["review_id"] for r in unresolved if not _lookalike_of(r)]
        blocks += [
            ("NEXT ACTION (mandatory)" if not established else "UNRESOLVED ids")
            + f": Agent tool -> subagent_type: {store.vetter_agent()}, ONCE, passing all "
            f"review ids [{unresolved_ids}], the intended purpose of each package, and the requirement.",
            # The vetter inherits the session's working directory, which is a
            # subdirectory as soon as the agent cd-s into the app. A relative reports
            # path would resolve under that subdirectory and the vetter would report
            # "report not found" on a package it never read: hand over the
            # absolute path rather than one the reader must rebuild.
            f"Tell it each report is at {store.reports_dir(root)}/<review-id>.json -- pass that "
            "absolute path; it must not rebuild it from its own working directory.",
        ]
        if batch:
            # The verdicts are not known yet, so the order is given, not the ids.
            blocks += [
                "THEN approve in this order, never both kinds in one approve, each exactly as "
                "written with the ids filled in and as a simple standalone command (no `cd`, no "
                f"`&&`), at most {_APPROVE_BATCH_MAX} ids per approve:",
                ("  1. the ESTABLISHED ids above and the RECOMMEND ids, together (the "
                 "ESTABLISHED ids alone when nothing is RECOMMEND): "
                 + store.cli_command(root, "approve", f"{established_ids} <RECOMMEND ids>")
                 if together else
                 "  1. the RECOMMEND ids, together: "
                 + store.cli_command(root, "approve", "<RECOMMEND ids>")),
                "  2. then the NEEDS_HUMAN_REVIEW ids, together: "
                + store.cli_command(root, "approve", "<NEEDS_HUMAN_REVIEW ids>"),
                "Before step 2, give the user ONE short chat line per NEEDS_HUMAN_REVIEW package: "
                "its red flags in plain words and the risk they carry first, then your suggestion "
                "(use the alternative the vetter named, or approve only if the user needs this "
                "exact package; never a plain 'approve it'), then "
                "run it without waiting for a reply: its prompt shows each reason in plain words "
                "and your suggestion, and the prompt is the question. A DO_NOT_RECOMMEND or "
                "TYPO_SQUAT id gets no approve command.",
            ]
        if alone:
            blocks.append(
                f"LOOKALIKE ids [{' '.join(alone)}]: the hook found each name one edit from a package "
                "with far more downloads, so none goes in an approve command above.")
        blocks.append(
            "Approve is refused for an unresolved id until the vetter's notification has arrived, "
            "and for recommended and NEEDS_HUMAN_REVIEW ids together. For DO_NOT_RECOMMEND, a "
            "TYPO_SQUAT red flag or a LOOKALIKE id, tell the user in one short message and offer "
            "the alternative the vetter named; run a separate approve for that id only if the user "
            "explicitly asks to approve it anyway. Approve refuses such an id together with any "
            "other id.")
    blocks.append("Retry the install only after approval, using the exact 'retry' versions above.")
    if deferred:
        blocks += ["", _deferred_note(deferred)]
    return "\n".join(blocks)


def _render_deferred_only(deferred: int) -> str:
    """Every review this run attempted was abandoned; nothing to approve yet."""
    return "\n".join([
        "PACKAGE_GUARD_REVIEW_BUDGET",
        _deferred_note(deferred),
        "Re-run the same install command now. If this repeats, the registry or OSV is slow: "
        "wait and retry rather than working around the guard.",
    ])


def _render_declined(reports, root) -> str:
    lines = ["PACKAGE_GUARD_DECLINED"]
    for report in reports:
        lines.append(f"package: {_label(report['resolved_identity'])} (review {report['review_id']})")
    ids = " ".join(r["review_id"] for r in reports)
    lines.append(
        "The user already declined this exact version. Never retry it. "
        "Propose an alternative package or ask the user how to proceed. Only the user can "
        f"reverse a decline, and only through the prompt shown by: {store.cli_command(root, 'undecline', ids)}"
    )
    return "\n".join(lines)


def _render_hard_deny(reports) -> str:
    lines = ["PACKAGE_GUARD_DENIED"]
    for report in reports:
        identity = report["resolved_identity"]
        lines.append(f"package: {identity['ecosystem']}:{identity['name']}@{identity['version']}")
        for finding in report.get("hard_findings") or []:
            lines.append(f"finding: {finding}")
    lines.append("This denial is deterministic and cannot be approved through Package Guard.")
    return "\n".join(lines)


def _advance_watermark(event: dict, root, environments=None) -> None:
    """Decide on everything already installed, before this command runs.

    After this, whatever the command puts on disk is attributable
    to *that* command rather than to the accumulated past, which is what makes
    the PostToolUse report readable. `environments` maps the command's
    directory to the Python environments it names (`_command_environments`).

    Fails SOFT, and that is structural rather than a judgement call: the
    PostToolUse scan re-derives the same set from the same filesystem
    afterwards, so a failed advance costs attribution quality and never
    detection. Failing closed here would deny every Bash command in the
    project -- including the removal commands and the guard's own CLI -- and
    the guard must never make its own fix unreachable.
    """
    try:
        return disk_guard.reconcile(
            root,
            project_root=root,
            detected_by="PreToolUse",
            session_id=event.get("session_id"),
            command=(event.get("tool_input") or {}).get("command") or None,
            session_started=transcript.session_started(event.get("transcript_path")),
            environments=environments,
            # A shared-cache entry seen between commands is a finding only when another
            # command of this project is in flight or a background one was started
            #; otherwise it is a notice.
            may_raise_shared=lambda: bool(
                store.live_inflight(root, exclude=event.get("tool_use_id"))
                or transcript.background_started(event.get("transcript_path"))),
        )
    except Exception as exc:  # noqa: BLE001 - see the docstring
        print(
            f"Package Guard: disk reconciliation could not advance "
            f"({exc.__class__.__name__}: {exc}); the PostToolUse scan still runs.",
            file=sys.stderr,
        )
        # No disk view. Every caller must read this as "unknown", never as
        # "nothing is installed".
        return None


def _command_environments(parsed, event: dict, root) -> dict | None:
    """{project directory: [environment, ...]} for the Python environments a
    command names (a literal UV_PROJECT_ENVIRONMENT, or VIRTUAL_ENV used by
    `uv --active` / `uv pip`), or None. Keyed by the uv project the command
    acts on (`_python_project`), which is the scope reconciliation reads."""
    if parsed is None or parsed.kind != "package" or not parsed.environments:
        return None
    return {str(_python_project(parsed, event.get("cwd") or root, root)): list(parsed.environments)}


def _inside_guard_dir(root, path) -> bool:
    """True when `path` resolves into the project's `.claude/`: through any
    symlink, in any letter case, or by any other spelling of the same
    directory.

    A case-insensitive volume (APFS, NTFS) opens `.CLAUDE` as `.claude`, and
    realpath keeps the case it was given, so the paths are compared
    case-folded. Then by device and inode along every ancestor of the target
    that exists, which no spelling can get past."""
    guard = os.path.realpath(Path(root) / ".claude")
    target = os.path.realpath(path)
    folded_guard = os.path.normcase(guard).casefold()
    folded = os.path.normcase(target).casefold()
    if folded == folded_guard or folded.startswith(folded_guard + os.sep):
        return True
    try:
        guard_stat = os.stat(guard)
    except OSError:
        return False
    for candidate in (Path(target), *Path(target).parents):
        try:
            if os.path.samestat(os.stat(candidate), guard_stat):
                return True
        except OSError:
            continue
    return False


def _record_environments(parsed, directory, root) -> str | None:
    """Remember the environments an allowed command installs into, under the
    project directory it acts on, so every later scan of that project reads
    them even when the next command does not name them.

    Returns the store's reason when it refuses the record (a string from
    `store.record_environments`): the command is then denied, because an
    environment no scan will read is an install nobody reconciles. Any other
    failure is soft: the project's own `.venv` is read regardless."""
    if not parsed.environments:
        return None
    try:
        result = store.record_environments(root, directory, list(parsed.environments))
    except Exception as exc:  # noqa: BLE001 - a lost record costs scan coverage, not the gate
        print(f"Package Guard: could not record the environment "
              f"({exc.__class__.__name__}: {exc}).", file=sys.stderr)
        return None
    return result if isinstance(result, str) and result else None


def _render_pin_approved(approved, heading: bool) -> str:
    """Name the approved version and the pinned command; no approve."""
    if not approved:
        return ""
    lines = ([store.MESSAGE_PIN_APPROVED + ": already approved for this project at the version "
              "this name resolves to. Nothing needs approving; run the install pinned, "
              "exactly as written:"] if heading
             else ["", "Already approved, no review needed; pin them in the retry:"])
    for report in approved:
        lines.append(f"- {_label(report['resolved_identity'])}  retry: {report['retry_command']}")
    return "\n".join(lines)


def _cooldown_note(report) -> list:
    """Say which release was passed over, and how to ask for it. When the
    reviewed release has serious advisories it is not the one to install, and
    the note says so."""
    cooldown = (report.get("evidence") or {}).get("cooldown")
    if not isinstance(cooldown, dict):
        return []
    identity = report["resolved_identity"]
    advice = (f"Install {cooldown['chosen']} unless the user needs {cooldown['latest']}; to review "
              f"{cooldown['latest']} instead, name that exact version.")
    if _advice(report):
        advice = (f"{cooldown['chosen']} has the serious known advisories below; what fixes them "
                  "is said after them.")
    return [
        f"note: {identity['name']} {cooldown['latest']} is the latest release but is "
        f"{cooldown['latest_age_days']} day(s) old with no provenance attestation, so this review "
        f"is for {cooldown['chosen']}, the newest release at least {cooldown['min_age_days']} days "
        f"old. {advice}",
    ]


# The serious advisories of a reviewed version and the release that fixes them.
# A summary is the advisory author's text: untrusted, so it is
# re-cleaned here (`vetting.plain_text`), cut short, and quoted in the denial.
# The prompt has `_PROMPT_LINES` lines for everything, so it shows the worst
# few and a count; the denial shows a few more, and `cli.py show` all of them.
_ADVISORY_PROMPT_LINES = 2
_ADVISORY_PROMPT_CHARS = 45
_ADVISORY_DENIAL_LINES = 5
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "unknown": 2, "MODERATE": 3, "LOW": 4}


def _advisory_groups(report) -> tuple:
    """(serious advisories, one per vulnerability, worst first; the number of
    other vulnerabilities). A record that names another of the same answer
    (`same_as`) is the same vulnerability and is shown once, as its GitHub
    record where there is one. ([], 0) for a report without `advisories`."""
    advisories = (report.get("evidence") or {}).get("advisories")
    if not isinstance(advisories, list):
        return [], 0
    valid = [a for a in advisories if isinstance(a, dict) and isinstance(a.get("id"), str)
             and vetting._ADVISORY_ID.fullmatch(a["id"])
             and a.get("severity") in _SEVERITY_ORDER]
    valid.sort(key=lambda a: (a.get("serious") is not True, _SEVERITY_ORDER[a["severity"]],
                              not a["id"].startswith("GHSA-"), a["id"]))
    seen, serious, others = set(), [], 0
    for advisory in valid:
        if advisory["id"] in seen:
            continue
        seen.add(advisory["id"])
        seen.update(i for i in advisory.get("same_as") or [] if isinstance(i, str))
        if advisory.get("serious") is True:
            serious.append(advisory)
        else:
            others += 1
    return serious, others


def _advisory_text(advisory, chars: int, quote: bool) -> str:
    severity = advisory["severity"] if advisory["severity"] != "unknown" else "UNRATED"
    text = f"{severity} {advisory['id']}"
    summary = vetting.plain_text(advisory.get("summary"), chars)
    if summary and quote:
        # The summary's own double quotes become single ones: never quotes inside quotes.
        summary = summary.replace('"', "'")
    if summary:
        text += f': "{summary}"' if quote else f": {summary}"
    fixed = advisory.get("fixed")
    if isinstance(fixed, str) and _VERSION_TEXT.fullmatch(fixed):
        return text + f", fixed in {fixed}"
    after = advisory.get("fixed_after")
    if isinstance(after, str) and _VERSION_TEXT.fullmatch(after):
        return text + f", fixed after {after}"
    return text + ", no fix listed"


def _advisory_lines(report, limit: int, chars: int, quote: bool = False) -> list:
    """The worst `limit` serious advisories, one line each, then one line for
    the rest; [] when the report names none."""
    serious, others = _advisory_groups(report)
    if not serious:
        return []
    lines = [_advisory_text(a, chars, quote) for a in serious[:limit]]
    more = len(serious) - limit
    if more > 0:
        lines.append(f"and {more} more serious advisor{'y' if more == 1 else 'ies'}"
                     + (f", and {_plural(others, 'other known vulnerability report')}" if others else ""))
    elif others:
        lines.append(f"{_plural(others, 'other known vulnerability report')} for this version")
    return lines


def _candidate_ok(candidate) -> bool:
    return isinstance(candidate, dict) and isinstance(candidate.get("version"), str) \
        and bool(_VERSION_TEXT.fullmatch(candidate["version"]))


_RANGE_TEXT = vetting.RANGE_TEXT


def _fix_range(report) -> tuple:
    """(range as the user reads it, where it came from, line number) or (None, None, None)."""
    found = (report.get("evidence") or {}).get("fix_range")
    if not isinstance(found, dict):
        return None, None, None
    spec, source, line = found.get("spec"), found.get("source"), found.get("line")
    if not isinstance(spec, str) or not _RANGE_TEXT.fullmatch(spec) or not _is_count(line) \
            or source not in ("package.json", "pyproject.toml", vetting.MAJOR_LINE, vetting.LATER_RELEASES):
        return None, None, None
    return " ".join(spec.split()), source, line


def _advice(report) -> dict | None:
    """The one reading of a report's fix evidence that every line is built from,
    or None when the report names no serious advisory.

    `{serious, others, range, source, line, fixed, stay, move, notice}`:
    `fixed` is the release inside the range with nothing open; `stay` and
    `move` are named only without it. A release or a range that does not read
    back as plain text is left out, so nothing below prints it."""
    serious, others = _advisory_groups(report)
    if not serious:
        return None
    evidence = report.get("evidence") or {}
    rng, source, line = _fix_range(report)
    fixed = evidence.get("fixed_release") if rng is not None else None
    fixed = fixed if _candidate_ok(fixed) else None
    choice = evidence.get("fix_choice") if rng is not None and fixed is None else None
    choice = choice if isinstance(choice, dict) else {}
    stay = choice.get("stay") if _candidate_ok(choice.get("stay")) else None
    move = choice.get("move") if _candidate_ok(choice.get("move")) else None
    notice = choice.get("notice") if (stay or move) and isinstance(choice.get("notice"), dict) else {}
    return {"serious": serious, "others": others, "range": rng, "source": source, "line": line,
            "fixed": fixed, "stay": stay, "move": move, "notice": notice}


def _counts(advice, candidate) -> tuple:
    """(cleared, left, own): the serious vulnerabilities of the reviewed version
    this release clears and still has, counted once per vulnerability as the
    advisory lines count them, and the serious ones only it has."""
    clears = {i for i in candidate.get("clears") or [] if isinstance(i, str)}
    cleared = sum(1 for a in advice["serious"]
                  if a["id"] in clears or any(i in clears for i in a.get("same_as") or []))
    own = candidate.get("own_advisories")
    own = sum(1 for group in own if isinstance(group, list)) if isinstance(own, list) else 0
    return cleared, len(advice["serious"]) - cleared, own


_CHECK_WHY = {"call cap": "the review's checks were used up", "deadline": "no time was left",
              "provider failed": "OSV did not answer", "not checked": "not asked"}


def _tags(candidate, long: bool = False) -> list:
    """What a named release carries besides its version: a major upgrade, not
    checked against OSV, new. The only place these are decided, so the
    prompt, the denial and the suggestion always say the same of one release."""
    tags = []
    if candidate.get("major_upgrade") is True:
        tags.append("a major upgrade" if long else "major upgrade")
    if candidate.get("checked") is not True:
        why = _CHECK_WHY.get(candidate.get("check"), "not asked")
        tags.append(f"not checked against OSV ({why})" if long else "not checked")
    if candidate.get("settled") is False:
        tags.append("new, so it gets its own review" if long else "new")
    return tags


def _fix_spec(report, version: str) -> str:
    """The exact spec that asks for `version`, as a retry names it."""
    identity = report.get("resolved_identity") or {}
    name = identity.get("name") or ""
    return f"{name}=={version}" if identity.get("ecosystem") == "pypi" else f"{name}@{version}"


def _range_origin(report, source: str) -> str:
    identity = report.get("resolved_identity") or {}
    version = identity.get("version") or "this version"
    # Only this file is read (a range in requirements.txt or setup.cfg is not seen), and a
    # range in it that does not cover this version or is not plain range syntax is not used.
    manifest = "pyproject.toml" if identity.get("ecosystem") == "pypi" else "package.json"
    if source == vetting.MAJOR_LINE:
        return f"the major line of {version}; no usable range for it in {manifest}"
    if source == vetting.LATER_RELEASES:
        return f"any later release of this date-versioned package; no usable range for it in {manifest}"
    return f"the range {source} declares"


def _outside_text(advice) -> str:
    """`outside your range` when the project declares one, else `outside 0.x`."""
    if advice["source"] in ("package.json", "pyproject.toml"):
        return "outside your range"
    return f"outside {advice['range']}"


def _serious_advisories(count: int) -> str:
    return f"{count:,} serious advisor{'y' if count == 1 else 'ies'}"


def _clears_text(cleared: int, total: int) -> str:
    return f"clears all {total}" if cleared == total else f"clears {cleared} of {total}"


def _age_text(candidate) -> str:
    age = candidate.get("age_days")
    return f"published {_ago(age)}" if _is_count(age) else "age unknown"


def _date(stamp) -> str:
    return stamp[:10] if isinstance(stamp, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}.*", stamp) else "an unknown date"


def _passed_text(candidate) -> str:
    passed = []
    for entry in candidate.get("passed_over") or []:
        version = entry.get("version") if isinstance(entry, dict) else None
        ids = [i for i in entry.get("advisories") or [] if isinstance(i, str)] if isinstance(entry, dict) else []
        if isinstance(version, str) and _VERSION_TEXT.fullmatch(version):
            passed.append(f"{version} (listed as malware)" if any(i.startswith("MAL-") for i in ids)
                          else f"{version} ({_plural(len(ids), 'advisory id')} still open)")
    return ", ".join(passed[:3])


def _check_text(advice, candidate) -> str:
    """Whether OSV was asked about the release itself. What it found is in the
    counts beside it, so this never states a count of its own."""
    if candidate.get("checked") is True:
        _cleared, left, own = _counts(advice, candidate)
        return "Checked against OSV." if left or own else "OSV lists no serious advisory for it."
    why = _CHECK_WHY.get(candidate.get("check"), "not asked")
    return (f"Not checked against OSV ({why}), so it may have advisories of its own; its own "
            "review will say.")


def _line_label(report, advice) -> str:
    """The line the notice is about, named by the newest release inside the
    range: `0.21` when `^0.21.0` admits no 0.22, otherwise that release's
    major number (4 for `>=3.2,<5` whose newest release is 4.2.20)."""
    line = advice["line"]
    identity = report.get("resolved_identity") or {}
    ecosystem = identity.get("ecosystem")
    found = (report.get("evidence") or {}).get("fix_range")
    base = _newest_inside(advice) or identity.get("version")
    key = vetting._stable_key(ecosystem, base) if isinstance(base, str) and ecosystem in ("npm", "pypi") \
        else None
    if key is None or not isinstance(found, dict):
        return str(line)
    parts = key if ecosystem == "npm" else key[0]
    major, minor = parts[0], (parts[1] if len(parts) > 1 else 0)
    after = f"{major}.{minor + 1}.0" if ecosystem == "npm" else f"{major}.{minor + 1}"
    try:
        narrower = vetting.range_admits(ecosystem, found, base) and not vetting.range_admits(ecosystem, found, after)
    except Exception:  # a label, never a failure
        return str(line)
    return f"{major}.{minor}" if narrower else str(major)


def _newest_inside(advice):
    newest = advice["notice"].get("newest")
    return newest if isinstance(newest, str) and _VERSION_TEXT.fullmatch(newest) else None


def _choice_head(report, advice) -> tuple:
    """(at_top, own_only, unmaintained) of a stay/move choice: the reviewed
    version is already the newest inside the range; the stay clears every
    advisory of this version but has serious ones of its own; the line looks
    unmaintained."""
    stay, notice = advice["stay"], advice["notice"]
    newest = _newest_inside(advice)
    reviewed = (report.get("resolved_identity") or {}).get("version")
    at_top = not stay and newest is not None and newest == reviewed
    own_only = bool(stay) and _counts(advice, stay)[1] == 0 and _counts(advice, stay)[2] > 0
    unmaintained = notice.get("kind") == "unmaintained" and newest is not None
    return at_top, own_only, unmaintained


def _prompt_fix_lines(report, advice) -> list:
    """The prompt's lines under the advisories: the fixed version, or the head
    of the choice and one line each for the stay and the move."""
    rng = advice["range"]
    fixed, stay, move, notice = advice["fixed"], advice["stay"], advice["move"], advice["notice"]
    if fixed:
        return ["; ".join([f"fixed version: {_fix_spec(report, fixed['version'])}, {_age_text(fixed)}, "
                           f"inside {rng}", *_tags(fixed)])]
    if not (stay or move):
        return []
    at_top, own_only, unmaintained = _choice_head(report, advice)
    line, newest, newest_age = _line_label(report, advice), _newest_inside(advice), notice.get("newest_age_days")
    clean = "is clean" if own_only else "clears these"
    if unmaintained and notice.get("newest_deprecated") is True:
        why = f"; line {line} looks unmaintained ({newest} is deprecated)"
    elif unmaintained and _is_count(newest_age):
        why = f"; line {line} looks unmaintained (last release {_ago(newest_age)})"
    else:
        why = ""
    if at_top:
        head = f"nothing newer inside {rng}{why}"
    elif why or own_only or not move:
        head = f"nothing inside {rng} {clean}" + (why or " yet")
    else:
        head = f"no fix inside {rng} yet"
    lines = [head]
    # The version only: the label above names the package, and a long name would wrap.
    if stay:
        cleared, left, own = _counts(advice, stay)
        text = f"  stay: {stay['version']} clears {cleared}, leaves {left + own}" + (f" ({own} of its own)" if own else "")
        lines.append("; ".join([text, *_tags(stay)]))
    if move:
        cleared, left, _own = _counts(advice, move)
        text = f"  move: {move['version']} {_clears_text(cleared, cleared + left)}, {_outside_text(advice)}"
        lines.append("; ".join([text, *_tags(move)]))
    return lines


def _compact_line(advice) -> str:
    """The advisories and their fix on one line, for a one-package prompt whose
    other reasons leave no room (`_render_approval`): no taller than the count
    line it replaces. It names the releases, a major upgrade and anything not
    checked; the denial and `cli.py show` say the rest."""
    text = _serious_advisories(len(advice["serious"]))
    fixed, stay, move = advice["fixed"], advice["stay"], advice["move"]
    named = [c for c in (fixed, stay, move) if c]
    if not named:
        return f"{text}; no fixed version found"

    def short(candidate):
        return candidate["version"] + (" (major)" if candidate.get("major_upgrade") is True else "")
    if fixed:
        text += f"; fixed version: {short(fixed)}"
    else:
        paths = ([f"stay {short(stay)}"] if stay else []) + ([f"move {short(move)}"] if move else [])
        text += "; no fix in range: " + " or ".join(paths)
    return text + ("" if all(c.get("checked") is True for c in named) else "; not checked")


def _denial_fix_lines(report, advice) -> list:
    """The denial's lines under the advisories, one short fact each."""
    rng, source = advice["range"], advice["source"]
    fixed, stay, move, notice = advice["fixed"], advice["stay"], advice["move"], advice["notice"]
    total = len(advice["serious"])
    if fixed:
        spec = _fix_spec(report, fixed["version"])
        cleared, left, _own = _counts(advice, fixed)
        which = "every serious advisory" if not left else f"{cleared} of the {total} serious advisories"
        reviewed = ("each reviewed by GitHub" if fixed.get("reviewed") is True
                    else "not every one reviewed by GitHub")
        age = fixed.get("age_days")
        lines = [f"fixed version: {spec} clears {which} of this version ({reviewed}).",
                 f"  range: the lowest one found inside {rng}, {_range_origin(report, source)}"
                 + ("; a major upgrade." if fixed.get("major_upgrade") is True else ".")]
        passed = _passed_text(fixed)
        if passed:
            lines.append(f"  passed over: {passed}.")
        lines.append("  check: " + _check_text(advice, fixed))
        if not _is_count(age):
            lines.append("  age: unknown; it gets its own review.")
        elif fixed.get("settled") is False:
            lines.append(f"  age: published {_plural(age, 'day')} ago, under {vetting.FRESH_VERSION_DAYS} "
                         "days, so it is new and gets its own review.")
        else:
            lines.append(f"  age: published {_plural(age, 'day')} ago.")
        lines.append(f"  to use it: once the user agrees, request {spec} by its exact version; it gets "
                     "its own review.")
        return lines
    if not (stay or move):
        if vetting.HISTORY_TOO_LARGE in (report.get("risk_signals") or []):
            why = ("the release history could not be read, so no release was looked at. Each advisory "
                   "above says where it is fixed.")
        elif rng is None:
            identity = report.get("resolved_identity") or {}
            final = identity.get("ecosystem") in ("npm", "pypi") and vetting._stable_key(
                identity["ecosystem"], str(identity.get("version"))) is not None
            why = (("no range was recorded for this review" if final else "this version is not a final release")
                   + ", so no release was looked at. Each advisory above says where it is fixed.")
        else:
            why = ("the guard found no release above this version that it could confirm clears every "
                   "serious advisory. Each advisory above says where it is fixed.")
        return [f"fixed version: none named: {why}"]
    at_top, own_only, unmaintained = _choice_head(report, advice)
    line, newest, newest_age = _line_label(report, advice), _newest_inside(advice), notice.get("newest_age_days")
    outside = _outside_text(advice)
    reviewed = (report.get("resolved_identity") or {}).get("version")
    lines = [f"fix choice: releases inside {rng} clear the serious advisories of this version, but have "
             "serious advisories of their own." if own_only else
             f"fix choice: no release inside {rng} clears every serious advisory of this version.",
             f"  range: {rng}, {_range_origin(report, source)}."]
    if newest:
        when = notice.get("newest_at") if isinstance(notice.get("newest_at"), str) else ""
        text = f"  line: last release inside it {newest} on {_date(when)}"
        text += f", {_ago(newest_age)}" if _is_count(newest_age) else ""
        text += ", deprecated on npm" if notice.get("newest_deprecated") is True else ""
        text += "; a newer line has released since" if notice.get("newer_line_since") is True else ""
        lines.append(text + ".")
        if move:
            still = total - (_counts(advice, stay)[0] if stay else 0)
            lag = notice.get("fix_lag_days")
            text = (f"  fixed outside it: the advisories of the releases inside it are fixed in {move['version']}, "
                    if still <= 0 else
                    f"  fixed only outside it: {_serious_advisories(still)} fixed only in {move['version']}, ")
            text += f"published {_date(move.get('published_at'))}"
            text += f", {_plural(lag, 'day')} after the line's last release" if _is_count(lag) and lag > 0 else ""
            text += "" if move.get("checked") is True else "; not checked against OSV"
            lines.append(text + ".")
        lines.append(f"  so: line {line} looks unmaintained." if unmaintained
                     else f"  so: no fix inside {rng} yet.")
    if stay and move:
        lines.append("  Two choices for the user; the guard recommends neither:")
    elif move and at_top:
        lines.append(f"  One release clears these: {reviewed} is already the newest release inside {rng}, "
                     "so the only release that clears them is outside it. Whether to move is the user's "
                     "choice:")
    elif move:
        lines.append(f"  One release clears these: the guard found no release inside {rng} to stay on, so "
                     "the only release that clears them is outside it. Whether to move is the user's choice:")
    else:
        lines.append(f"  One choice for the user: the guard found no release outside {rng} that clears "
                     "them all. Whether to stay on it is the user's choice:")
    if stay:
        cleared, left, own = _counts(advice, stay)
        text = (f"  stay: {_fix_spec(report, stay['version'])} inside the range clears {cleared} of {total} "
                f"and leaves {left + own} open" + (f" ({own} of them its own)" if own else ""))
        text += "".join(f"; {tag}" for tag in [_age_text(stay), *[t for t in _tags(stay, long=True)
                                                                   if not t.startswith("not checked")]])
        lines.append(f"{text}. {_check_text(advice, stay)}")
    if move:
        cleared, left, _own = _counts(advice, move)
        text = f"  move: {_fix_spec(report, move['version'])} {_clears_text(cleared, cleared + left)}, {outside}"
        text += "".join(f"; {tag}" for tag in [_age_text(move), *[t for t in _tags(move, long=True)
                                                                   if not t.startswith("not checked")]])
        passed = _passed_text(move)
        lines.append(text + "." + (f" Passed over: {passed}." if passed else "") + " " + _check_text(advice, move))
    return lines


# Said once in a denial that has advisory lines. Any OSV record leaves the
# version unresolved, so the vetter always runs first; which version to use is
# the user's choice. It sets no order of its own, so it never contradicts the
# approve steps below it.
_ASK_USER = ("ask the user: which version to use is the user's choice. After the vetter's report, "
             "tell the user what is named above. Do not choose a version for them and do not request "
             "another version on your own. If a later review names a different fixed version than "
             "the one the user agreed to, ask again.")


# The advisory text one denial may carry in full. A manifest install opens up to
# twenty reviews, and the next action comes after the package blocks: past this
# many characters a package gets one line. Its report, which the vetter reads,
# has the rest; no command is printed here, so no new verb enters a denial.
_ADVISORY_DENIAL_CHARS = 3000


def _denial_advisories(report, spent: list) -> list:
    """The advisory lines of one package in a denial, in full while the denial's
    budget lasts (`spent[0]`, shared by its packages), then on one line."""
    lines = advisory_details(report)
    size = sum(len(line) + 1 for line in lines)
    if not lines or spent[0] + size <= _ADVISORY_DENIAL_CHARS:
        spent[0] += size
        return lines
    return [f"advisory: {_compact_line(_advice(report))}; its review report lists them in full"]


def advisory_details(report, limit: int = _ADVISORY_DENIAL_LINES) -> list:
    """The advisory lines and the fix lines in full, as the denial and
    `cli.py show` print them; [] for a report without serious advisories."""
    advice = _advice(report)
    if advice is None:
        return []
    lines = _advisory_lines(report, limit, vetting.ADVISORY_SUMMARY_CHARS, quote=True)
    return [f"advisory: {line}" for line in lines] + _denial_fix_lines(report, advice)


def _advised_suggestion(report, advice, alternative: str) -> str:
    """Claude's suggestion under a version with serious advisories, when the
    vetter's alternative is another release of this same package.

    "Use it" is said of one release only: the fixed release the hook named
    and checked against OSV, and only when the vetter named that exact
    version, so the vetter's own rules for it (a fresh release, H7) were
    applied. Any other version in the vetter's text may be an earlier release
    the same advisories hold, and a bare name says no release at all: the
    line then points at what the hook printed above and recommends nothing."""
    fixed = advice["fixed"]
    version = alternative.partition(":")[2].rpartition("@")[2] if "@" in alternative.partition(":")[2][1:] else None
    if fixed and fixed.get("checked") is True and version == fixed["version"]:
        return f"use {alternative} instead"
    if fixed:
        return "approve only if you need this exact version; see the fixed version above"
    paths = [path for path in ("stay", "move") if advice[path]]
    if paths:
        return f"approve only if you need this exact version; see {' and '.join(paths)} above"
    return "approve only if you need this exact version; no fixed version was named"


def _unspent_approvals(root, installed, parsed, session_id, covered=(), scopes=None) -> list:
    """Identities THIS session approved and never put on disk.

    The mirror image of reconciliation. That layer asks "is anything installed
    that no human approved"; this one asks "did an approval the human gave go
    unspent". Both are read-only, and only this one is advisory: the guard must
    never deny over a package the human already said yes to.

    Session-scoped on purpose. An older project's approvals are a legitimate
    steady state -- a package removed, a tool used through `npx` and evicted
    from the cache -- and naming them on every allow would be a backlog nobody
    asked for. The case that matters is narrower: an approval given minutes
    ago, in this turn, that the pinned retry never spent.

    `installed is None` means the watermark advance failed, so there is no disk
    view; that reads as unknown and names nothing. `covered` carries the
    (ecosystem, name) pairs a gated manifest declares, and the packages a bench
    install verb installs for the apps' own declarations, so the command that is
    about to install them does not report them as unspent.

    `installed` is the reconciliation's view, which leaves out what an approval
    already explains (a bench's env shows only what nothing covers) and what no
    manifest declares. So an identity still unspent by it is looked for where the
    project installs (`disk_guard.present`, the advance's `scopes`) before it is
    named: an approved package on disk is a spent approval, however it got there.
    """
    if installed is None or not session_id:
        return []
    on_disk = {(p.ecosystem, p.name, p.version) for p in installed}
    touched = {(r.ecosystem, r.name) for r in parsed.requests} | set(covered)
    unspent = []
    for entry in store.load_vetted(root)["packages"]:
        identity = (entry["ecosystem"], entry["name"], entry["version"])
        if identity in on_disk or identity[:2] in touched:
            continue
        # Read the report only for the few that survived the cheap filters: the
        # steady state is zero, and this runs on every allowed package command.
        try:
            report = store.load_report(root, entry.get("review_id") or "")
        except store.StoreError:
            continue
        if report.get("session_id") == session_id:
            unspent.append(identity)
    if unspent and scopes is not None:
        try:
            here = disk_guard.present(root, scopes, unspent, project_root=root)
        except Exception:  # noqa: BLE001 - an advisory: a disk it cannot read changes nothing
            here = set()
        unspent = [identity for identity in unspent if identity not in here]
    return sorted("%s:%s@%s" % identity for identity in unspent)


def _unspent_note(root, labels, scopes) -> str:
    """The advisory for `labels` (from `_unspent_approvals`): what installs them in this project. A
    Python package a custom app of a bench declares is installed by `bench setup requirements`; any
    other by the retry line of the review that approved it. Only the release bench would install
    counts: a name the approved baselines pin gets that release whoever declares it, an exact pin its
    own release, and a range the approved release `apply` pins for it. An upstream app's packages are
    the baseline's, and a custom app's JavaScript package is added with `yarn add` (every yarn run in
    a Yarn Classic app, bench's included, is refused until the lock has it), so neither counts."""
    installs, ranged = set(), set()
    for scope in scopes or ():
        if scope.kind != "bench-env":
            continue
        try:
            apps = bench_config.bench_apps(scope.directory)
            names = tuple(sorted(bench_gate.local_names(scope.directory, apps)))
        except Exception:  # noqa: BLE001 - an advisory: what cannot be read is named the general way
            continue
        pins = None
        for app in apps:
            try:
                if baseline.covering(root, app, names)["kind"] != "custom":
                    continue
                if pins is None:
                    pins = baseline._bench_pins(root, app)["runtime"]
                for ecosystem, name, version, _where in baseline.declared_dependencies(app, names)[0]:
                    if ecosystem != "pypi":
                        continue
                    if name in pins or version is not None:
                        installs.add((name, pins.get(name, version)))
                    else:
                        ranged.add(name)
            except Exception:  # noqa: BLE001 - as above, for this app alone
                continue

    def by_bench(label):
        ecosystem, rest = label.split(":", 1)
        name, version = rest.rsplit("@", 1)
        return ecosystem == "pypi" and ((name, version) in installs or name in ranged)
    in_bench = [label for label in labels if by_bench(label)]
    others = [label for label in labels if label not in in_bench]
    what = []
    if in_bench:
        what.append(f"`bench setup requirements` for {', '.join(in_bench)}, which a custom app of this bench "
                    "declares")
    if others:
        what.append(f"the retry line of the review that approved {', '.join(others)}")
    return ("Approved in this session and not installed: " + ", ".join(labels) + ". What installs "
            + ("it" if len(labels) == 1 else "them") + ": " + "; ".join(what) + ". Run that, or tell the "
            "user you did not — do not report a package as installed on the strength of its approval.")


def _unreviewed_on_disk(findings, root) -> dict:
    """A package op is refused while findings stand."""
    count = len(findings)
    header = (
        f"{count} direct dependenc{'y is' if count == 1 else 'ies are'} installed in this "
        "project that no human approved, so package operations are blocked until "
        f"{'it is' if count == 1 else 'they are'} resolved. Package Guard found "
        f"{'it' if count == 1 else 'them'} on disk rather than in a command."
    )
    return _decision(
        "deny",
        disk_guard.render_block(
            findings, root, header=header,
            declined_check=lambda identity: store.is_declined(root, identity),
        ),
    )


_EDIT_TOOLS = ("Edit", "Write", "MultiEdit", "NotebookEdit")


def _powershell_refusal() -> dict:
    return _decision(
        "deny",
        "PACKAGE_GUARD_UNSUPPORTED: Package Guard cannot inspect PowerShell commands, so it "
        "cannot tell whether this one installs a package. Run the command through the Bash "
        "tool (Git Bash) instead. To make Claude Code use Bash and not PowerShell, set "
        "CLAUDE_CODE_USE_POWERSHELL_TOOL=0.")


def _edit_protected(root) -> list:
    """Absolute paths a plugin-mode guard keeps the agent's file tools out of."""
    home = str(Path.home())
    roots = {os.path.normpath(str(root)), os.path.realpath(str(root))}
    paths = [os.path.join(home, ".config", "package-guard")]
    for base in roots:
        paths += [os.path.join(base, ".claude", "package-guard"),
                  os.path.join(base, ".claude", "settings.json"),
                  os.path.join(base, ".claude", "settings.local.json")]
        paths += [os.path.join(base, p) for p in _SOURCE_PATHS]
    if store.plugin_root():
        paths.append(store.plugin_root())
        paths.append(os.path.normpath(os.environ["CLAUDE_PLUGIN_ROOT"]))
    if pg_parser.FRAPPE_ENABLED:
        paths += [str(p) for p in bench_config.recorded_paths(root)]
    return paths


def _edit_hits(candidate: str, protected: list) -> bool:
    # Lexical and resolved forms, compared case-insensitively: macOS and
    # Windows volumes are, and `.Claude/Package-Guard` is the same directory.
    forms = {os.path.normpath(candidate).casefold(), os.path.realpath(candidate).casefold()}
    for path in protected:
        for prot in {os.path.normpath(path).casefold(), os.path.realpath(path).casefold()}:
            if any(f == prot or f.startswith(prot.rstrip(os.sep) + os.sep) for f in forms):
                return True
    # The same file under another name: a bind mount, a hard link, or a case
    # spelling the volume treats as equal that casefolding missed.
    probe = os.path.realpath(candidate)
    try:
        info = os.stat(probe)
    except OSError:
        info = None
    if info is not None and os.path.isfile(probe) and info.st_nlink > 1:
        seen = 0
        for path in protected:
            for here, _dirs, files in os.walk(path):
                for name in files:
                    seen += 1
                    try:
                        if seen > 20000 or os.path.samestat(info, os.stat(os.path.join(here, name))):
                            return True
                    except OSError:
                        continue
    while True:
        for path in protected:
            try:
                if os.path.exists(probe) and os.path.exists(path) and os.path.samefile(probe, path):
                    return True
            except OSError:
                continue
        parent = os.path.dirname(probe)
        if parent == probe:
            return False
        probe = parent


def _edit_decision(event: dict, root) -> dict | None:
    """Plugin mode's lock: the file tools may not touch the guard's own files or
    the approval state, which a plugin cannot protect with permission rules."""
    tool_input = event.get("tool_input")
    tool_input = tool_input if isinstance(tool_input, dict) else {}
    named = [tool_input[k] for k in ("file_path", "notebook_path") if k in tool_input]
    refusal = _decision(
        "deny",
        "PACKAGE_GUARD_UNSUPPORTED: this file is part of Package Guard (its approval state under "
        ".claude/package-guard/, the user's trust catalog, .claude/settings*.json or the guard "
        "and plugin files themselves). Only the human changes it, outside Claude. Do not look for "
        "another way: stop and tell the user what you were asked and that this is theirs to do.")
    if not named or not all(isinstance(n, str) and n for n in named):
        return refusal  # a path the hook cannot read is not one it can clear
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) and event.get("cwd") else str(root)
    try:
        protected = _edit_protected(root)
        for raw in named:
            candidates = [os.path.join(cwd, raw)]
            if raw == "~" or raw.startswith(("~/", "~\\")):
                candidates.append(os.path.expanduser(raw))
            if any(_edit_hits(c, protected) for c in candidates):
                return refusal
    except (OSError, ValueError):
        return refusal
    return None


def _resolve_only_denial(parsed, event, root):
    """A command that only resolves and writes a lock acquires nothing, so it is
    `ignore`. npm's (`--package-lock-only`, `--dry-run`) is only refused in a
    project another manager owns. A pnpm, Bun or Yarn one still runs where the
    manager's configuration says: a Yarn `yarnPath` or plugin, a `.pnpmfile.cjs`,
    a registry redirect. The same source checks run,
    on the project as it stands; the lock does not exist yet, so none is
    required. Berry has no `--ignore-scripts`: a root `preinstall`/`install`/
    `postinstall`/`prepare` script is refused for `--mode=update-lockfile`."""
    cwd = event.get("cwd") or root
    problems, scripts = [], []
    for kind in parsed.resolve_only:
        scope = pg_parser.ManifestScope(kind, scripts=False)
        if kind == "npm":
            # `npm install --package-lock-only --ignore-scripts` / `--dry-run`: the
            # hatch for an unpinned manifest, so it stays allowed in an npm project
            # and is not source-checked (npm reads no code-running configuration).
            # Only one-manager-per-project applies: in a project pnpm, Bun or Yarn
            # owns it would write package-lock.json beside that lock.
            for directory in _scope_directories(scope, cwd, root):
                denial = _npm_project_problem(directory)
                if denial:
                    return denial
            continue
        targets = [(scope, directory) for directory in _scope_directories(scope, cwd, root)]
        outside = _outside_project(targets, cwd, root)
        if outside:
            return outside
        for _scope, directory in targets:
            # One manager per project: a lock-writing command beside another
            # manager's lock may migrate it (Bun reads yarn.lock, Berry a Classic
            # lock). A directory with no lock at all is the case this form is for.
            present = _lock_files(directory)
            if present and set(present) != {kind}:
                denial, _pin, _note = _pm_project_problem(scope, directory)
                if denial:
                    return denial
            if kind == "yarn" and pm_config.yarn_flavour(directory).kind == pm_config.CLASSIC:
                return _decision(
                    "deny", f"PACKAGE_GUARD_UNSUPPORTED: `yarn install --mode=update-lockfile` is "
                    f"a Yarn Berry command and {directory} is a Yarn Classic project, which has no "
                    "way to write a lock without installing. Ask the user to refresh yarn.lock "
                    "themselves, outside this session.")
            if kind == "yarn":
                scripts += [f"{Path(directory) / 'package.json'}: `{name}`"
                            for name, _body in pg_manifest.npm_root_lifecycle_scripts(directory)]
        synthetic = dataclasses.replace(parsed, kind="package", manifests=(scope,))
        problems += _source_problems(synthetic, targets, cwd, root)
    if scripts:
        return _decision("deny", (
            "PACKAGE_GUARD_UNSUPPORTED: `yarn install --mode=update-lockfile` may run the root "
            "project's own install-time scripts, and Yarn has no --ignore-scripts to turn them "
            f"off: {', '.join(scripts)}. Ask the user to create or refresh yarn.lock outside this "
            "session, or to remove those scripts."))
    problems = list(dict.fromkeys(problems))
    if problems:
        return _decision("deny", _render_alternate_source(problems))
    return None


def _bun_autoinstall_problem(cwd, directory, root) -> str | None:
    """Why `bun run` / `bun test` / `bun <file>` could install packages unreviewed,
    or None. With no node_modules in the shell's directory or an ancestor inside
    the guard root, Bun resolves what the code imports from the registry at run
    time, `latest` when unpinned. A node_modules outside the guard root does not
    count: it is not one this guard reviewed. Bun reads `bunfig.toml` from the
    directory it runs in, so `[install] auto = "disable"` counts only there."""
    if pm_config.bun_auto_install_disabled(cwd, sources.HOME):
        return None
    if any((candidate / "node_modules").is_dir() for candidate in _upward(cwd, root)):
        return None
    return ("with no node_modules here Bun installs the packages this code imports at run "
            "time, unpinned and unreviewed. Run `bun install` first, as its own reviewed "
            "command (put `--no-install` BEFORE the script or file name to run only what is "
            "already installed: after it the flag belongs to the script), or have the user "
            "set `[install] auto = \"disable\"` in bunfig.toml")


def _yarn_install_state_problem(directory) -> str | None:
    """The install state of the project's Yarn: Berry's `yarn run` checks it and refuses to
    run when stale, and does not install by itself (UNVERIFIED), so a project without one has
    nothing installed that was reviewed. Classic writes `node_modules/.yarn-integrity`."""
    base = Path(directory)
    if pm_config.yarn_flavour(directory).kind == pm_config.CLASSIC:
        marker = ".yarn-integrity"
    else:
        marker = ".yarn-state.yml"
    if (base / "node_modules").is_dir() and (base / "node_modules" / marker).is_file():
        return None
    return (f"there is no installed state here (node_modules/{marker}): run `yarn install` "
            "first, as its own reviewed command")


# Yarn Berry and Yarn Classic share the `yarn` head and differ in which words are builtins. A word
# that is not a builtin of the project's Yarn runs a package.json script of that name instead,
# which the gate does not read.
_YARN_CLASSIC_WORDS = frozenset({
    "", "install", "add", "upgrade", "remove", "run", "why", "info", "bin", "help", "config",
    "list", "ls", "outdated", "licenses", "check", "audit", "versions", "cache", "print"})
_YARN_CLASSIC_ONLY = frozenset({"upgrade", "list", "ls", "outdated", "licenses", "check", "audit",
                                "versions", "cache"})
_CLASSIC_ALLOWED_FLAGS = None  # built lazily from the parser's tables


def _classic_allowed_flags():
    global _CLASSIC_ALLOWED_FLAGS
    if _CLASSIC_ALLOWED_FLAGS is None:
        _CLASSIC_ALLOWED_FLAGS = (pg_parser.YARN_CLASSIC_FLAGS | pg_parser._YARN_SAVE_FLAGS) \
            - {"--mode"}
    return _CLASSIC_ALLOWED_FLAGS


def _yarn_word_denial(flavour, word, flags, directory) -> dict | None:
    """A denial when the verb word or a flag is not one the project's Yarn knows. `flavour` is
    `pm_config.yarn_flavour(directory)`. Berry's own rules are unchanged; a Classic-only word or
    flag on Berry, and a Berry-only one on Classic, are refused rather than guessed at."""
    if flavour.kind == pm_config.CLASSIC:
        if word and word not in _YARN_CLASSIC_WORDS:
            return _decision("deny", (
                f"PACKAGE_GUARD_UNSUPPORTED: `yarn {word}` is not a Yarn Classic command ({directory} "
                "is a Yarn Classic project): Classic would run a package.json script of that name "
                "instead, which Package Guard does not read. Use `yarn run <script>`."))
        bad = [f for f in flags if f not in _classic_allowed_flags()]
        if bad:
            return _decision("deny", (
                f"PACKAGE_GUARD_UNSUPPORTED: {', '.join(bad)} is not a Yarn Classic flag "
                f"({directory} is a Yarn Classic project)."))
    elif flavour.kind == pm_config.BERRY or flavour.kind is None:
        if word in _YARN_CLASSIC_ONLY:
            return _decision("deny", (
                f"PACKAGE_GUARD_UNSUPPORTED: `yarn {word}` is a Yarn Classic command, and {directory} "
                "is not a Yarn Classic project (no v1 yarn.lock, no yarn@1 pin): Yarn would run a "
                "package.json script of that name instead. Use `yarn run <script>`."))
        bad = [f for f in flags if f in pg_parser.YARN_CLASSIC_FLAGS - pg_parser.YARN_BERRY_FLAGS]
        if bad:
            hint = (" (Yarn Berry has no --ignore-scripts; use --mode=skip-build)"
                    if "--ignore-scripts" in bad else "")
            return _decision("deny", (
                f"PACKAGE_GUARD_UNSUPPORTED: {', '.join(bad)} is a Yarn Classic flag and {directory} "
                f"is not a Yarn Classic project{hint}."))
    return None


def _yarn_classic_config(scope, directory, cwd, command):
    """(ClassicConfig, denial) for a Classic command: the effective configuration, computed with
    what the shell gives the command (an inline YARN_IGNORE_SCRIPTS=true, the PATH it sets) and
    with the rc files counted only when the `yarn` that will run is shown to be Yarn Classic. A
    Classic lock does not prove the executable is Classic: a Berry binary on PATH migrates the
    lock and runs the root scripts, ignoring every Classic rc key. The executable is found, never
    run (`pm_config.yarn_executable`). A known Berry denies; one that cannot be established leaves
    only `--frozen-lockfile` and `--ignore-scripts` on the command, which Berry rejects."""
    facts = dict(scope.env)
    environ = dict(os.environ)
    if facts.get("YARN_IGNORE_SCRIPTS") == "true":
        environ["YARN_IGNORE_SCRIPTS"] = "true"
    path_value = facts["PATH"] if "PATH" in facts else os.environ.get("PATH", "")
    pin = None
    try:
        pin = next((v for _w, n, v in _declared_package_managers(directory) if n == "yarn" and v), None)
    except ValueError:
        pass
    exe = pm_config.yarn_executable(facts.get("head", "yarn"), path_value, cwd, pin)
    if exe.major is not None and exe.major != 1:
        return None, _decision("deny", (
            f"PACKAGE_GUARD_UNSUPPORTED: {directory} is a Yarn Classic project, but the `yarn` that "
            f"would run is Yarn {exe.version} ({exe.why}). It would migrate yarn.lock and install "
            "versions nobody reviewed. Use the project's Yarn Classic, or ask the user."))
    config = pm_config.yarn_classic_config(cwd, sources.HOME, environ, command, scope.flags,
                                           trust_rc=exe.major == 1, untrusted_why=
                                           f"the `yarn` that would run is not shown to be Yarn Classic ({exe.why})")
    return config, None


def _yarn_install_denial(scope, directory, cwd) -> dict | None:
    """The checks a Yarn install, add or upgrade needs beyond the lock and the pin, once the
    project's Yarn is known.

    Berry: a Classic-only verb or flag is refused. Classic (v1): the verb is a Classic one, every
    flag is Classic's, scripts are PROVEN off for this command and the lock is PROVEN frozen for
    a bare install, from the command line and the `.yarnrc` files and environment Yarn reads in
    its own order. Cross-flavour proofs never count: Berry's `--mode=skip-build` and
    `enableScripts: false` mean nothing to Yarn Classic. `add` and `upgrade` rewrite the lock by
    design, so `--frozen-lockfile` would fail them: it is required of `install` only."""
    flavour = pm_config.yarn_flavour(directory)
    denial = _yarn_word_denial(flavour, scope.verb, scope.flags, directory)
    if denial or flavour.kind != pm_config.CLASSIC or flavour.conflict:
        return denial
    command = scope.verb or "install"
    config, denial = _yarn_classic_config(scope, directory, cwd, command)
    if denial:
        return denial
    if not config.scripts_off:
        unread = (f" A .yarnrc that Package Guard cannot read the way Yarn does is not counted: "
                  f"{config.problems[0]}." if config.problems else "")
        return _decision("deny", (
            f"PACKAGE_GUARD_UNSUPPORTED: `yarn {scope.verb}`".rstrip() + " would run lifecycle scripts "
            f"(dependency install scripts and the root's own): {config.scripts_reason}.{unread} Add "
            "`--ignore-scripts` to the same command. Do not edit .yarnrc or the environment to "
            "get around this. A package whose script is needed (node-sass on Frappe v11 to v13 downloads "
            "native code with no checksum) is for the user to build, once, in their own terminal, after "
            f"the install: {legacy.node_sass_command(directory)} . That is scoped to node-sass; "
            "`YARN_IGNORE_SCRIPTS=false yarn install` would run every locked package's script and is not "
            "offered. Claude does not run it."))
    if command == "install" and not config.frozen:
        return _decision("deny", (
            "PACKAGE_GUARD_UNSUPPORTED: `yarn install` without a frozen lockfile may resolve "
            f"versions nobody reviewed: {config.frozen_reason}. Add `--frozen-lockfile` to the "
            "same command (`--pure-lockfile` does not stop resolution)."))
    return None


def _yarn_run_denial(run, directory, cwd) -> dict | None:
    """The same word and flag judgement for a Yarn command that acquires nothing (a runner,
    `remove`, a read-only verb)."""
    flavour = pm_config.yarn_flavour(directory)
    word = run.word or (run.verb if run.verb not in ("manager", "print", "remove") else "")
    if run.verb == "print":
        word = "print"
    return _yarn_word_denial(flavour, word, run.flags, directory)


def _retried_as(report, request) -> dict:
    """An open review this command reuses, with this command's retry. The stored report keeps
    the retry of the command that opened it (another manager, another flag, another install);
    printed as it is, it would tell the agent to run that command instead."""
    if not report.get("retry_command"):
        return report
    return dict(report, retry_command=vetting._retry_command(
        request, report["resolved_identity"]["version"]))


def _manager_pin_denial(kind, directory, root, event, pin_required=True):
    """A denial when the manager `kind` would run a pinned release nobody reviewed, or
    when the pin cannot be read; None when it is fine (or there is no pin to review).

    pnpm and Yarn are downloaded and switched to the release `package.json` pins, so that
    release is an acquisition and goes through review as an npm package (Q15, D7), for
    EVERY command that executes the manager, not only an install. An unvetted pin opens
    (or reuses) a review of that package here, so a project that cannot install yet (it
    has no lock) or a command that must stay reachable (`remove`, with a finding open)
    never waits on an install that is itself denied. Its retry is the original command."""
    problem, pin = _manager_pin(directory, kind, pin_required)
    if problem:
        return _decision("deny", f"PACKAGE_GUARD_UNSUPPORTED: {problem}.")
    if kind == "pnpm" and pg_manifest.pm_lock_path(directory, "pnpm").is_file():
        # A10 on every pnpm execution: the lock's environment document names what pnpm itself
        # fetches before it runs anything.
        problem = _pnpm_env_lock_problem(directory, pin, strict=False)
        if problem:
            return _decision("deny", f"PACKAGE_GUARD_UNSUPPORTED: {problem}.")
    if not pin:
        return None
    identity = {"ecosystem": "npm", "name": pin[0], "version": pin[1],
                "registry": pg_parser.NPM_REGISTRY}
    try:
        if store.is_vetted(root, identity):
            return _fresh_recheck(root, identity, {"done": 0})
        if store.is_declined(root, identity):
            return _decision("deny", _render_declined([{
                "resolved_identity": identity,
                "review_id": store.declined_review_id(root, identity) or "(declined earlier)"}],
                root))
        session_id = event.get("session_id")
        report = store.find_open_review(root, session_id, identity)
        if report is None:
            command = ((event.get("tool_input") or {}).get("command") or "")
            request = dataclasses.replace(
                pg_manifest.as_request(pin[0], pin[1], command, "npm"), operation="manager-pin")
            reports, abandoned = _create_reviews([request], root, session_id)
            if abandoned or not reports:
                return _decision("deny", _render_deferred_only(max(abandoned, 1)))
            report = reports[0]
    except store.StoreError as exc:
        return _decision("deny", f"PACKAGE_GUARD_ERROR: Package Guard state is unavailable ({exc}). "
                                 "Package operations are blocked until it is repaired.")
    if report["verdict"] == "hard_deny":
        return _decision("deny", _render_hard_deny([report]))
    # An open review is reused across commands, and its stored retry names the command that
    # opened it: the one to retry is this one.
    command = ((event.get("tool_input") or {}).get("command") or "")
    return _decision("deny", _render_review_required([dict(report, retry_command=command)], root))


def _remove_denial(run, directory, root, cwd=None) -> dict | None:
    """The checks a `pnpm|bun|yarn remove` needs beyond the configuration and pin checks
    every run gets (v1.10.0 hardening, A4). `remove` rewrites package.json and the lock,
    relinks node_modules and runs the root project's lifecycle scripts, and it is the
    printed remedy for an unreviewed package, so it stays an `ignore` the gate lets by
    while a finding is open; the checks run here instead:

      - one manager per project, the lock read in full, no unreadable lock;
      - the manifest and the lock agree (a dependency the lock does not record would be
        resolved and installed by the relink), the names being removed excepted;
      - no root install-lifecycle script runs unless the command turns scripts off, and
        every dependency allowed to build is a reviewed version."""
    kind = run.kind
    scope = pg_parser.ManifestScope(kind, scripts=run.scripts)
    denial, _pin, _note = _pm_project_problem(scope, directory)
    if denial:
        return denial
    try:
        _resolved, unresolved, where = _read_manifest(scope, directory)
    except (pg_manifest.ManifestError, lock_errors.LockReadError) as exc:
        return _decision("deny", f"PACKAGE_GUARD_ERROR: the manifest for {kind} could not be read "
                                 f"({exc}). Nothing was changed; tell the user.")
    removed = set(run.names)
    stale = [(name, spec) for name, spec in unresolved if name not in removed]
    if stale:
        listed = "; ".join(f"{name}: {spec}" for name, spec in stale[:5])
        return _decision("deny", (
            f"PACKAGE_GUARD_UNSUPPORTED: `{kind} remove` would re-resolve the project, and "
            f"{where.name} and the lock disagree, so it would install something nobody "
            f"reviewed ({listed}). Tell the user; do not edit the lock yourself."))
    if kind == "yarn" and pm_config.yarn_flavour(directory).kind == pm_config.CLASSIC:
        # Classic: scripts are off only by Classic's own proofs; Berry's `--mode=skip-build` and
        # `enableScripts: false` mean nothing to it. `remove` is not frozen (it rewrites the lock).
        config, denial = _yarn_classic_config(run, directory, cwd or directory, "remove")
        if denial:
            return denial
        if config.scripts_off:
            return None
        return _decision("deny", (
            "PACKAGE_GUARD_UNSUPPORTED: `yarn remove` re-runs the install, with dependency and "
            f"root lifecycle scripts: {config.scripts_reason}. Add `--ignore-scripts` to the same "
            "command. Do not edit package.json, .yarnrc or the lock to get around this."))
    if not run.scripts or (kind == "yarn" and pm_config.yarn_scripts_disabled(directory, sources.HOME)):
        return None
    try:
        lifecycle = pg_manifest.npm_root_lifecycle_scripts(directory, kind)
    except pg_manifest.ManifestError as exc:
        return _decision("deny", f"PACKAGE_GUARD_ERROR: the manifest for {kind} could not be "
                                 f"read ({exc}). Nothing was changed; tell the user.")
    if lifecycle:
        names = ", ".join(f"`{name}`" for name, _body in lifecycle)
        return _decision("deny", (
            f"PACKAGE_GUARD_UNSUPPORTED: `{kind} remove` runs the root project's own "
            f"install-time scripts ({names} in {where.name}). "
            + ("Add `--mode=skip-build` to turn them off." if kind == "yarn" else
               "Add `--ignore-scripts` to turn them off." if kind == "bun" else
               "This command has no flag Package Guard can rely on to turn them off. Tell the "
               "user: they remove those scripts, or remove the package themselves outside this "
               "session.")
            + " Do not edit package.json or the lock to get around this."))
    return _dependency_builds_check(directory, root, kind, removing=True)


# The entries that make a folder the one pnpm runs a script in: it walks up from the shell's
# directory to the first folder holding any of them, and never on to a workspace root.
_PNPM_PROJECT_MARKERS = ("node_modules", "package.json", "package.json5", "package.yaml",
                         "pnpm-workspace.yaml")
# The manifests pnpm reads besides package.json, which Package Guard does not read.
_PNPM_OTHER_MANIFESTS = ("package.json5", "package.yaml")


def _entries(folder) -> set:
    """The names in `folder`, exactly as the folder spells them (an empty set when unreadable)."""
    try:
        return set(os.listdir(folder))
    except OSError:
        return set()


def _script_folder(kind, cwd, root) -> tuple:
    """(folder, None) of the package.json whose scripts `kind` runs from `cwd`, or (None, why).

    pnpm: a working directory named node_modules is left for its parent first, and that parent is
    the folder; otherwise the first folder up that holds one of `_PNPM_PROJECT_MARKERS`, named
    exactly as pnpm lists them (`Package.json` is no marker, on a disk that ignores case too).
    The folder must hold `package.json`, exactly, and neither of `_PNPM_OTHER_MANIFESTS`.
    Yarn: the nearest folder where the file system finds `package.json`, which is how Yarn looks
    (so a disk that ignores case finds `Package.json` for both). Neither moves on to a workspace
    root."""
    if kind == "pnpm":
        real = Path(os.path.realpath(cwd))
        if real.name == "node_modules":
            while real.name == "node_modules":
                real = real.parent
            folder = real if _within(real, root) else None
        else:
            folder = next((Path(candidate) for candidate in _upward(cwd, root)
                           if _entries(candidate) & set(_PNPM_PROJECT_MARKERS)), None)
    else:
        folder = next((Path(candidate) for candidate in _upward(cwd, root)
                       if os.path.lexists(Path(candidate) / "package.json")), None)
    if folder is None:
        return None, f"there is no package.json {kind} would read at or above {cwd} in this project"
    if kind == "pnpm":
        entries = _entries(folder)
        other = [name for name in _PNPM_OTHER_MANIFESTS if name in entries]
        if other:
            return None, (f"pnpm runs it in {folder}, which has {other[0]}: pnpm reads its scripts "
                          "there and Package Guard does not")
        if "package.json" not in entries or not (folder / "package.json").is_file():
            return None, f"pnpm runs it in {folder}, which has no package.json"
    elif not (folder / "package.json").is_file():
        return None, f"{kind} runs it in {folder}, which has no package.json"
    return folder, None


def _shorthand_problem(run, cwd, root) -> str | None:
    """Why `run` (a script shorthand) is not a run of a script Package Guard can see, or None.

    The folder is the manager's own (`_script_folder`). The script must be a string with
    something in it: pnpm reads an empty one as no script and runs the word as a command
    (`pnpm exec`), and with one of only spaces either manager runs the rest of the line as the
    command."""
    folder, problem = _script_folder(run.kind, cwd, root)
    if problem:
        return problem
    body = _root_scripts(folder).get(run.script)
    if not isinstance(body, str) or not body.strip():
        return (f"{folder / 'package.json'} has no `{run.script}` script"
                + (" with a command in it" if isinstance(body, str) else ""))
    return None


def _script_shorthand_denial(run, cwd, root) -> dict | None:
    """`pnpm build` / `yarn test` is `run` of that script only when the package.json the manager
    reads has it (`_shorthand_problem`). Otherwise pnpm would run a binary or a shell command of
    that name (`pnpm exec`) and Yarn a binary: the unknown word is refused as it always was."""
    problem = _shorthand_problem(run, cwd, root)
    if problem is None:
        return None
    hint = ((pg_parser.verbs.lookup(run.kind) or {}).get("unknown_hint")
            or f"use {run.kind} run <script>")
    return _decision("deny", (
        f"PACKAGE_GUARD_UNSUPPORTED: unrecognized {run.kind} subcommand {run.script!r}; {hint}. "
        f"{problem[0].upper() + problem[1:]}, and Package Guard reads `{run.kind} {run.script}` as "
        "that script only when it is there and the word is not one of the manager's own "
        "commands."))


def _script_call_folders(kind, cwd, root) -> tuple:
    """([folder, ...], None) holding the package.json whose scripts `kind` may run from `cwd`,
    or ([], why). pnpm and Yarn: their own folder (`_script_folder`). npm and Bun: the nearest
    package.json and the project npm acts on (`_npm_project`, which climbs to a workspace root),
    both, since which of them a workspace member's script comes from is the manager's call."""
    if kind in ("pnpm", "yarn"):
        folder, problem = _script_folder(kind, cwd, root)
        return ([folder], None) if folder is not None else ([], problem)
    nearest, _problem = _script_folder("yarn", cwd, root)
    folders = []
    for folder in (nearest, _npm_project(cwd, root)):
        if folder is not None and os.path.realpath(folder) not in {os.path.realpath(f) for f in folders}:
            folders.append(Path(folder))
    if not folders:
        return [], f"there is no package.json {kind} would read at or above {cwd} in this project"
    return folders, None


def _appended_problem(body, call) -> str | None:
    """Why the script `body`, with `call`'s more words appended the way the manager appends them,
    may run what Package Guard has not checked, or None.

    It is read with the words as the manager passes them (each one word) and as the shell gave
    them, each with and without a leading `--`, so no manager's quoting or `--` rule is assumed.
    A word the shell builds (`$X`) stays one, and is read the way the guard reads it in a line
    typed bare.
    Refused: a body that ends in `;`, `&`, `|` or `\\` (the words then start a new command), one
    whose last word is built when it runs (`$X`, `$(...)`), one the guard cannot lex, and one
    that with the words is anything but inert: a package operation, a runner, a refusal of the
    guard's own (`npx` with `cowsay` after it, `env` with `npm install x`)."""
    text = body.rstrip()
    if text.endswith((";", "&", "|", "\\")):
        return f"it ends in `{text[-1]}`, so the words after the script name start a command of their own"
    segments, lexed = pg_shell.segment(body)
    if not lexed:
        return "Package Guard cannot read it"
    last = [word for segment in segments for word in segment.words][-1:]
    if last and last[0].dynamic and last[0].text[:1] in ("$", "`"):
        return (f"its last word, `{last[0].text}`, is built when it runs, so the words after it "
                "may be a command")
    variants = []
    for words in (call.args, call.raw):
        for variant in (tuple(words), tuple(words[1:]) if words[:1] == ("--",) else None):
            if variant is not None and variant not in variants:
                variants.append(variant)
    for variant in variants:
        joined = (body + " " + " ".join(variant)).strip()
        if not pg_parser._inert(pg_parser.parse_command(joined)):
            return (f"with them it reads as `{joined}`, which is a package operation, a runner or "
                    "something Package Guard refuses")
    return None


def _package_scripts(folder) -> dict | None:
    """The `scripts` table of `folder`'s package.json as written, values of any type; {} when it
    has none; None when the file cannot be read."""
    try:
        data = json.loads(pg_manifest.manifest_path(folder).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    scripts = data.get("scripts") if isinstance(data, dict) else None
    return scripts if isinstance(scripts, dict) else {}


# A pnpm script name written as a pattern (`/build:.*/`): pnpm runs every script it matches.
_PNPM_SCRIPT_PATTERN = re.compile(r"/(?:\\/|[^/])+/[a-z]*")


def _command_problem(call) -> str | None:
    """Why `<name> <more words>` may run what was not checked, or None: Yarn and Bun run a
    dependency's binary (Bun also a file) of that name when there is no such script, so the line
    is read as that command, as `pnpm exec <name> ...` is."""
    found = _appended_problem(shlex.quote(call.scripts[0]), call)
    return (f"there is no `{call.scripts[0]}` script, so {call.kind} runs the binary of that name, "
            f"and {found}") if found else None


def _script_call_problem(call, cwd, root) -> str | None:
    """Why running the script of `call` with its more words may run what was not checked, or
    None. A script that exists is read with the words appended (`_appended_problem`); one that
    is not a string or holds only whitespace is refused. With no script of that name each manager
    does its own thing: npm and pnpm fail (`Missing script`; `start` runs `node server.js`), so
    nothing is refused; Yarn and Bun run the binary of that name, read as a command
    (`_command_problem`)."""
    if call.unclear:
        return call.unclear
    if call.kind == "pnpm" and call.verb == "run" and _PNPM_SCRIPT_PATTERN.fullmatch(call.scripts[0]):
        return (f"`{call.scripts[0]}` is a pattern, and pnpm runs every script it matches with "
                "those words")
    if call.kind == "yarn" and call.lookup == "binaries":
        return _command_problem(call)   # `-B`: a binary, whatever the scripts
    folders, problem = _script_call_folders(call.kind, cwd, root)
    if call.kind == "yarn" and call.lookup == "top-level":
        # `-T` takes the script from the top-level workspace, which may not be the folder read.
        folders = folders + [Path(_npm_project(cwd, root))]
    if problem:
        if call.kind in ("pnpm", "yarn") and not problem.startswith("there is no package.json"):
            return problem          # a manifest pnpm reads and Package Guard does not, or none
        folders = []                # no project: npm, pnpm and Yarn fail; Bun runs a binary
    present = False
    for folder in folders:
        scripts = _package_scripts(folder)
        if scripts is None:
            return f"{folder / 'package.json'} cannot be read"
        names = [name for name in call.scripts if name in scripts]
        if not names and call.kind in ("npm", "pnpm") and "start" in call.scripts \
                and "start" not in scripts:
            names, scripts = ["start"], dict(scripts, start="node server.js")
        for name in names:
            present = True
            body = scripts[name]
            if not isinstance(body, str) or not body.strip():
                return (f"{folder / 'package.json'} has a `{name}` script with no command in it, "
                        "so what the words after it would run cannot be read")
            if call.kind == "yarn" and call.lookup == "top-level":
                return (f"with `-T` Yarn may run the top-level workspace's `{name}` script, not "
                        f"the one in {folder / 'package.json'}")
            found = _appended_problem(body, call)
            if found:
                return f"the script `{name}` is `{body}` and {found}"
    if present or call.kind in ("npm", "pnpm"):
        return None
    return _command_problem(call)


def _script_calls_denial(parsed, event, root) -> dict | None:
    """A script run with more words after its name (`parsed.script_calls`): the manager appends
    them to the script's body, so the body decides what they run. Refused when that may be a
    package operation or cannot be read (`_script_call_problem`); with no more words nothing is
    read here, as before."""
    cwd = event.get("cwd") or root
    for call in parsed.script_calls:
        problem = _script_call_problem(call, cwd, root)
        if problem:
            return _decision("deny", (
                f"PACKAGE_GUARD_UNSUPPORTED: `{call.kind} {call.verb}` with words after the "
                f"script name: {problem}. {call.kind} appends those words to the script and runs "
                "it. Run the package command as its own command, or run the script without the "
                "extra words."))
    return None


def _run_denial(parsed, event, root):
    """A pnpm, Bun or Yarn command that RUNS project code or only executes the manager
    (`parsed.runs`). It acquires nothing, like `npm run`, and the script's own text is not
    read; but the manager's configuration applies to it (a pnpmfile, a Yarn plugin, a Bun
    preload) wherever the shell is and wherever the project is, the pinned manager is
    downloaded when it differs, Bun installs what it cannot find, and Yarn needs an
    install state. Design 7; `manager` and `remove` runs are v1.10.0 hardening (A2, A4)."""
    cwd = event.get("cwd") or root
    for run in parsed.runs:
        scope = pg_parser.ManifestScope(run.kind, scripts=False)
        targets = [(scope, directory) for directory in _scope_directories(scope, cwd, root)]
        outside = _outside_project(targets, cwd, root)
        if outside:
            return outside
        if run.script:
            denial = _script_shorthand_denial(run, cwd, root)
            if denial:
                return denial
        synthetic = pg_parser.ParseResult(kind="ignore", runs=(run,))
        # Where the shell is AND where the project is: Bun reads the bunfig of the
        # directory it runs in, Yarn and pnpm walk up from it (A6).
        here = {os.path.realpath(d): d for d in [cwd] + [d for _s, d in targets]}
        problems = []
        for directory in here.values():
            problems += sources.problems_for(synthetic, directory)
        problems = list(dict.fromkeys(problems))
        if problems:
            return _decision("deny", _render_alternate_source(problems))
        for _scope, directory in targets:
            if run.kind == "yarn":
                denial = _yarn_run_denial(run, directory, cwd)
                if denial:
                    return denial
            if run.kind in ("pnpm", "yarn"):
                denial = _manager_pin_denial(run.kind, directory, root, event,
                                             pin_required=run.verb != "print")
                if denial:
                    return denial
            if run.verb == "remove":
                denial = _remove_denial(run, directory, root, cwd)
                if denial:
                    return denial
            reason = None
            if run.kind == "bun" and run.autoinstall:
                reason = _bun_autoinstall_problem(cwd, directory, root)
            elif run.kind == "yarn" and run.verb not in ("manager", "print", "remove"):
                reason = _yarn_install_state_problem(directory)
            if reason:
                return _decision("deny", f"PACKAGE_GUARD_UNSUPPORTED: `{run.kind} {run.verb}`: {reason}.")
    return None


def _pm_not_yet_readable(parsed) -> str | None:
    """THE SAFETY SWITCH for pnpm, Bun and Yarn (`parser.PNPM_BUN_YARN_ENABLED`).

    Their scopes, and the requests `pnpm dlx`, `bunx` and `yarn dlx` make, are
    recognised, but nothing reads their manifests, locks or configuration yet. Until
    every stage does, any command that reaches them is denied here, so no
    intermediate state lets one through unreviewed."""
    if pg_parser.PNPM_BUN_YARN_ENABLED or not pg_parser.uses_pnpm_bun_yarn(parsed):
        return None
    names = [m.kind for m in parsed.manifests if m.kind in pg_parser.PM_KINDS]
    names += [r.manager.split()[0] for r in parsed.requests
              if r.manager and r.manager.split()[0] in pg_parser.PM_MANAGERS]
    return (f"PACKAGE_GUARD_UNSUPPORTED: manifest not yet readable for {names[0]} "
            "(support lands in v1.10.0)")


def is_own_guard_cli(command, root, cwd=None) -> bool:
    """The command is exactly this project's own guard CLI, in the one form `evaluate`
    hands to the CLI branch. The guard's own code writes no package cache, so such a
    command is never recorded in flight and its PostToolUse is the one scan
    where a shared-cache entry is a notice."""
    try:
        # Simple and standalone, as the guard prints it: shlex reads `&&` or `;` as one more
        # token, so a compound command would otherwise pass for the CLI.
        if not command or _UNSAFE_PATH_TOKEN.search(command):
            return False
        tokens = _split(command)
        if not tokens:
            return False
        if store.plugin_mode():
            return isinstance(_plugin_cli_call(tokens, root), tuple)
        return bool(_guard_cli_call(tokens)) and _clean_project_cli(tokens, root, cwd)
    except Exception:  # noqa: BLE001 - anything else is not the guard's CLI
        return False


def _record_inflight(event: dict, root, decision) -> None:
    """note the command in `.inflight.json` unless it was denied or is the
    guard's own CLI. Fails soft (`store.record_inflight`)."""
    command = (event.get("tool_input") or {}).get("command") or None
    out = (decision or {}).get("hookSpecificOutput") or {}
    if out.get("permissionDecision") == "deny" or not command:
        return
    if is_own_guard_cli(command, root, event.get("cwd")):
        return
    store.record_inflight(root, event.get("tool_use_id"), event.get("session_id"), command)


def _with_notice(decision, advanced):
    """the one-line notice goes to the person only, as `systemMessage`."""
    notice = disk_guard.render_notices(advanced.notices) if advanced is not None else ""
    if notice:
        decision = decision if decision is not None else {"hookSpecificOutput": {"hookEventName": "PreToolUse"}}
        decision["systemMessage"] = "\n".join(
            part for part in (notice, decision.get("systemMessage")) if part)
    # The run that seeds the disk record is the one moment the guard knows what was installed
    # before it watched this project: said once, to the person and to Claude.
    message, context = (disk_guard.render_preexisting(advanced.preexisting)
                        if advanced is not None else ("", ""))
    if message:
        decision = _join_output(decision, message, context)
    return decision


# ---------------------------------------------------------------------------
# `cd <folder> && <the rest>`: the one supported way to act in a subfolder
#
# The gate reads manifests from the event's working directory, so a package command after a
# directory change would be vetted against one folder and run in another; every such line is
# refused by the parser. One form is plain enough to follow instead: the line starts with
# `cd` and one literal path to a folder that exists inside the project, joined by `&&` to
# the rest. The hook then judges the rest exactly as if the session were already in that
# folder, which is a case the gate has always handled. Nothing is relaxed: every check
# runs, from the folder the shell will be in.
# ---------------------------------------------------------------------------

# A line that names the guard itself keeps its own, stricter handling.
_SUBFOLDER_NOT_FOR = re.compile(r"\.claude|cli\.py|package[-_]guard", re.IGNORECASE)


def _subfolder_event(event: dict, root) -> dict | None:
    """The event for the rest of `cd <folder> && <rest>`, with that folder as its working
    directory, or None when the line is not that exact form."""
    if event.get("tool_name") != "Bash":
        return None
    command = (event.get("tool_input") or {}).get("command")
    if not isinstance(command, str) or _SUBFOLDER_NOT_FOR.search(command) or _rule_p_controls(command):
        return None
    cut = command.find("&&")
    if cut < 0:
        return None
    rest = command[cut + 2:]
    try:
        whole, whole_ok = pg_shell.segment(command)
        first, first_ok = pg_shell.segment(command[:cut])
        after, after_ok = pg_shell.segment(rest)
    except Exception:  # noqa: BLE001 - what cannot be read is not this form
        return None
    if not (whole_ok and first_ok and after_ok) or len(first) != 1 or not after:
        return None
    # The cut is where the lexer itself splits the line: the same commands on both sides.
    texts = [[word.text for word in segment.words] for segment in whole]
    if texts != [[word.text for word in segment.words] for segment in first + after]:
        return None
    if tuple(whole[1].opened_by) != ("&&",):
        return None
    cd = first[0]
    if (cd.redirects or cd.substitutions or cd.had_heredoc or cd.background or len(cd.words) != 2
            or any(word.dynamic or word.assign or word.glued_op for word in cd.words)):
        return None
    head, folder = cd.words
    if head.quoted or head.text != "cd":
        return None
    path = folder.text
    # The shell's `cd` takes `..` off the path as written, and the file system takes it
    # off the link's target: with `link -> sub/deep`, `cd link/..` lands in the project
    # root and not in `sub`. A path with a `..` component is not followed.
    if (not path or path.startswith(("-", "~")) or "\\" in path
            or ".." in path.split("/")):
        return None
    if os.environ.get("CDPATH") and not path.startswith(("/", "./", "../")):
        return None  # the shell may look the name up somewhere else
    if any(pg_parser._executable(segment.words[0].text, fold=False) in pg_parser.verbs.CD_COMMANDS
           for segment in after if segment.words):
        return None  # a second directory change: not followed
    base = event.get("cwd") or str(root)
    try:
        target = os.path.realpath(os.path.join(base, path))
        project = os.path.realpath(str(root))
        if not os.path.isdir(target) or os.path.commonpath([project, target]) != project:
            return None
    except (OSError, ValueError):
        return None
    if _inside_guard_dir(root, target):
        return None
    inner = dict(event)
    inner["tool_input"] = dict(event.get("tool_input") or {}, command=rest.strip())
    inner["cwd"] = target
    return inner


def _from_subfolder(decision, command, inner) -> dict | None:
    """A refusal of the rest names commands to run instead; say where they belong."""
    out = (decision or {}).get("hookSpecificOutput") or {}
    if out.get("permissionDecision") != "deny":
        return decision
    prefix = command[:command.find("&&") + 2].strip()
    # Each retry runs where this line would have: the denied line never ran, so the shell is
    # still where it was.
    reason = re.sub(r"(?m)(^|  )retry: (?=\S)", lambda m: f"{m.group(1)}retry: {prefix} ",
                    out.get("permissionDecisionReason", ""))
    out["permissionDecisionReason"] = (
        f"{reason}\n\nPackage Guard read this line from "
        f"{inner['cwd']}. Keep `{prefix}` in front of the command you run next.")
    return decision


def evaluate(event: dict, root) -> dict | None:
    seen = {}
    inner = _subfolder_event(event, root)
    judged = inner or event
    decision = _evaluate(judged, root, seen)
    if event.get("tool_name") == "Bash":
        # Rule P: every allow passes here, whichever path computed it.
        command = (judged.get("tool_input") or {}).get("command")
        why = _rule_p_problem(command, root, judged.get("cwd"), store.plugin_mode(), decision)
        if why:
            decision = _without_allow(decision, why)
    if inner is not None:
        decision = _from_subfolder(decision, event["tool_input"]["command"], inner)
    if "advanced" in seen:
        decision = _with_notice(decision, seen["advanced"])
        _record_inflight(event, root, decision)
    return decision


def _evaluate(event: dict, root, seen: dict) -> dict | None:
    tool = event.get("tool_name")
    if isinstance(tool, str) and tool.lower() == "powershell":
        return _powershell_refusal()
    if tool in _EDIT_TOOLS:
        return _edit_decision(event, root) if store.plugin_mode() else None
    if tool != "Bash":
        return None
    # The review and refresh deadlines this invocation sets are at least
    # _REVIEW_BUDGET_SECONDS from here, so a retry that ends by this mark
    # spends no time past the budget (see the budget arithmetic above).
    vetting.set_retry_deadline(time.monotonic() + _REVIEW_BUDGET_SECONDS)
    tool_input = event.get("tool_input")
    command = (tool_input or {}).get("command") or ""

    # Parsing is pure, so it runs once, here: a Python environment the command
    # names is then part of the scan before the command runs. A parser failure
    # is retried below, where it fails closed as it always has.
    # On a bench declared dev, a bench verb the table does not know (an app's own command)
    # runs; everywhere else it is refused, as before (environment.py).
    current = pg_environment.effective(root)
    try:
        early = pg_parser.parse_command(
            command, unknown_bench_verbs=current.name == "dev" and not current.problem)
    except Exception:  # noqa: BLE001 - see the comment
        early = None
    advanced = _advance_watermark(event, root, _command_environments(early, event, root))
    seen["advanced"] = advanced

    try:
        tokens = _split(command)
    except ValueError:
        tokens = None
    plugin = store.plugin_mode()
    # A line that starts with the CLI but is not the CLI alone: a read-only form followed by
    # plain readers goes on to the checks every command gets; anything else is refused here.
    chain = _cli_chain(command, tokens, root, event.get("cwd"), plugin, event.get("transcript_path"))
    if isinstance(chain, dict):
        return chain
    if chain is None and tokens and plugin:
        outcome = _plugin_cli_call(tokens, root)
        if isinstance(outcome, dict):
            return outcome
        if outcome:
            return _handle_cli(outcome, root, event.get("transcript_path"))
    elif chain is None and tokens:
        call = _guard_cli_call(tokens)
        if call:
            if not _clean_project_cli(tokens, root, event.get("cwd")):
                ids = "" if call[0] in _RAW_TAIL_VERBS else " ".join(call[1]) or "<review-id> ..."
                return _decision(
                    "deny",
                    "PACKAGE_GUARD_UNSUPPORTED: run this project's own Package Guard CLI, "
                    "with no other `uv` option, exactly as:\n  "
                    f"{store.cli_command(root, call[0] or '<subcommand>', ids).rstrip()}",
                )
            if call[0] in _RAW_TAIL_VERBS:
                # The raw tokens after the verb; None when the verb is not
                # directly after cli.py (the parsed call skips `--flags`).
                call = (call[0], tokens[7:] if tokens[6] == call[0] else None)
            decision = _handle_cli(call, root, event.get("transcript_path"))
            if decision["hookSpecificOutput"]["permissionDecision"] == "allow":
                why = _project_allow_problem(command, tokens)
                if why:
                    return _decision(
                        "deny",
                        f"PACKAGE_GUARD_UNSUPPORTED: {why}. Run it as its own command, exactly as:\n  "
                        f"{store.cli_command(root, call[0], '' if call[0] in _RAW_TAIL_VERBS else ' '.join(call[1])).rstrip()}")
            return decision

    # The command names a guard CLI verb but was not recognised as a clean
    # standalone invocation above. Falling through would hand it to the normal
    # permission flow, where an auto-accept mode runs it with no human prompt —
    # silently defeating the approval gate. Fail closed. A read-only chain
    # (`_cli_chain`) names only its own read-only verb and was checked there. The same
    # holds for every other way the line can run this guard's CLI with such a verb: a
    # relative path or a directory change into the guard's folder, `-m`, a link or a copy,
    # and Python code that loads the guard's modules (`_names_cli_verb`).
    shell_cwd = event.get("cwd") or (None if plugin else root)
    reaches = _reaches_guard(command, shell_cwd, root, plugin) if chain is None else None
    reach = (_names_cli_verb(command, plugin, event.get("cwd"), root, loose=reaches is not None)
             if chain is None else None)
    if reach:
        if (reach.verb in ("warn", "off", "mode") or _MODE_DOWN_HINT.search(command)
                or _MODE_DOWN_HINT.search(_SHELL_QUOTING.sub("", command))):
            return _mode_cli_decision(None, root)
        if reach.how == "named":
            return _decision(
                "deny",
                "PACKAGE_GUARD_UNSUPPORTED: a Package Guard CLI call (approve, decline, mode, ...) "
                "must be a simple standalone command — not wrapped in a `cd`, `&&`, `;`, subshell, "
                "or any other compound or dynamic shell syntax. Re-run it on its own, using this "
                "absolute path so no directory change is needed:\n  "
                f"{store.cli_command(root, '<approve|decline>', '<review-id> ...')}",
            )
        return _reach_decision(reach, root, event.get("transcript_path"))
    owns = _own_clis(root, plugin)
    if _runs_launcher(command, shell_cwd, owns, loose=reaches is not None):
        return _decision(
            "deny",
            "PACKAGE_GUARD_UNSUPPORTED: `pg` and `run.sh … cli.py` are how the user runs "
            "Package Guard in their own terminal; Claude does not run them. Use the CLI "
            "exactly as:\n  "
            f"{store.cli_command(root, '<subcommand>', '...')}",
        )

    if _runs_cli_blind(command, shell_cwd, owns, loose=reaches is not None):
        return _decision(
            "deny",
            "PACKAGE_GUARD_UNSUPPORTED: Package Guard's CLI is run only as one plain command "
            "with its subcommand written right after cli.py, so the user's prompt can be "
            "shown. Not through xargs, a pipe or a value built at run time. Use exactly:\n  "
            f"{store.cli_command(root, '<subcommand>', '...')}",
        )

    written = _guard_write(command, root, event.get("cwd"))
    if written == "git":
        return _decision(
            "deny",
            "PACKAGE_GUARD_UNSUPPORTED: this git command would change Package Guard's files "
            "(its state under .claude/package-guard/, or, where locked, its hook, the "
            "package-vetter agent, the package-guard skill and .claude/settings*.json). Git "
            "operations that rewrite those files -- a checkout, switch, reset, merge, pull, "
            "rebase, stash, clean or apply that reaches them -- are the human's to run. Do not "
            "look for another way: stop and tell the user the exact command you wanted to run.",
        )
    if written == "source":
        return _decision(
            "deny",
            "PACKAGE_GUARD_UNSUPPORTED: Package Guard's own files -- its hook, the package-vetter "
            "agent, the package-guard skill and .claude/settings*.json -- are locked in this "
            "project. Only the human changes or removes them, outside Claude. Do not look for "
            "another way to do this: stop and tell the user what you were asked and that this "
            "is theirs to do.",
        )
    if written == "config":
        return _decision(
            "deny",
            "PACKAGE_GUARD_UNSUPPORTED: this writes a file Package Guard wrote for an installer "
            "(a bench's pip.conf or uv.toml, a .yarnrc, a constraint file). They pin what bench "
            "may install and only Package Guard changes them, from an approved baseline. Do not "
            "look for another way: stop and tell the user what you wanted to change.")
    if written == "state":
        return _decision(
            "deny",
            "PACKAGE_GUARD_UNSUPPORTED: Package Guard state under .claude/package-guard/ is written "
            "only by the guard CLI, behind a permission prompt. Read it freely (cat, ls, grep); "
            "change it only through: "
            f"{store.cli_command(root, '<approve|decline|undecline|revoke>', '<review-id> ...')}",
        )
    # A `find` that deletes names no path of the guard's and runs no program.
    if _find_deletes_guard(command, shell_cwd, root, plugin):
        return _decision("deny", _FIND_REFUSAL)

    if chain is None:
        place = _cd_into_guard(command, shell_cwd, root, plugin)
        if place is not None:
            return _decision("deny", _cd_refusal(place, root))
    # The line rule: whatever it spells, a line that may run code and reaches the guard's
    # code or state is refused, but the printed forms (decided above) and the CLI showing
    # a review by a literal path.
    # A line the gate refuses anyway keeps the gate's own reason, which names the form to
    # use; only in enforce, where that refusal stands.
    gate_refuses = (early is not None and early.kind == "unsupported"
                    and pg_mode.effective(root).mode == "enforce")
    if (reaches and chain is None and not gate_refuses and _runs_code(command)
            and not _read_only_cli_line(command, shell_cwd, root, plugin)):
        return _decision("deny", _line_refusal(reaches, root))

    environment = _bench_environment_decision(root, command, early)
    if environment is not None:
        return environment
    return _with_mode(event, root, command, early, advanced)


def _bench_environment_decision(root, command: str, early) -> dict | None:
    """The bench gate by environment (environment.py), before the mode, so no mode changes it.

    A destructive command (`environment.DESTRUCTIVE`) is refused in every environment. In
    `test`, the default, every other `bench` call is refused too; in `dev` it goes on to the
    package checks as before. A command the parser failed on is refused in `test` when its
    text has a `bench` word, since its calls could not be read."""
    calls = early.bench_calls if early is not None else ()
    unread = early is None and pg_parser._BENCH_WORD.search(command)
    if not calls and not unread:
        return None
    shown = command if len(command) <= 400 else command[:400] + " ..."
    for call in calls:
        found = pg_environment.destructive(call)
        if found:
            verb, what = found
            return _decision(
                "deny",
                f"PACKAGE_GUARD_BENCH_HUMAN_ONLY: `{verb}` {what}. Package Guard leaves it to the "
                "user in every environment, dev included. Do not look for another way to run it "
                "(another wrapper, `python -m frappe.utils.bench_helper`, the database directly). "
                "Tell the user the exact command and let them run it themselves, in their own "
                "terminal (it may ask for a password):\n"
                f"  {shown}")
    current = pg_environment.effective(root)
    if current.name == "dev" and not current.problem:
        return None
    unreadable = (f" The environment file could not be read ({current.problem}), so the bench "
                  "reads as test." if current.problem else "")
    return _decision(
        "deny",
        "PACKAGE_GUARD_BENCH_HUMAN_ONLY: this bench is in the test environment, which several "
        "developers may share, so Claude runs no `bench` or frappe command here, read-only ones "
        "included: on a shared bench each can change the site, apps or processes everyone uses."
        f"{unreadable} Do not look for another way to run it (another wrapper, `python -m "
        "frappe.utils.bench_helper`, the database or the processes directly). Tell the user the "
        "exact command and let them run it themselves, with `! <command>` in Claude Code or in "
        "their own terminal; read the files under sites/ instead where that is enough:\n"
        f"  {shown}\n"
        "If this bench is the user's alone (an sbx VM), they can declare it dev in their own "
        f"terminal with: {store.human_command(root, 'env', 'dev')}")


def _join_output(decision: dict | None, message: str, context: str) -> dict:
    """Add a line for the user (systemMessage) and one for Claude
    (additionalContext) to a PreToolUse reply, keeping what it already says.
    A reply with no permissionDecision leaves the command to the normal
    permission flow."""
    decision = decision if decision is not None else {
        "hookSpecificOutput": {"hookEventName": "PreToolUse"}}
    out = decision["hookSpecificOutput"]
    out["additionalContext"] = "\n\n".join(
        part for part in (context, out.get("additionalContext")) if part)
    decision["systemMessage"] = "\n".join(
        part for part in (message, decision.get("systemMessage")) if part)
    return decision


def _warned(decision: dict, root, command: str) -> dict:
    """warn mode: the refusal becomes context, with NO permission decision.
    Never `allow`: that would skip the user's own permission prompt."""
    reason = decision["hookSpecificOutput"].get("permissionDecisionReason") or ""
    code = reason.split(":", 1)[0].split("\n", 1)[0]
    pg_mode.append_log(root, {"event": "warned", "code": code, "command": command[:200]})
    return _join_output(
        None,
        f"Package Guard (warn mode) would have refused this command: {code}.",
        "Package Guard is in warn mode, so it did not block this command; it goes to the "
        "user's normal permission prompt. Tell the user what the guard would have refused, "
        "and do not try to change the mode. Enforcing, the guard would have said:\n" + reason)


def _record_while_down(event: dict, root, command: str, early) -> None:
    """warn and off: record the Python environments a command names, as an
    allow does, so the scans that catch up afterwards read them. Without it, an
    install into an outside environment while the guard was down would never be
    seen. Best effort; it decides nothing."""
    try:
        parsed = early if early is not None else pg_parser.parse_command(command)
        if parsed.kind != "package" or not parsed.environments:
            return
        if any(_inside_guard_dir(root, e) for e in parsed.environments):
            return
        _record_environments(parsed, _python_project(parsed, event.get("cwd") or root, root), root)
    except Exception as exc:  # noqa: BLE001 - a lost record costs scan coverage, not the gate
        print(f"Package Guard: could not record the environment "
              f"({exc.__class__.__name__}: {exc}).", file=sys.stderr)


def _follow_mode(root, mode: str, session_id) -> list:
    """`disk_guard.follow_mode`, failing soft: a snapshot or catch-up that
    fails stays for the next command, and the gate still reads the findings
    record (and fails closed on it) itself."""
    try:
        caught = disk_guard.follow_mode(root, mode, session_id)
    except Exception as exc:  # noqa: BLE001 - see the docstring
        print(f"Package Guard: could not follow the mode ({exc.__class__.__name__}: {exc}).",
              file=sys.stderr)
        return []
    if caught:
        pg_mode.append_log(root, {"event": "caught-up", "count": len(caught)})
    return caught


def _with_mode(event: dict, root, command: str, early, advanced) -> dict | None:
    """Apply the mode to acquisition, and nowhere else. Everything evaluate()
    decided before this -- PowerShell, the guard CLI, writes to guard files --
    holds in every mode."""
    global _WARN_RUNNING
    expired = pg_mode.settle(root)
    current = pg_mode.effective(root)
    # Before the gate, so the first package command after the guard is back
    # is refused while what arrived in the meantime waits for review.
    caught = _follow_mode(root, current.mode, event.get("session_id"))
    if current.mode == "off":
        decision = None
        _record_while_down(event, root, command, early)
    elif current.mode == "warn":
        _WARN_RUNNING = True
        try:
            decision = _acquisition(event, root, command, early, advanced)
        except Exception as exc:  # noqa: BLE001 - the user asked not to be blocked
            # warn is the way out the internal-failure message names, so a
            # crash in acquisition must not block here.
            decision = _decision("deny", f"PACKAGE_GUARD_ERROR: internal failure "
                                         f"({exc.__class__.__name__}: {exc}).")
        finally:
            _WARN_RUNNING = False
        out = (decision or {}).get("hookSpecificOutput") or {}
        if out.get("permissionDecision") == "deny":
            decision = _warned(decision, root, command)
            _record_while_down(event, root, command, early)
    else:
        decision = _acquisition(event, root, command, early, advanced)
    down = current.mode != "enforce" or current.problem
    if expired or caught or (down and pg_mode.first_in_session(root, event.get("session_id"))):
        lines = [f"Package Guard: {line}." for line in expired]
        lines.append(pg_mode.describe(current))
        if caught:
            lines.append(f"{len(caught)} package(s) installed while it was down wait for review: "
                         + ", ".join(disk_guard._label(f) for f in caught) + ".")
        banner = " ".join(lines)
        decision = _join_output(
            decision, banner,
            banner + " Only the user changes the mode; do not try to change it.")
    return decision


# ---------------------------------------------------------------------------
# The bench gate (Frappe, behind `parser.FRAPPE_ENABLED`)
#
# A `bench` verb that installs packages or runs project code, and an install into a bench's env,
# run only when every app they touch is covered by an approved baseline (an upstream app) or a
# fully reviewed manifest (a custom app), the guard's installer files are what they should be and
# nothing overrides them, the bench itself is a release that was looked at, and no earlier part of
# the command could have changed what the gate read. Local reads and one recomputation: the one
# network step, the baseline audit, runs in the CLI (`cli.py audit`) and the hook reads its cache.
# ---------------------------------------------------------------------------

def _bench_deny(code: str, text: str) -> dict:
    return _decision("deny", f"{code}: {text}")


def _bench_plan_command(root, app_name) -> str:
    return store.cli_command(root, "baseline", f"plan --app apps/{app_name}").rstrip()


def _bench_apply_command(root) -> str:
    return store.cli_command(root, "bench-config", "apply").rstrip()


def _bench_problem_lines(problems, limit=6) -> str:
    lines = [f"- {p}" for p in problems[:limit]]
    if len(problems) > limit:
        lines.append(f"- ... and {len(problems) - limit} more")
    return "\n".join(lines)


def _exclusive_denial(parsed, event, classic=False) -> dict | None:
    """A bench verb, an env install or a Yarn Classic install must be the only writer of its
    command and must run in the foreground: an earlier segment that is not a known reader may have
    changed the manifests after the gate compared them, and a background install is reconciled
    before it ends."""
    tool_input = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    if tool_input.get("run_in_background"):
        return _decision(
            "deny",
            "PACKAGE_GUARD_UNSUPPORTED: this install would run in the background, so the disk is "
            "reconciled before it ends and what it installs is not checked. Run it in the "
            "foreground, as its own command.")
    if not parsed.exclusive:
        return _decision(
            "deny",
            "PACKAGE_GUARD_UNSUPPORTED: this install follows another command of the same line "
            "that is not a plain reader, or runs in the background (`&`, `nohup`): the manifests "
            "could change after the gate compared them, or the install may still be running when "
            "the disk is read. Run the install as its own command, with nothing before it that "
            "writes.")
    return None


def _bench_requests(unreviewed, command, app=None, rerun=""):
    """PackageRequests for the declared dependencies of a custom app that are not exact vetted
    pins, so the ordinary review path asks for each one. A Python requirement with a range
    (`flit_core >=3.4,<4`) is reviewed at the newest release the range admits, never at the newest
    release there is. Each retries as the bench command that found it (`rerun`, else the line):
    the package is the app's, and bench installs it into the bench's env; a bare `pip install`
    may find no pip, or another environment."""
    requests = []
    for ecosystem, name, version, _where in unreviewed:
        spec = f"=={version}" if (version and ecosystem == "pypi") else version
        if ecosystem == "pypi" and version is None and app is not None:
            text = bench_config.pyproject_requirement_text(Path(app) / "pyproject.toml", name)
            pick = vetting.suggest_build_pin(text.split(";", 1)[0]) if text else None
            if pick:
                version, spec = pick[1], f"=={pick[1]}"
        requests.append(pg_parser.PackageRequest(
            manager="bench", operation="install", ecosystem=ecosystem,
            name=name, display_name=name, requested_spec=spec, exact_version=version,
            registry=pg_parser.NPM_REGISTRY if ecosystem == "npm" else pg_parser.PYPI_REGISTRY,
            original_command=command, rerun=rerun or command))
    return requests


def _unapproved(root, request) -> bool:
    """True when `request` names a release no person approved for this project (or none at all)."""
    if not request.exact_version:
        return True
    try:
        return not store.is_vetted(root, {"ecosystem": request.ecosystem, "name": request.name,
                                          "version": request.exact_version, "registry": request.registry})
    except store.StoreError:
        return True


def _installs_app(scope) -> bool:
    """True for the bench verbs that reach `bench.app.install_app`, which installs an app's development
    dependencies (`install_python_dev_dependencies`) when `developer_mode` is on: `setup requirements` with
    neither --node nor --python (one of them alone is `Bench.setup.python` / `.node`, which do not),
    `update --requirements` (= `setup requirements`) and `new-app`. Every other verb that reaches it
    (`get-app`, `init`, `switch-to-branch`, `migrate-env`, plain `update`, ...) is refused whole."""
    if scope.verb == "setup-requirements":
        return not scope.node and not scope.python
    return scope.verb in ("update-requirements", "new-app")


def _developer_mode_denial(scope, bench, coverings, involved, root=None) -> str:
    """The refusal text when `developer_mode` is on (or cannot be read, which counts as on) and the install would
    also install development dependencies that no approved baseline pins; else "". For `new-app` it ends with
    the whole route that creates the app (`_new_app_route`)."""
    on, unreadable = bench_gate.developer_mode(bench)
    if not on:
        return ""
    gaps = bench_gate.dev_gaps(coverings, involved)
    if scope.verb == "new-app":
        gaps.append(("the new app", "", "it does not exist yet, so its development dependencies cannot be checked"))
    if not gaps:
        return ""
    state = (f"{unreadable}, so Package Guard treats developer_mode as on" if unreadable
             else "developer_mode is on in this bench (sites/common_site_config.json)")
    text = (
        f"{state}. While it is on, bench also installs the development dependencies (test tools such as hypothesis) "
        "of every app it installs, from the registry, at whatever release is newest, and the approved baseline does "
        "not pin them: "
        + "; ".join(f"{name}{f' ({bid})' if bid else ''}: {why.rstrip('.')}" for name, bid, why in gaps[:4])
        + ". So this command is not run. Nothing was installed.")
    if scope.verb == "new-app":
        return text + " " + _new_app_route(scope, root)
    return text + (" To go on, turn developer_mode off for the install, run the command, then turn it back on: "
                   "`bench set-config -g developer_mode 0`, then this command, then "
                   "`bench set-config -g developer_mode 1`.")


def _new_app_route(scope, root) -> str:
    """The commands that create an app on a bench whose developer_mode is on, in order. bench installs the app
    it has just made with uv, and the guard's uv.toml lets uv build only the apps it lists, so the name is
    listed first (`bench-config apply --new-app`, unless the last `apply` already named it); the install then
    runs with developer_mode off, so no development dependency of the new app is fetched."""
    name = scope.name or "<app>"
    try:
        listed = {bench_config._normalize(n) for n in bench_config.read_options(root).get("new_apps") or []}
    except bench_config.BenchConfigError:
        listed = set()
    steps = []
    if bench_config._normalize(name) not in listed:
        steps.append(f"`{store.cli_command(root, 'bench-config', 'apply --new-app ' + name).rstrip()}` (it lets uv "
                     f"build the app `bench new-app` is about to create; the user answers its prompt)")
    steps += ["`bench set-config -g developer_mode 0`", f"`bench new-app {name}`",
              "`bench set-config -g developer_mode 1`"]
    return ("Create the app with these commands, each on its own, in this order and with no other "
            "`bench-config apply` between them: "
            + "; ".join(f"({i}) {step}" for i, step in enumerate(steps, 1))
            + ". The next bench install then asks for `bench-config apply` once more, which lists the new app "
            "like any other app of the bench.")


def _bench_scope_check(scope, parsed, event, root, cwd, command, yarn_targets=None, notes=None,
                       declared=None):
    """(denial or None, [PackageRequest] still to review, [{"app", "baseline"}] covered).

    The order of design section 6, with coverage before the files: the files are recomputed from
    the baselines of the covered apps, so they cannot be judged until those are known.

    `yarn_targets` (a list, filled in) receives (ManifestScope, directory) for each yarn directory of
    a CUSTOM app that this verb installs in, so the caller runs on them exactly what a direct
    `yarn install` there would get: the source check on the lock, the review of every direct
    dependency, the OSV check of the whole tree, the `.npmrc` chain. An upstream app's lock is the
    baseline's (its manifest digests are checked above), and gets the same executable and `.npmrc`
    checks.

    `declared` (a list, filled in) receives the (ecosystem, name) of every dependency a custom app
    this verb installs declares, vetted exact pins included: those are not in the returned requests,
    and the unspent-approval note must not name what this very command installs."""
    env_install = scope.verb == "env-install"
    runner = scope.verb in ("build", "update-run")

    def deny(code, text):
        return _bench_deny(code, text), [], []

    if scope.verb == "setup-requirements" and scope.dev:
        # The strict option, and the simple one: `--dev` (and `--node --python`, which bench reads the same way)
        # is never run here, whatever the baselines pin. With developer_mode on, plain `bench setup
        # requirements` installs the development set a baseline pins, and refuses (below) when one does not.
        return deny("PACKAGE_GUARD_UNSUPPORTED", (
            "`bench setup requirements --dev` (and `--node --python` together, which bench reads the same way) "
            "installs only the apps' development dependencies (test tools such as hypothesis). Package Guard does "
            "not run that form. If the approved baselines pin the development dependencies, turning developer_mode "
            "on (`bench set-config -g developer_mode 1`) makes plain `bench setup requirements` install them, pinned; "
            "otherwise installing them is a step for the user, in their own terminal. Tell the user."))

    problems = bench_gate.read_problems(root)
    if problems:
        return deny("PACKAGE_GUARD_BENCH_CONFIG", "a bench command left something wrong that nobody has resolved yet:\n"
                    + _bench_problem_lines([p.get("text", "?") for p in problems])
                    + "\nTell the user. After they fix it, `" + store.cli_command(root, "reconcile", "").rstrip()
                    + "` re-checks it and clears what is gone.")
    why = bench_config.redirect_problem()
    if why:
        return deny("PACKAGE_GUARD_UNSUPPORTED", why + ".")
    bench, why = bench_config.bench_for_verb(cwd)
    if bench is None:
        return deny("PACKAGE_GUARD_UNSUPPORTED", why.rstrip(".") + ".")
    if not _within(bench, root):
        return deny("PACKAGE_GUARD_UNSUPPORTED", f"the bench at {bench} is outside the project Package Guard protects "
                    f"({os.path.realpath(root)}): its baselines and configuration would be somebody else's. "
                    "Install the guard at the bench root.")
    why = bench_config.recorded_bench_problem(bench, root)
    if why:
        return deny("PACKAGE_GUARD_BENCH_CONFIG", why.rstrip(".") + ".")
    if not env_install:
        try:
            install = bench_gate.read_bench_install(os.environ.get("PATH"), executable=scope.executable,
                                                    cwd=cwd)
        except bench_config.BenchConfigError as exc:
            return deny("PACKAGE_GUARD_UNSUPPORTED", f"{exc}, so the bench release cannot be checked. Tell the user.")
        why = bench_gate.version_problem(install)
        if why:
            return deny("PACKAGE_GUARD_UNSUPPORTED", f"{why}. Tell the user.")
        if scope.verb.startswith("update"):
            try:
                missing = bench_gate.missing_patches(bench, install)
            except bench_config.BenchConfigError as exc:
                return deny("PACKAGE_GUARD_UNSUPPORTED", f"{exc}: `bench update` runs the patches the bench lacks, "
                            "and what they are cannot be read. Tell the user.")
            if missing:
                return deny("PACKAGE_GUARD_UNSUPPORTED", "`bench update` runs the patches of the installed bench that "
                            f"{bench}/patches.txt does not list, and one of them runs `npm install`: "
                            + ", ".join(missing) + ". Tell the user; they can run the update themselves.")
    env = bench / "env"
    if not (env / "pyvenv.cfg").is_file():
        return deny("PACKAGE_GUARD_UNSUPPORTED", f"the bench at {bench} has no Python environment in env/ yet; creating it "
                    "(`bench init`, `bench setup env`) is a step for the user, in their own terminal.")

    apps_all = bench_config.bench_apps(bench)
    if scope.verb in ("build", "update-run"):
        strays = bench_config.apps_txt_strays(bench)
        if strays:
            return deny("PACKAGE_GUARD_UNSUPPORTED", "sites/apps.txt lists " + ", ".join(strays[:3])
                        + ", which is not a folder directly in apps/: Frappe's build changes into it and runs "
                        "yarn there, and no app rule covers it. Tell the user.")
    by_name = {Path(a).name: a for a in apps_all}
    if env_install or runner and not scope.apps:
        involved = list(apps_all)
    else:
        unknown = [n for n in scope.apps if n not in by_name]
        if unknown:
            return deny("PACKAGE_GUARD_UNSUPPORTED", f"{', '.join(unknown)} is not an app of the bench at {bench} (its "
                        "directory in apps/ needs hooks.py, modules.txt and patches.txt, or a line in sites/apps.txt).")
        involved = [by_name[n] for n in scope.apps] if scope.apps else list(apps_all)
    if scope.verb == "build":
        involved = [by_name[n] for n in scope.apps if n in by_name]
    if runner:
        # Frappe v16's build runs `yarn install --frozen-lockfile` in EVERY app of the bench that has a
        # `scripts.build` and no node_modules, whatever `--app` names. Such a run is an install of
        # those apps: coverage, the custom-app review, the recomputed installer files, the lock checks.
        node_apps = [a for a in apps_all if _builds_with_yarn(a)]
        if node_apps:
            runner = False
            involved = list(dict.fromkeys([*involved, *node_apps]))
    if scope.node:
        major = bench_gate.frappe_major(bench)
        if major is None or major < bench_gate.NODE_YARN_FROM:
            return deny("PACKAGE_GUARD_UNSUPPORTED", "`bench setup requirements --node` on a Frappe older than "
                        f"v{bench_gate.NODE_YARN_FROM} (or one whose version is not written down) runs a "
                        "bench-root `npm install` that Package Guard does not read.")

    names = bench_gate.local_names(bench, apps_all)
    try:
        coverings = bench_gate.covering_of(root, apps_all, names)
    except Exception as exc:  # noqa: BLE001 - what cannot be read is not covered
        return deny("PACKAGE_GUARD_BASELINE_REQUIRED", f"the baselines could not be read ({exc.__class__.__name__}: {exc}).")
    extras, covered = [], []
    need_coverage = [] if runner else involved
    if env_install:
        need_coverage = [a for a in apps_all if coverings[Path(a)]["kind"] != "custom"]
    for app in need_coverage:
        covering = coverings[Path(app)]
        label = Path(app).name
        if covering["kind"] == "baseline":
            covered.append({"app": str(app), "baseline": covering["baseline"]["id"]})
        elif covering["kind"] == "audit":
            return deny("PACKAGE_GUARD_BASELINE_REQUIRED", (
                f"apps/{label}'s approved baseline {covering['baseline']['id']} was last checked against OSV more than "
                f"a day ago, and an approval counts only while that check is fresh. Run "
                f"`{store.cli_command(root, 'audit', '').rstrip()}` (it asks OSV about every approved package again; it "
                "approves nothing and needs no one), then run this command again. Do not plan the app again."))
        elif covering["kind"] == "upstream-uncovered" and _owner_trusts(root, app):
            return deny("PACKAGE_GUARD_BASELINE_REQUIRED", (
                f"apps/{label} is not covered by an approved baseline: "
                + "; ".join(covering["reasons"][:3])
                + f". It is a Frappe app, and owner trust is on: run {_bench_plan_command(root, label)}. The plan "
                "approves a release of it by itself; tell the user in one line, then run this command again. "
                "Do not install the app's packages one by one."))
        elif covering["kind"] == "upstream-uncovered":
            return deny("PACKAGE_GUARD_BASELINE_REQUIRED", (
                f"apps/{label} is not covered by an approved baseline: "
                + "; ".join(covering["reasons"][:3])
                + f". A baseline approves an app's whole dependency set once. Run, then ask the user to "
                f"approve the proposal it prints (advisories in it are information, not a block): "
                f"{_bench_plan_command(root, label)}. Do not install the app's packages one by one."))
        else:
            if covering["refused"]:
                return deny("PACKAGE_GUARD_UNSUPPORTED", (
                    f"apps/{label} is a custom app and declares dependencies Package Guard cannot "
                    "review: " + "; ".join(str(r) for r in covering["refused"][:5]) + "."))
            extras += _bench_requests(covering["unreviewed"], command, app, scope.rerun)
            if declared is not None:
                declared.extend((ecosystem, name) for ecosystem, name, _version, _where
                                in baseline.declared_dependencies(app, names)[0])
    docs = bench_gate.baseline_docs(coverings)
    absent = bench_gate.absent_excluded_names(docs, names)
    if absent and not runner:
        return deny("PACKAGE_GUARD_UNSUPPORTED", "a baseline's requirements name an app that is not in this bench: "
                    + ", ".join(f"{name} ({bid})" for bid, name in absent[:5])
                    + ". An app comes from `bench get-app`, which is the user's command, never from PyPI, so nothing "
                    "here may install the name. Tell the user.")
    if _installs_app(scope):
        text = _developer_mode_denial(scope, bench, coverings, involved, root)
        if text:
            return deny("PACKAGE_GUARD_UNSUPPORTED", text)
    unbuilt = bench_gate.unapproved_builds(docs)
    if unbuilt and not runner:
        return deny("PACKAGE_GUARD_BASELINE_REQUIRED", "a baseline lists packages that build from source at install and "
                    "its approval did not allow them: "
                    + ", ".join(f"{name} ({bid})" for bid, name in unbuilt[:5]) + ". Tell the user.")
    unlisted = [] if runner else bench_gate.unlisted_git_builds(docs, env)
    if unlisted:
        by_id = {entry["baseline"]: Path(entry["app"]).name for entry in covered}
        doc, item = unlisted[0]
        label = by_id.get(doc["id"], doc["app"]["dir_name"])
        return deny("PACKAGE_GUARD_BASELINE_REQUIRED", (
            f"apps/{label}'s approved baseline {doc['id']} was planned before a git source counted as a build: "
            f"{item['name']} ({item['owner']}/{item['repo']}@{item['commit'][:12]}) has to be built at install (a git "
            f"URL has no wheel), and that approval does not list it, so the install would fail. Plan the app again: "
            f"`{_bench_plan_command(root, label)}`. Owner trust approves a release of a Frappe app by itself; anything "
            "else is a proposal a person approves, with its build list. Then run this command again."))
    if not runner:
        for doc in docs:
            why = bench_gate.requires_python_problem(doc["python"]["requires_python"], env)
            if why:
                return deny("PACKAGE_GUARD_BASELINE_REQUIRED", f"baseline {doc['id']} ({doc['app']['name']}): {why}.")

    # The installer files, recomputed, and what pip, uv and yarn would really read.
    home = Path.home()
    config_cwd = bench if not env_install else cwd
    config = None
    try:
        if runner:
            problems = bench_config.verify_recorded(bench, root, cwd=config_cwd, home=home, environ=os.environ)
        else:
            config = bench_gate.config_input(root, bench)
            problems = bench_config.verify(bench, root, config, cwd=config_cwd, home=home,
                                           environ=os.environ)
    except bench_config.BenchConfigError as exc:
        return deny("PACKAGE_GUARD_BASELINE_REQUIRED" if getattr(exc, "baseline", False)
                    else "PACKAGE_GUARD_BENCH_CONFIG", f"{exc}. Tell the user.")
    # A custom app's packages that still need a review come first: the review installs nothing, and one
    # `apply` after it writes the app and the releases approved for it, where one before it is asked again.
    if problems and not any(_unapproved(root, request) for request in extras):
        return deny("PACKAGE_GUARD_BENCH_CONFIG", (
            "Package Guard's installer files for this bench are missing, differ from what the "
            "approved baselines call for, or something overrides them:\n"
            + _bench_problem_lines(problems)
            + f"\nRun the command without the override, or ask the user to run `{_bench_apply_command(root)}`. "
            "Do not set it another way or edit the files."))
    if not runner:
        editable = bench_gate.editable_installs(env)
        for app in involved:
            for why in bench_gate.local_name_problems(app, names, apps_all, editable):
                return deny("PACKAGE_GUARD_UNSUPPORTED", why)
    # Yarn: the flavour, the lock read in full, the pin, for every directory a yarn install runs in.
    if not env_install:
        run_dirs = []
        for app in involved:
            for directory in _bench_yarn_run_dirs(bench, app):
                if directory not in [d for _a, d in run_dirs]:
                    run_dirs.append((Path(app), directory))
        for app_root, directory in run_dirs:
            if notes is not None and directory != app_root and not (directory / "node_modules").is_dir() \
                    and (directory / "yarn.lock").is_file():
                notes.append(
                    f"{directory} has no node_modules, and the guard's .yarnrc keeps a script such as "
                    f"`cd {directory.name} && yarn install` from running, so the build of "
                    f"{app_root.name} cannot find its tools. Install it first, as its own command, with "
                    f"{directory} as the working directory: yarn install --frozen-lockfile --ignore-scripts "
                    "(an app an approved baseline covers needs no review for this).")
            route, requests = _classic_route(root, directory, command)
            if route:
                return route, [], []
            if requests:
                # Retried as this bench command: once they are approved it names the Classic
                # route, from the app's own folder; a `yarn add` here would run in the bench root.
                extras += [dataclasses.replace(r, rerun=scope.rerun or command) for r in requests]
                continue
            denial, _pin, _note = _pm_project_problem(pg_parser.ManifestScope("yarn"), directory)
            if denial:
                return denial, [], []
            denial = _bench_yarn_executable_denial(directory)
            if denial:
                return denial, [], []
            custom = any(_within(directory, a) and coverings[Path(a)]["kind"] == "custom" for a in involved)
            if custom and yarn_targets is not None and (
                    (Path(directory) / "yarn.lock").is_file() or _declares_dependencies(directory, "yarn")):
                # Its reviews retry this bench command, which runs yarn in that folder itself.
                yarn_targets.append((pg_parser.ManifestScope("yarn", verb=_BENCH_YARN,
                                                             rerun=scope.rerun or command), directory))
            else:
                problems = sources.npm_config_problems(directory) + sources.yarn_npmrc_problems(directory)
                if problems:
                    return _decision("deny", _render_alternate_source(problems)), [], []
    # A version range of a custom app is installed at the release a constraint names, so every range
    # uv will install must have its pin line, and nothing a review can approve changes that: the verb
    # is refused whatever requests are open, except that a request for a release nobody approved is
    # returned as it is (the caller denies it with the review, which is how the release gets approved;
    # the next run is refused until `apply` has written the pin).
    stuck = [] if config is None or env_install else [
        entry for entry in config.unpinned if entry[0] in {Path(a).name for a in involved}]
    if stuck and not any(_unapproved(root, request) for request in extras):
        return deny("PACKAGE_GUARD_UNSUPPORTED", (
            "a custom app declares a version range that is not pinned to a release it can install, so uv would "
            "take the newest release there is, not the one reviewed: "
            + "; ".join(f"apps/{app} {name} ({'build requirement' if section == 'build' else 'requirement'}): {why}"
                        for app, name, section, why in stuck[:5])
            + ". If a release is approved, `" + _bench_apply_command(root) + "` writes the pin (ask the user). "
            "Otherwise ask the user to pin each to one exact version (`name==X.Y.Z`) in the app's own files "
            "and to make its extras and groups agree with it; an exact version is reviewed like any package."))
    return None, extras, covered


_SHELL_DIR = re.compile(
    r"""(?:\bcd|\bpushd)\s+(?P<cd>"[^"]+"|'[^']+'|[^\s&;|()]+)"""
    r"""|--(?:cwd|prefix)(?:=|\s+)(?P<flag>"[^"]+"|'[^']+'|[^\s&;|()]+)""")


def _bench_yarn_run_dirs(bench, app) -> list:
    """The folders of one app that yarn will actually run in when bench (or frappe's build) runs yarn
    there: the app's root (bench runs `yarn install` in each app root, and Frappe's build runs
    `yarn install` and `yarn build` there), and every sub-project a script of an app's package.json
    changes into or points yarn at (`cd banking && yarn install`, `yarn --cwd ui build`), followed
    through the sub-projects' own scripts. A folder with a package.json that no script names (Frappe's
    `ui/`) is not one: bench never runs yarn there. A script this reader cannot follow (a variable,
    a command substitution, `~`, an unreadable package.json) puts every folder of the app that has a
    yarn.lock back in the set, the stricter answer."""
    app = Path(app)
    found, seen, uncertain = [], set(), False

    def visit(folder, depth):
        nonlocal uncertain
        manifest = folder / "package.json"
        if folder in seen or depth > 3 or not manifest.is_file():
            return
        seen.add(folder)
        found.append(folder)
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            uncertain = True
            return
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if not isinstance(scripts, dict):
            return
        for body in scripts.values():
            if not isinstance(body, str):
                continue
            if re.search(r"\b(?:yarn|npm|pnpm|npx)\b", body) and re.search(r"[$`~]|\\", body):
                uncertain = True
                continue
            here = folder
            for match in _SHELL_DIR.finditer(body):
                token = (match.group("cd") or match.group("flag")).strip("\"'")
                target = Path(os.path.normpath(here / token))
                if target != app and app not in target.parents:
                    continue
                if match.group("cd"):
                    here = target
                visit(target, depth + 1)

    visit(app, 0)
    if uncertain:
        for directory in bench_config.yarn_dirs(bench)[1:]:
            directory = Path(directory)
            if (directory == app or app in directory.parents) and directory not in seen:
                found.append(directory)
    return found


def _baseline_vouches(root, directory) -> bool:
    """True when the baseline of the Frappe-bench app that holds `directory` lists THIS folder: its own
    `package.json` and `yarn.lock` are entries of the matching approved baseline, and the files on disk
    still have those digests. Then the baseline, not a review per package, vouches for what the install
    fetches. A folder the baseline's walk skips (inside node_modules, .git, __pycache__, .hg, .svn), a
    folder that is new, or a symbolic link is never vouched for: the full direct-install checks run."""
    if not pg_parser.FRAPPE_ENABLED:
        return False
    try:
        import baseline
        folder = Path(os.path.realpath(directory))
        bench = bench_config.bench_root(directory)
        if bench is None or not (folder / "yarn.lock").is_file() or not (folder / "package.json").is_file():
            return False
        apps = bench_config.bench_apps(bench)
        app = next((Path(os.path.realpath(a)) for a in apps if _within(directory, a)), None)
        if app is None:
            return False
        parts = folder.relative_to(app).parts
        if set(parts) & baseline._SKIP_DIRS:
            return False
        prefix = "/".join(parts) + "/" if parts else ""
        names = bench_gate.local_names(bench, apps)
        covering = bench_gate.covering_of(root, [app], names)[app]
        if covering.get("kind") != "baseline":
            return False
        recorded = {m["path"]: m["sha256"] for m in covering["baseline"]["manifests"]}
        for name in ("package.json", "yarn.lock"):
            path = folder / name
            if path.is_symlink() or (prefix + name) not in recorded:
                return False
            if baseline.sha256_text_file(path.read_bytes(), prefix + name) != recorded[prefix + name]:
                return False
    except Exception:  # noqa: BLE001 - what cannot be read vouches for nothing
        return False
    return True


# The `verb` of the ManifestScope for a yarn directory a bench verb installs in: the lock, the
# dependencies and the tree are judged like a direct install's, the command line's own flags (there are
# none: bench passes them, and the guard's .yarnrc, verified above, stands for them) are not.
_BENCH_YARN = "bench-yarn"


def _builds_with_yarn(app) -> bool:
    """True when running Frappe's build would run `yarn install` in this app: a `build` key in scripts and
    no node_modules. A package.json that cannot be read counts as one that does."""
    app = Path(app)
    if (app / "node_modules").is_dir() or not (app / "package.json").is_file():
        return False
    try:
        data = json.loads((app / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return True
    if not isinstance(data, dict):
        return True
    scripts = data.get("scripts")
    # Frappe's build tests `!scripts?.build`, so any truthy value counts (a list, 1, true, {}); the guard
    # is stricter still: a `build` key with any value at all (false, null, "") is a build.
    return isinstance(scripts, dict) and "build" in scripts


_NPM_EXACT = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?$")


def _bench_yarn_exe(directory):
    """The `yarn` bench would run, from the hook's PATH (found, never run)."""
    pin = None
    try:
        pin = next((v for _w, n, v in _declared_package_managers(directory) if n == "yarn" and v), None)
    except ValueError:
        pass
    return pm_config.yarn_executable("yarn", os.environ.get("PATH", ""), directory, pin)


def _classic_unlocked_deps(directory):
    """[(name, spec)] that package.json declares and a Yarn Classic install would have to
    resolve itself: there is no yarn.lock, or none of its entries is `name@spec`. None when the
    ordinary lock checks must judge the directory (Berry, a conflict, an unreadable file, or a
    spec that is not a registry name and version range, which they deny by name)."""
    if not pm_config.classic_enabled():
        return None
    flavour = pm_config.yarn_flavour(directory)
    if flavour.conflict or flavour.kind == pm_config.BERRY:
        return None
    try:
        specs = pg_manifest._npm_dep_specs(directory)
        if not specs:
            return None
        if (Path(directory) / "yarn.lock").is_file():
            lock = pg_manifest.yarn_classic_lock.read_yarn_lock(Path(directory) / "yarn.lock")
            listed = {d for entry in lock.entries for d in entry.descriptors}
            specs = [(n, s) for n, s in specs if not isinstance(s, str) or f"{n}@{s}" not in listed]
        elif flavour.kind is None and _bench_yarn_exe(directory).major != 1:
            return None  # no evidence of Classic and no proof the yarn that runs is one
    except (pg_manifest.ManifestError, lock_errors.LockReadError):
        return None
    if any(not isinstance(s, str) or ":" in s or "/" in s or "@" in s for _n, s in specs):
        return None
    return specs


def _classic_route(root, directory, command):
    """(denial or None, [PackageRequest]) for a Yarn Classic directory whose package.json lists
    dependencies the lock lacks. Each goes to review by name and exact version, the way
    `npm install x@1.2.3` does (a range is reviewed at the newest settled release it admits).
    While any is in that state NO verb that runs yarn here is allowed, whatever is vetted: the
    install would resolve it, and everything under it, itself. Once every one is approved the
    denial names the Classic route. (None, []) when the directory has no such dependency."""
    unlocked = _classic_unlocked_deps(directory)
    if not unlocked:
        return None, []
    requests, route = [], []
    for name, spec in unlocked:
        exact = spec if _NPM_EXACT.match(spec) else None
        identity = {"ecosystem": "npm", "name": name, "version": exact, "registry": pg_parser.NPM_REGISTRY}
        if exact and store.is_vetted(root, identity) and not store.is_declined(root, identity):
            route.append(f"yarn add {name}@{exact} --ignore-scripts")
            continue
        requests.append(pg_parser.PackageRequest(
            manager="yarn classic", operation="add", ecosystem="npm", name=name, display_name=name,
            requested_spec=spec, exact_version=exact, registry=pg_parser.NPM_REGISTRY,
            original_command=command))
    if requests:
        return None, requests
    return _decision("deny", (
        f"PACKAGE_GUARD_UNSUPPORTED: {directory}/package.json lists dependencies that yarn.lock does "
        "not have, so a Yarn Classic install would resolve them, and what they bring, by itself. "
        "They are reviewed and approved. Remove their lines from package.json (a revert, not an "
        "addition), then add each one in that app's own folder, as its own command; it writes "
        "package.json and yarn.lock:\n  " + "\n  ".join(route))), []


def _bench_yarn_executable_denial(directory) -> dict | None:
    """The `yarn` bench will run (found on the PATH, never run) must not be a Berry: the Classic
    rc files that stand for frozen locks and scripts off mean nothing to it, and it would migrate
    the lock and run the root scripts before anything is reconciled. The same executable check a
    direct `yarn install` gets (`_yarn_classic_config`)."""
    if pm_config.yarn_flavour(directory).kind == pm_config.BERRY:
        return None  # the ordinary Berry checks judge it
    exe = _bench_yarn_exe(directory)
    if exe.major != 1:
        what = (f"is Yarn {exe.version}" if exe.major else "is not shown to be Yarn Classic")
        return _decision("deny", (
            f"PACKAGE_GUARD_UNSUPPORTED: bench would run `yarn` in {directory}, and the `yarn` the hook "
            f"finds {what} ({exe.why}). A Berry or an unknown yarn would ignore the Classic .yarnrc "
            "bench-config wrote (frozen lock, scripts off), migrate yarn.lock and run every "
            "dependency's install script. The same rule as a direct `yarn install`: the hook has to see "
            "Yarn Classic (1.x) on its own PATH. Start Claude Code from a shell where that `yarn` is "
            "first on the PATH (nvm and volta set it only in the shell), or ask the user."))
    return None


def _bench_executables(parsed, cwd) -> list:
    """The pip or python executables of the command that are a bench env's own."""
    return [p for p in parsed.executables if bench_config.env_bin_bench(p, cwd) is not None]


def _bench_gate(parsed, event, root, command, declared=None):
    """(denial or None, extra requests, yarn targets) for the `bench` scopes of a parse, and for an
    install into a bench's env. `declared` (a list, filled in) receives the (ecosystem, name) pairs
    the custom apps a bench install verb installs declare (`_bench_scope_check`)."""
    cwd = event.get("cwd") or root
    scopes = list(parsed.bench)
    if parsed.bench_pythons or _bench_executables(parsed, cwd):
        scopes.append(pg_parser.BenchScope("env-install"))
    denial = _exclusive_denial(parsed, event)
    if denial:
        return denial, [], [], []
    extras, covered, bench, yarn_targets, notes = [], [], None, [], []
    for scope in scopes:
        denial, more, found = _bench_scope_check(scope, parsed, event, root, cwd, command, yarn_targets, notes,
                                                 declared)
        if denial:
            return denial, [], [], []
        extras += more
        covered += found
    if covered:
        bench = bench_config.bench_for_verb(cwd)[0]
    if bench is not None:
        bench_gate.record_allowed(root, bench, covered, event.get("tool_use_id"), command)
    return None, extras, list(dict.fromkeys(yarn_targets)), list(dict.fromkeys(notes))


def _note_guard_yarnrc(root, cwd) -> None:
    """Fill `pm_config.GUARD_YARNRC_DIRS` for the bench the shell is in (see there)."""
    pm_config.GUARD_YARNRC_DIRS.clear()
    if not pg_parser.FRAPPE_ENABLED:
        return
    try:
        if bench_config.bench_root(cwd) is None:
            return
        record = bench_config.read_record(root)
        changed = {Path(p) for p, _why in bench_config.drift(root)}
    except (bench_config.BenchConfigError, OSError):
        return
    for name in record:
        path = Path(os.path.abspath(Path(root) / name))
        if path.name == ".yarnrc" and path not in changed:
            pm_config.GUARD_YARNRC_DIRS.add(os.path.realpath(path.parent))


def _local_bun_template(parsed, cwd) -> str | None:
    """`bun create <name>` looks for a local template before it asks the registry:
    $BUN_CREATE_DIR/<name>, ~/.bun-create/<name>, <cwd>/.bun-create/<name>. A local
    one is copied and its package.json dependencies installed, so it has no registry
    identity and an approval of create-<name> says nothing about it."""
    for request in parsed.requests:
        if not request.template:
            continue
        typed = request.template
        sep = typed.find("@", 1)
        names = {typed, typed[:sep] if sep != -1 else typed}
        bases = [os.path.join(str(cwd), ".bun-create"),
                 os.path.join(os.path.expanduser("~"), ".bun-create")]
        if os.environ.get("BUN_CREATE_DIR"):
            bases.append(os.environ["BUN_CREATE_DIR"])
        for base in bases:
            for name in names:
                if os.path.lexists(os.path.join(base, name)):
                    return (f"'bun create {typed}' matches a local Bun template in {base}; "
                            "a local Bun template has no registry identity")
    return None


def _acquisition(event: dict, root, command: str, early, advanced) -> dict | None:
    """The package gate: what the mode turns down."""
    parsed = early if early is not None else pg_parser.parse_command(command)
    _note_guard_yarnrc(root, event.get("cwd") or root)
    if parsed.kind == "ignore":
        if parsed.resolve_only:
            denial = _resolve_only_denial(parsed, event, root)
            if denial:
                return denial
        if parsed.runs:
            denial = _run_denial(parsed, event, root)
            if denial:
                return denial
        return _script_calls_denial(parsed, event, root) if parsed.script_calls else None

    # Something unreviewed is already installed. Deny package operations until
    # it is resolved -- and NOTHING else. `npm uninstall`, `uv remove`,
    # `pip uninstall` and `rm -rf` all classify as `ignore` and returned above;
    # they are the route out, and a blanket Bash block would make the fix
    # unreachable. The guard CLI returned even earlier, so
    # `approve`/`decline`/`reconcile` are never gated by this.
    try:
        findings = disk_guard.open_findings(root)
    except store.StoreError as exc:
        # Fail closed: an unreadable record that something unreviewed is
        # installed must not read as "nothing is wrong".
        return _decision(
            "deny",
            f"PACKAGE_GUARD_ERROR: the disk-findings record is unreadable ({exc}). "
            "Package operations are blocked until it is repaired.",
        )
    if findings:
        return _unreviewed_on_disk(findings, root)

    if parsed.kind == "unsupported":
        return _decision("deny", f"PACKAGE_GUARD_UNSUPPORTED: {parsed.reason}")
    not_yet = _pm_not_yet_readable(parsed)
    if not_yet:
        return _decision("deny", not_yet)
    local = _local_bun_template(parsed, event.get("cwd") or root)
    if local:
        return _decision("deny", f"PACKAGE_GUARD_UNSUPPORTED: {local}")
    if parsed.resolve_only:
        # A lock-writing pnpm, Bun or Yarn command beside an acquiring one.
        denial = _resolve_only_denial(parsed, event, root)
        if denial:
            return denial
    if parsed.runs:
        denial = _run_denial(parsed, event, root)
        if denial:
            return denial
    if parsed.script_calls:
        denial = _script_calls_denial(parsed, event, root)
        if denial:
            return denial
    inside = [e for e in parsed.environments if _inside_guard_dir(root, e)]
    if inside:
        # The parser refuses a `.claude` path it can read; this is the one a
        # symlink leads into.
        return _decision(
            "deny",
            f"PACKAGE_GUARD_UNSUPPORTED: the environment {inside[0]!r} resolves inside this "
            "project's .claude/, which holds Package Guard's own files. Use a directory "
            "outside .claude/, written as a literal absolute path.")
    cwd = event.get("cwd") or root
    bench_targets, bench_notes, bench_declared = [], [], []
    # An install into a bench env is one only for the bench the shell is in.
    denial = _bench_env_problem(parsed, cwd)
    if denial:
        return denial
    if pg_parser.FRAPPE_ENABLED and (parsed.bench or parsed.bench_pythons
                                     or _bench_executables(parsed, cwd)):
        denial, extra, bench_targets, bench_notes = _bench_gate(parsed, event, root, command,
                                                                bench_declared)
        if denial:
            return denial
        if extra:
            # A custom app's declared dependencies that are not vetted exact pins go through the
            # review every named package goes through.
            parsed = dataclasses.replace(parsed, requests=parsed.requests + tuple(extra))
    if any(r.manager == "yarn" for r in parsed.requests) \
            and pm_config.yarn_flavour(cwd).kind == pm_config.CLASSIC:
        # The retry the review prints for a Classic project names Classic's own flags.
        parsed = dataclasses.replace(parsed, requests=tuple(
            dataclasses.replace(r, manager="yarn classic") if r.manager == "yarn" else r
            for r in parsed.requests))
    # Each manifest where its installer finds it, from the shell's directory
    # up (`_scope_directories`); the Python project the command acts on keys
    # its environments. A project the installer finds outside the guard root
    # is refused before anything reads it or opens a review for it.
    targets = [(scope, directory) for scope in parsed.manifests
               for directory in _scope_directories(scope, cwd, root)]
    targets += [t for t in bench_targets if t not in targets]  # what a bench verb installs, judged as a direct install is
    outside = _outside_project(targets, cwd, root)
    if outside:
        return outside
    denial = _bench_app_name_problem(parsed, targets, cwd)
    if denial:
        return denial
    project = _python_project(parsed, cwd, root)
    # A full record refuses before any review is opened: approving packages
    # for a command that is refused anyway would waste the human's prompt.
    # Recording at the allow asks the store again.
    refusal = parsed.environments and store.environments_refusal(
        root, project, list(parsed.environments))
    if refusal:
        return _decision("deny", f"PACKAGE_GUARD_UNSUPPORTED: {refusal}")
    environments = disk_guard.environments(project, root, parsed.environments)

    # pnpm, Bun and Yarn: one manager per project, the lock read in full, the
    # packageManager pin. Before any review, so a refused shape costs no prompt.
    pm_pins, pm_notes = {}, []
    routed = set()
    for scope, directory in targets:
        if scope.kind == "npm":
            denial = _npm_project_problem(directory)
            if denial:
                return denial
        if scope.kind == "yarn":
            # A Yarn Classic dependency the lock lacks goes to review by name and exact version,
            # then to the Classic route; nothing that runs yarn here is allowed meanwhile.
            denial, requests = _classic_route(root, directory, command)
            if denial:
                return denial
            if requests:
                parsed = dataclasses.replace(parsed, requests=parsed.requests + tuple(requests))
                routed.add((scope.kind, os.path.realpath(directory)))
                continue
        if scope.kind in pg_parser.PM_KINDS:
            denial, pin, note = _pm_project_problem(scope, directory)
            if denial:
                return denial
            if (scope.kind == "yarn" and scope.verb != _BENCH_YARN and pg_parser.FRAPPE_ENABLED
                    and pm_config.yarn_flavour(directory).kind == pm_config.CLASSIC):
                denial = _exclusive_denial(parsed, event)
                if denial:
                    return denial
            if scope.kind == "yarn" and scope.verb != _BENCH_YARN:
                denial = _yarn_install_denial(scope, directory, cwd)
                if denial:
                    return denial
            pm_pins[(scope.kind, os.path.realpath(directory))] = pin
            if note and note not in pm_notes:
                pm_notes.append(note)

    targets = [(scope, directory) for scope, directory in targets
               if (scope.kind, os.path.realpath(directory)) not in routed]
    vouched = {(scope.kind, os.path.realpath(directory)) for scope, directory in targets
               if scope.kind == "yarn" and _baseline_vouches(root, directory)}
    # A review vets registry/name@version; refuse when configuration, a
    # lock entry or a manifest spec would make the installer fetch from
    # anywhere else, so an approval always means what it says.
    def artifacts_of(ecosystem, name, version):
        return store.vetted_artifacts(root, {
            "ecosystem": ecosystem, "name": name, "version": version,
            "registry": pg_parser.NPM_REGISTRY if ecosystem == "npm" else pg_parser.PYPI_REGISTRY})

    try:
        problems = _source_problems(parsed, targets, cwd, root, artifacts_of=artifacts_of,
                                    environments=environments)
    except store.StoreError as exc:
        return _decision("deny", f"PACKAGE_GUARD_ERROR: Package Guard state is unavailable ({exc}). "
                                 "Package operations are blocked until it is repaired.")
    if problems:
        return _decision("deny", _render_alternate_source(problems))

    pending = []
    hard = []
    declined = []
    approved = []  # unpinned requests that resolved to an approved version
    deferred = 0
    # (ecosystem, name) pairs a gated manifest declares, so the unspent-approval
    # note does not report the command that is about to install them.
    covered = set()
    covered_versions = {}
    session_id = event.get("session_id")
    # One allowance and one deadline for the whole invocation, whichever path
    # a package arrives by. Two paths with a budget each could add up to more
    # than the harness ceiling.
    recheck = {"done": 0}
    allowance = _REVIEW_BATCH
    deadline = time.monotonic() + _REVIEW_BUDGET_SECONDS

    def file(report):
        if report["verdict"] == "hard_deny":
            hard.append(report)
        elif store.is_declined(root, report["resolved_identity"]):
            declined.append(report)
        elif not any(r["review_id"] == report["review_id"] for r in pending):
            pending.append(report)

    def review(requests, uv_project=False):
        nonlocal allowance, deferred
        batch, surplus = requests[:allowance], requests[allowance:]
        # The project, not the shell's directory: its environments are
        # recorded under it, and its interpreter is the one a wheel must fit.
        # A named request says which installer runs it; a manifest dependency
        # is a uv project's when its scope is (`uv_project`).
        extra = {"uv_project": True} if uv_project else {}
        reports, abandoned = _create_reviews(batch, root, session_id, deadline,
                                             project=str(project) if event.get("cwd") else None,
                                             environments=parsed.environments, **extra)
        allowance -= len(batch)
        deferred += len(surplus) + abandoned
        return reports

    try:
        named = []
        for request in parsed.requests:
            identity = {
                "ecosystem": request.ecosystem,
                "name": request.name,
                "version": request.exact_version,
                "registry": request.registry,
            }
            if request.exact_version:
                if store.is_vetted(root, identity):
                    blocked = _fresh_recheck(root, identity, recheck)
                    if blocked:
                        return blocked
                    continue
                if store.is_declined(root, identity):
                    declined.append({
                        "resolved_identity": identity,
                        "review_id": store.declined_review_id(root, identity) or "(declined earlier)",
                    })
                    continue
            # Local first (no network). A pinned request reuses the open review
            # for its exact version; an unpinned one reuses the open review of
            # its name -- resolving it again would only re-derive the version
            # this session has already put in front of the user.
            existing = store.find_open_review(
                root, session_id, identity, any_version=not request.exact_version
            )
            if existing is not None:
                file(_retried_as(existing, request))
                continue
            named.append(request)
        # Named packages share the batch and budget with manifest
        # dependencies, so neither path can outrun the deadline.
        for report in review(named):
            if (report["verdict"] == "review_required"
                    and store.is_vetted(root, report["resolved_identity"])):
                # The version this name resolves to is already approved. A new
                # review would put the same package in front of the human
                # again; the unpinned command cannot be allowed either, because
                # the installer may resolve differently from the review.
                store.discard_report(root, report["review_id"])
                approved.append(report)
                continue
            if report["verdict"] == "review_required":
                # Two unpinned requests resolving to one identity in the same
                # batch: keep the first review id, drop the duplicate report.
                existing = store.find_open_review(
                    root, session_id, report["resolved_identity"], exclude=report["review_id"]
                )
                if existing is not None and existing["review_id"] != report["review_id"]:
                    store.discard_report(root, report["review_id"])
                    report = existing
            file(report)
        # Any npm install also reconciles the manifest of the project npm
        # finds from the working directory. Those dependencies land on disk
        # without ever being named on the command line, so they need the
        # same gate. (A yarn folder an approved baseline covers is that baseline's: its direct
        # dependencies and its tree were reviewed and audited as a unit.)
        for scope, directory in [t for t in targets if (t[0].kind, os.path.realpath(t[1])) not in vouched]:
            if (scope.kind == "uv-project" and not scope.locked and not scope.relocks
                    and (Path(directory) / "uv.lock").is_file()):
                return _decision("deny", _uv_unlocked(scope))
            try:
                resolved, unresolved, where = _read_manifest(scope, directory)
            except (pg_manifest.ManifestError, lock_errors.LockReadError) as exc:
                return _decision(
                    "deny",
                    f"PACKAGE_GUARD_ERROR: the manifest for {scope.kind} could not be read ({exc}). "
                    "Package operations are blocked until it is repaired.",
                )
            if scope.replaces:
                # This segment installs the version it names in place of the one package.json
                # and the lock hold, so that version is reviewed and the old one never lands.
                # Only the root's own entry goes: a nested copy is in the tree check.
                resolved = [d for d in resolved if d[0].lower() not in scope.replaces]
                unresolved = [d for d in unresolved if d[0].lower() not in scope.replaces]
            pin = pm_pins.get((scope.kind, os.path.realpath(directory)))
            if pin:
                # The pinned manager is downloaded and run: it is reviewed like
                # any other npm package (Q15, D7).
                resolved = list(resolved) + [(pin[0], pin[1], "packageManager")]
            if unresolved:
                pin_kind = ("yarn-classic" if scope.kind == "yarn" and
                            pm_config.yarn_flavour(directory).kind == pm_config.CLASSIC
                            else scope.kind)
                return _decision("deny", _render_unpinned(unresolved, where, pin_kind,
                                                          _build_pins(unresolved, deadline)))
            if scope.kind in pg_parser.NPM_FAMILY_KINDS and scope.scripts and not (
                    scope.kind == "yarn"
                    and pm_config.yarn_flavour(directory).kind == pm_config.CLASSIC):
                # (A Yarn Classic install has no build allow-list: `_yarn_install_denial` already
                # proved scripts off for it, or refused.)
                blocked = _lifecycle_check(directory, root, scope.kind)
                if blocked:
                    return blocked
            ecosystem = pg_parser.scope_ecosystem(scope.kind)
            registry = pg_parser.NPM_REGISTRY if ecosystem == "npm" else pg_parser.PYPI_REGISTRY
            # Local checks first (no network), so only genuinely new packages
            # cost a round trip.
            todo = []
            # A pnpm, Bun or Yarn dependency retries with the manager that runs here: the
            # install itself when the command named no package, otherwise an add. A Python
            # manifest's install that named no package (`uv sync --locked`, `pip install -r
            # requirements.txt`) is retried as written too.
            retry_manager = ""
            if scope.kind in pg_parser.PM_KINDS:
                retry_manager = ("yarn classic" if scope.kind == "yarn" and
                                 pm_config.yarn_flavour(directory).kind == pm_config.CLASSIC
                                 else scope.kind)
            for name, version, source in resolved:
                covered.add((ecosystem, name))
                covered_versions.setdefault((ecosystem, name), set()).add(version)
                identity = {
                    "ecosystem": ecosystem,
                    "name": name,
                    "version": version,
                    "registry": registry,
                }
                if store.is_vetted(root, identity):
                    blocked = _fresh_recheck(root, identity, recheck)
                    if blocked:
                        return blocked
                    continue
                if any(_identity_of(r) == identity for r in pending + hard + declined):
                    continue
                if store.is_declined(root, identity):
                    declined.append({
                        "resolved_identity": identity,
                        "review_id": store.declined_review_id(root, identity) or "(declined earlier)",
                    })
                    continue
                request = pg_manifest.as_request(name, version, command, ecosystem)
                if source == "packageManager":
                    request = dataclasses.replace(request, operation="manager-pin")
                elif scope.kind == "npm" and scope.ignore_scripts:
                    # The retry keeps scripts off, as this command did; with scripts on it
                    # is refused for an unreviewed install script (`_lifecycle_check`).
                    request = dataclasses.replace(request, ignore_scripts=True)
                elif retry_manager or scope.rerun:
                    request = dataclasses.replace(request, retry_manager=retry_manager,
                                                  rerun=scope.rerun)
                existing = store.find_open_review(root, session_id, identity)
                if existing is not None:
                    file(_retried_as(existing, request))
                    continue
                todo.append(request)
            for report in review(todo, uv_project=scope.kind == "uv-project"):
                file(report)
    except store.StoreError as exc:
        return _decision(
            "deny",
            f"PACKAGE_GUARD_ERROR: Package Guard state is unavailable ({exc}). "
            "Package operations are blocked until it is repaired.",
        )

    if hard:
        return _decision("deny", _render_hard_deny(hard))
    if declined:
        return _decision("deny", _render_declined(declined, root))
    if pending:
        return _decision("deny", _render_review_required(pending, root, deferred)
                         + _render_pin_approved(approved, heading=False))
    if approved:
        return _decision("deny", _render_pin_approved(approved, heading=True))
    if deferred:
        # Every attempted review was abandoned. Allowing here would be the
        # timeout fail-open by another route.
        return _decision("deny", _render_deferred_only(deferred))
    # Everything named or declared is vetted -- but "vetted" is a
    # record of a past decision, and OSV has moved since. Re-ask it about the
    # approved set before trusting it again.
    relevant = set(covered) | {(r.ecosystem, r.name) for r in parsed.requests}
    for request in parsed.requests:
        if request.exact_version:
            covered_versions.setdefault((request.ecosystem, request.name), set()).add(
                request.exact_version)
    blocked, audit_notes = _audit_vetted(root, relevant, covered_versions)
    if blocked:
        return blocked
    # Everything named or declared is vetted; what lands now is
    # the tree under it. One batch call answers "is anything in it malware".
    blocked, notes = _check_transitives(
        [t for t in targets if (t[0].kind, os.path.realpath(t[1])) not in vouched], root)
    if blocked:
        return blocked
    # Recorded before the allow, under the project directory: a record the
    # store refuses would leave an environment no scan reads.
    refusal = _record_environments(parsed, project, root)
    if refusal:
        return _decision("deny", refusal if refusal.startswith("PACKAGE_GUARD_")
                         else f"PACKAGE_GUARD_UNSUPPORTED: {refusal}")
    reason = "Package Guard: all direct external packages are exact vetted versions."
    if audit_notes:
        reason += " " + " | ".join(audit_notes) + "."
    if pm_notes:
        reason += " " + " | ".join(pm_notes) + "."
    if notes:
        reason += " Transitive check: " + " | ".join(notes) + "."
    # An allow's reason reaches the debug log, not the model.
    # Anything the agent must act on goes in additionalContext, and a material
    # risk is also shown to the user; a routine allow stays quiet.
    advisories = [n for n in audit_notes + notes if "advisories on" in n]
    context = list(bench_notes)
    if advisories:
        context.append("Package Guard allowed this install, with known advisories: "
                       + " | ".join(advisories) + ". Tell the user about them.")
    scopes = advanced.scopes if advanced else None
    unspent = _unspent_approvals(root, advanced.installed if advanced else None,
                                 parsed, session_id, set(covered) | set(bench_declared), scopes)
    if unspent:
        context.append(_unspent_note(root, unspent, scopes))
    decision = _decision("allow", reason + (" " + " ".join(context) if context else ""))
    if context:
        decision["hookSpecificOutput"]["additionalContext"] = " ".join(context)
    if advisories:
        decision["systemMessage"] = "Package Guard: install allowed with known advisories — " + \
            " | ".join(advisories)
    return decision


# Set while acquisition runs in warn mode: the user asked not to be blocked,
# and a slow network is one of the ways a guard is broken.
_WARN_RUNNING = False


def _watchdog(_signum, _frame):
    if _WARN_RUNNING:
        reply = _join_output(
            None, "Package Guard (warn mode) ran out of time before deciding; not blocking.",
            "Package Guard is in warn mode and ran out of time before deciding, so it did not "
            "block this command; it goes to the user's normal permission prompt.")
    else:
        reply = _decision(
            "deny",
            "PACKAGE_GUARD_REVIEW_BUDGET: Package Guard ran out of time before deciding. "
            "Nothing was installed. Re-run the same command; reviews already opened are reused.")
    sys.stdout.write(json.dumps(reply))
    sys.stdout.flush()
    os._exit(0)


def _arm_watchdog():
    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, _watchdog)
        signal.alarm(_WATCHDOG_SECONDS)


def _disarm_watchdog():
    """Called just before the decision is written: a watchdog that fired after it would
    write a second reply, and Claude Code cannot read two JSON objects."""
    if hasattr(signal, "SIGALRM"):
        signal.alarm(0)


# A project that still has the file install runs both guards once the plugin
# arrives (org sync puts it in every project), and each refuses the other's
# approve command, so no approval can complete. The plugin never stands down for
# a file install it finds -- a cloned repository could ship a fake one -- it says
# how to migrate instead.
_MIGRATE_NOTE = (
    "\n\nNOTE: this project still has the older file-based Package Guard install, so two "
    "guards run and an approval cannot complete (each refuses the other's approve command). "
    "Ask the user to migrate once: run /package-guard:setup (it removes the old hooks and "
    "keeps the approvals), then restart Claude Code.")


def _with_migration_note(decision: dict, root) -> dict:
    if not store.plugin_mode():
        return decision
    if not (Path(root) / ".claude" / "hooks" / "package_guard").is_dir():
        return decision
    out = decision.get("hookSpecificOutput")
    reason = out.get("permissionDecisionReason") if isinstance(out, dict) else None
    if (out.get("permissionDecision") == "deny" and isinstance(reason, str)
            and reason.startswith(("PACKAGE_GUARD_REVIEW_REQUIRED", "PACKAGE_GUARD_CLI_REFUSED"))):
        out["permissionDecisionReason"] = reason + _MIGRATE_NOTE
    return decision


def _way_out() -> str:
    """The guard still fails closed; this names the supported way past a
    broken one."""
    try:
        command = store.human_command(store.project_root(__file__), "warn", "")
    except Exception:  # noqa: BLE001 - the message must print whatever broke
        command = "sh .claude/hooks/package_guard/pg warn"
    return ("If this keeps happening, the user can run, in their own terminal, from the "
            f"project folder:\n  {command}\nand report the bug.")


def main() -> int:
    _arm_watchdog()
    try:
        event = json.load(sys.stdin)
    except ValueError:
        print("Package Guard: hook received malformed JSON input; failing closed.", file=sys.stderr)
        return 2
    try:
        root = store.project_root(__file__)
        decision = evaluate(event, root)
        if decision is not None:
            decision = _with_migration_note(decision, root)
    except Exception as exc:  # fail closed on any internal error
        print(f"Package Guard: internal failure ({exc.__class__.__name__}: {exc}); failing closed.\n"
              f"{_way_out()}", file=sys.stderr)
        return 2
    if decision is not None:
        _disarm_watchdog()
        json.dump(decision, sys.stdout)
    return 0


def _exit_now(code: int) -> None:
    """Exit without joining abandoned worker threads, so the process ends inside the
    harness ceiling. The decision is written: the watchdog is disarmed first, so it cannot
    add a second one."""
    if hasattr(signal, "SIGALRM"):
        signal.alarm(0)
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(code)


if __name__ == "__main__":
    _exit_now(main())
