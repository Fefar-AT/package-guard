"""A small shell lexer: split a command into segments of words.

This exists because `shlex` cannot model the things the recognizer needs to
get right -- heredoc bodies, fd-prefixed redirects, quoted-versus-unquoted `$`,
and the command substitutions that run inside an ordinary word -- and getting
them wrong produces both silent installs and false positives.

It is NOT a shell. Arbitrary shell obfuscation is out of scope, and a universal
shell parser is deliberately not attempted. This handles the ordinary
forms an honest agent types and reports `ok=False` for anything else, so the
caller can fall back to a fail-closed text check.

Standard library only.
"""
from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass, field

# Operators that end a segment. Longest first: the scanner matches greedily.
_SEGMENT_OPS = ("&&", "||", "|&", ";;", ";", "|", "&", "\n")

# Redirection operators. The operator and its target are kept out of the
# segment's words, so `uv sync 2>&1 | tail` reduces to exactly `uv sync`; the
# target is kept on `Segment.redirects`, because a command that writes a
# manifest and then installs is reading a file the guard never saw.
_REDIR_OPS = ("&>>", "<<<", "&>", ">>", "<<-", "<<", ">|", ">&", "<&", ">", "<")

# The redirections that open their target for writing.
WRITE_REDIRECTS = frozenset({">", ">>", ">|", "&>", "&>>", ">&"})

# Constructs that make a word's value unknowable at parse time. A package name
# we cannot read is a package we must not guess at. The special parameters
# count too: `$1`, `$@` and `$*` are whatever the caller set them to.
# So do the forms whose value the shell computes from escapes or a locale (bash and
# zsh `$'\x27'`, `$"..."`), arithmetic (`$[...]`) and zsh's parameter flags (`$=x`,
# `$~x`, `$^x`, `$+x`): the lexer reads where they end, not what they become.
_DYNAMIC = re.compile(r"\$\(|`|\$\{|\$[A-Za-z_0-9@*#?$!=~^+\['\"-]|<\(|>\(")
# Deliberately does NOT include `[`: a bracket in a package spec is almost
# always pip extras (`.[dev]`, `uvicorn[standard]`), not a character class.
# Treating it as a glob replaced correct, specific refusals with a misleading
# "identity is built dynamically" message.
_GLOB = re.compile(r"[*?]|\{[^}]*,[^}]*\}")

_GROUPING = set("(){}")

# The one-character special parameters: `$` and the character after it are one unit.
_SPECIAL_PARAMETERS = set("$?#!-@*0123456789")

# Constructs whose quoting the lexer does not follow the way bash and zsh do: quotes or
# a backslash inside `${...}` (a default value, a pattern), the old `$[...]` arithmetic,
# and quotes inside `$((...))`. A line holding one is not lexed.
_UNMODELLED = re.compile(r"\$\{[^}]*[\'\"`\\]|\$\[|\$\(\([^)]*[\'\"`]")

# A variable's name ends where a quote or a backslash starts or ends it: the shells read
# `$_"npx"`, `"$X"npx`, `$X\npx` and `n$X"px"` as the variable, then `npx` or `px`. A word's
# text joins the two (`$_npx`), which reads as one longer name and hides the command that
# runs when the variable is empty. A line holding one is not lexed.
_NAME_ACROSS_QUOTE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*[\"'\\]+[A-Za-z0-9_]")

# The shells remove a backslash-newline before they read tokens: `$\<newline>'` is `$'`,
# `"$\<newline>(x)"` runs `x` (bash), `&\<newline>&` is `&&`. The lexer joins lines only
# inside a word, after it has read the `$` or the operator before them. A line continued
# after a `$`, or between two characters that make one operator, is not lexed.
_CONTINUED_TOKEN = re.compile(r"\$(?:\\\n)+|[&|;<>](?:\\\n)+[&|;<>(!]")


def is_dynamic(text) -> bool:
    """True when unquoted `text` holds an expansion, substitution or glob."""
    return bool(_DYNAMIC.search(text) or _GLOB.search(text))

# Shell keywords that may precede the real head of a segment.
KEYWORDS = {
    "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done",
    "case", "esac", "function", "select", "in", "!", "[[", "time", "{", "}",
}


def _command_position(words) -> bool:
    """True when the next word is where zsh reads a command name and so a reserved word: no
    word before it in the segment, or only keywords (`!`, `time`, `then`, ...), or zsh's
    `coproc` or `repeat N`."""
    index = 0
    while index < len(words) and not words[index].quoted and words[index].text in KEYWORDS:
        index += 1
    rest = words[index:]
    if any(word.quoted for word in rest):
        return False
    texts = [word.text for word in rest]
    return not texts or texts == ["coproc"] or (len(texts) == 2 and texts[0] == "repeat")


@dataclass(frozen=True)
class Word:
    text: str
    quoted: bool = False        # any part of it was inside quotes
    dynamic: bool = False       # contains an unquoted expansion or glob
    glued_op: bool = False      # an operator was glued to it, e.g. requests>=2.0
    # It starts with an unquoted `NAME=`, which is what makes the shell read it
    # as an assignment. The value may be quoted: `X="a b" npm install x` runs
    # npm with X set, so it must not be read as a command named `X=a b`.
    assign: bool = False

    def __str__(self):
        return self.text


@dataclass
class Segment:
    words: list = field(default_factory=list)
    # A heredoc fed this segment. The body is never one of its words: a
    # heredoc body is data, not a command.
    had_heredoc: bool = False
    # (body, expands) for each heredoc. `expands` is False when the delimiter
    # was quoted (`<<'EOF'`), so `$(...)` in the body stays text.
    heredocs: list = field(default_factory=list)
    # (operator, Word) for each redirection: the file `>` writes, the text
    # `<<<` feeds.
    redirects: list = field(default_factory=list)
    # The text of each command substitution in the segment: `$(...)` and
    # backticks, bare, inside double quotes or in an expanding heredoc body,
    # and `<(...)` / `>(...)`. Each runs as a command of its own.
    substitutions: list = field(default_factory=list)
    # The segment reads the previous one's output: it follows `|` or `|&`.
    piped: bool = False
    # The segment is followed by a lone `&`: the shell does not wait for it.
    background: bool = False
    # Every operator and grouping character (`;`, `&&`, `||`, `|`, `(`, `}`, a
    # newline, ...) between the previous segment and this one, in order: () for
    # the first. A caller that accepts only some joins reads them here.
    opened_by: tuple = ()
    # The same, after the last segment of the line: a trailing `;`, `&`, `)` or `}`.
    closed_by: tuple = ()

    def __bool__(self):
        return bool(self.words)


def _mark(raw_parts):
    """Build a Word from (text, was_quoted) fragments."""
    text = "".join(part for part, _q in raw_parts)
    quoted = any(q for _p, q in raw_parts)
    unquoted = "".join(part for part, q in raw_parts if not q)
    dynamic = bool(_DYNAMIC.search(unquoted) or _GLOB.search(unquoted))
    # zsh expands a word that starts with an unquoted `=` to a command's path (`=ls`).
    dynamic = dynamic or bool(raw_parts and not raw_parts[0][1] and raw_parts[0][0].startswith("="))
    leading = []
    for part, was_quoted in raw_parts:
        if was_quoted:
            break
        leading.append(part)
    assign = bool(_ASSIGNMENT.match("".join(leading)))
    return Word(text=text, quoted=quoted, dynamic=dynamic, assign=assign)


# `NAME+=VALUE` appends, and bash and zsh both accept it before a command.
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
# Characters `segment` gives no branch of their own: everything but quotes, `$`, `\`,
# blanks, backticks, redirection and segment operators, `#` and grouping.
_PLAIN_RUN = re.compile(r"[^$'\"\\ \t`<>&|;\n#(){}]+")
# Inside double quotes only `\`, `"`, `$` and a backtick are read; the rest is taken in a run.
_DOUBLE_PLAIN = re.compile(r'[^\\"$`]+')
_DOUBLE_TEXT = re.compile(r'[^\\$`]+')


def segment(command):
    """Split `command` into Segments.

    Returns (segments, ok). ok=False means the text could not be lexed
    confidently -- an unbalanced quote or substitution, or an unterminated
    heredoc -- and the caller must fall back to a fail-closed check rather
    than trusting the partial result.
    """
    if not command or not command.strip():
        return [], True
    if (_UNMODELLED.search(command) or _NAME_ACROSS_QUOTE.search(command)
            or _CONTINUED_TOKEN.search(command)):
        return [], False

    segments = []
    current = Segment()
    parts = []          # fragments of the word being built
    started = False     # a word is in progress (may be empty, e.g. "")
    pending_heredocs = []
    pending_redirect = None   # the operator whose target the next word is
    index = 0
    length = len(command)
    glue_next = False
    separators = []     # operators since the last segment kept (Segment.opened_by)
    open_groups = 0     # `(` read as grouping and not yet closed
    unread = False      # a form the shells read differently was seen: the line is not lexed

    def flush_word():
        nonlocal parts, started, glue_next, pending_redirect, unread
        if started:
            word = _mark(parts)
            if glue_next:
                word = dataclasses.replace(word, glued_op=True)
            if pending_redirect:
                current.redirects.append((pending_redirect, word))
                pending_redirect = None
            else:
                if (not current.words and (current.redirects or current.had_heredoc)
                        and not word.quoted and word.text in KEYWORDS):
                    # zsh applies a redirection written before `if`, `for`, `case`, ... to the
                    # whole compound command (`<<<'npm i x' if true; then sh; fi` feeds the `sh`);
                    # bash reads a syntax error. The line is not read.
                    unread = True
                if len(parts) > 1 and parts[0] == ("{", False) and _command_position(current.words):
                    # zsh reads a `{` that starts a command word as the opening of a group, with
                    # nothing between it and the word: `{'npm' i x}` and `{npm i x; }` run `npm i x`.
                    # bash runs a command named `{npm`, and the lexer read that one word. The line
                    # is not read.
                    unread = True
                current.words.append(word)
        parts = []
        started = False
        glue_next = False

    def flush_segment(piped=False, background=False, operator=None):
        nonlocal current, pending_redirect
        flush_word()
        pending_redirect = None
        if current.words or current.redirects or current.substitutions:
            current.background = background
            current.opened_by = tuple(separators)
            separators.clear()
            segments.append(current)
        current = Segment(piped=piped)
        if operator is not None:
            separators.append(operator)

    while index < length:
        char = command[index]

        # --- quoting -------------------------------------------------------
        # `$'...'` (bash, zsh) ends at the first `'` no backslash escapes: `$'\''` is one
        # word holding a quote, not an opening quote that runs on and hides the rest of
        # the line. `$"..."` ends like a double-quoted string. The lexer does not work out
        # what either becomes, so the word stays unquoted text and reads as dynamic.
        if (char == "$" and command[index + 1:index + 2] in _SPECIAL_PARAMETERS
                and command[index + 2:index + 3] in ("'", '"')):
            # bash reads `$$'\''` as the pid then a plain quote; zsh, where the word starts
            # there, reads the second `$` as opening an ANSI-C string. Each shell runs a
            # command the other reads as text. No one reading of a special parameter
            # followed by a quote is right for both shells, so the line is not read.
            return segments, False
        if char == "$" and command[index + 1:index + 2] in _SPECIAL_PARAMETERS:
            # `$$`, `$?`, `$#`, `$!`, `$-`, `$0`-`$9`, `$@`, `$*` are whole: in `$$'x'` the
            # quote after them opens a plain single-quoted string, not an ANSI-C one.
            parts.append((command[index:index + 2], False))
            started = True
            index += 2
            continue
        if command.startswith("$'", index):
            close = _close_ansi_c(command, index + 2)
            if close == -1:
                return segments, False
            parts.append((command[index:close + 1], False))
            started = True
            index = close + 1
            continue
        if command.startswith('$"', index):
            close = _close_double(command, index + 2)
            if close == -1:
                return segments, False
            _text, found = _double_quoted(command[index + 2:close])
            current.substitutions.extend(found)
            parts.append((command[index:close + 1], False))
            started = True
            index = close + 1
            continue

        if char == "'":
            close = command.find("'", index + 1)
            if close == -1:
                return segments, False
            parts.append((command[index + 1:close], True))
            started = True
            index = close + 1
            continue

        if char == '"':
            close = _close_double(command, index + 1)
            if close == -1:
                return segments, False
            text, found = _double_quoted(command[index + 1:close])
            current.substitutions.extend(found)
            # Double quotes still expand $ and `; keep it as an unquoted
            # fragment for dynamism purposes but quoted for splitting.
            dynamic = bool(_DYNAMIC.search(text))
            parts.append((text, not dynamic))
            if dynamic:
                parts.append(("", True))
            started = True
            index = close + 1
            continue

        if char == "\\":
            if command.startswith("\\\n", index):
                # A line continuation: the shell removes the pair and joins
                # the lines. Kept as a word, `A=1 \<newline> npm i x` had a
                # newline for its head and the install went unseen.
                index += 2
                continue
            if index + 1 < length:
                parts.append((command[index + 1], True))
                started = True
                index += 2
                continue
            index += 1
            continue

        # --- whitespace ----------------------------------------------------
        if char in " \t":
            flush_word()
            index += 1
            continue

        # --- substitutions: they run, wherever in a word they sit ----------
        # `$(...)` (and arithmetic `$((...))`), backticks, and process
        # substitution `<(...)` / `>(...)` stay part of the word, which makes
        # it dynamic; their text is kept so the caller can parse it as the
        # command it is.
        if command.startswith(("$(", "<(", ">("), index) or char == "`":
            if char == "`":
                close = _close_backtick(command, index + 1)
                inner = None if close == -1 else _unescape_backtick(command[index + 1:close])
            else:
                close = _close_paren(command, index + 2)
                inner = None if close == -1 else command[index + 2:close]
            if close == -1:
                return segments, False
            current.substitutions.append(inner)
            parts.append((command[index:close + 1], False))
            started = True
            index = close + 1
            continue

        # --- heredocs ------------------------------------------------------
        if command.startswith("<<", index) and not command.startswith("<<<", index):
            delim, strip, quoted_delim, index = _heredoc_delimiter(command, index)
            if delim is None:
                return segments, False
            if delim:
                pending_heredocs.append((delim, strip, quoted_delim, current))
                current.had_heredoc = True
            flush_word()
            continue

        # --- other redirections: the target is the next word ---------------
        redir = next((op for op in _REDIR_OPS if command.startswith(op, index)), None)
        if redir:
            # A digit immediately before the operator is an fd, not a word:
            # `2>&1` must not leave a stray `2`.
            if started and parts and all(p.isdigit() for p, _q in parts if p):
                parts = []
                started = False
            elif started:
                # The operator is glued to a real word: `requests>=2.0`.
                glue_next = True
                flush_word()
            index += len(redir)
            if redir in (">", ">>", "&>", "&>>") and command[index:index + 1] in ("|", "!"):
                # `>>|`, `>!`, `>>!`: zsh's forms of a clobbering redirection; bash reads a pipe
                # or a file named `!`. The shells disagree, so the line is not read.
                return segments, False
            if (redir in ("<&", ">&") and command[index:index + 1] == "-"
                    and command[index + 1:index + 2] not in ("", " ", "\t", "\n", ";", "&", "|", "<", ">", "(", ")")):
                # `<&-evil`: bash closes the descriptor and reads `evil` as the next word; zsh
                # reads `-evil` as the target. The shells disagree, so the line is not read.
                return segments, False
            pending_redirect = redir
            continue

        # --- segment operators ---------------------------------------------
        operator = next((op for op in _SEGMENT_OPS if command.startswith(op, index)), None)
        if operator:
            flush_segment(piped=operator in ("|", "|&"), background=operator == "&", operator=operator)
            index += len(operator)
            if operator == "\n" and pending_heredocs:
                index = _read_heredocs(command, index, pending_heredocs)
                if index is None:
                    return segments, False
            continue

        # --- comments ------------------------------------------------------
        # An unquoted '#' starting a word comments out the rest of the line.
        if char == "#" and not started:
            before = command[:index]
            if before.rfind("${") > before.rfind("}"):
                # Inside an open `${NAME=value #x}` the `#` is part of the value, and the
                # shell goes on to run what follows the closing brace. The line is not read.
                return segments, False
            if open_groups:
                # zsh reads a `(` that opens a case pattern as part of the pattern, `#` and
                # blanks included: `case x in a) :;; (x # y) :;; esac; npm i z` runs the
                # install in zsh. Inside an open `(` the line is not read.
                return segments, False
            newline = command.find("\n", index)
            if newline == -1:
                break
            index = newline
            continue

        # --- grouping ------------------------------------------------------
        # `(` and `)` always bound a segment. `{` and `}` only do so when they
        # stand alone: `npm install {react,react-dom}` is brace EXPANSION, and
        # splitting it there would hide the package names from the dynamic
        # check instead of refusing them.
        if char == "(" and started:
            # A `(` glued to a word is not grouping: zsh runs `x(e:'cmd':)` as a glob
            # qualifier and `=(cmd)` as a substitution, bash has `@(...)` and arrays. The
            # lexer cannot say what it runs, so the line is not read with confidence.
            return segments, False
        if char == "(" and (pending_redirect or current.redirects or current.had_heredoc or any(
                word.quoted or word.text not in KEYWORDS for word in current.words)):
            # A `(` after a command's words opens no subshell: bash reads a syntax error, zsh
            # the start of a glob pattern that takes in blanks, `}` and `#` up to a `;`
            # (`npm install (} x # ; npm install y` runs the second install in zsh). After a
            # redirection or heredoc zsh runs the subshell with it (`<<E (sh)` feeds `sh`).
            # Only at the start of a command, or after keywords alone (`if`, `!`, `time`), is
            # it grouping. The line is not read.
            return segments, False
        if char in "()":
            open_groups = open_groups + 1 if char == "(" else max(0, open_groups - 1)
            flush_segment(operator=char)
            index += 1
            continue
        if char in "{}" and not started:
            following = command[index + 1:index + 2]
            if following in ("", " ", "\t", "\n", ";"):
                if current.words and not pending_redirect:
                    # After a command's words bash reads a lone `{` or `}` as one more
                    # argument; zsh reads `}` as the end of a group, or as an error. The
                    # shells disagree, so the line is not read with confidence.
                    return segments, False
                if pending_redirect or current.redirects or current.had_heredoc:
                    # zsh applies a redirection or heredoc written before `{` to the whole group
                    # (`<<<'npm i x' { sh; }` feeds the `sh`); bash reads a syntax error, or `{`
                    # as the file. The line is not read.
                    return segments, False
                flush_segment(operator=char)
                index += 1
                continue

        # A plain character, and with it every plain character that follows: none of the
        # branches above reads them, and `_mark` joins the fragments, so the word is the
        # same. Taken one at a time, a 200,000-character word cost the hook a second.
        run = _PLAIN_RUN.match(command, index)
        end = run.end() if run else index + 1
        parts.append((command[index:end], False))
        started = True
        index = end

    flush_segment()
    if separators and segments:
        segments[-1].closed_by = tuple(separators)
    if pending_heredocs:
        # An unterminated heredoc means the body was never closed; the text we
        # lexed is not the whole command.
        return segments, False
    return segments, not unread


def _heredoc_delimiter(command, index):
    """Read the delimiter after `<<` or `<<-` at `index`, as the shell reads the word.

    Returns (delimiter, strip, quoted, index after it). Quotes and backslashes are
    removed as the shell removes them (`E\\ OF`, `'E OF'` and `E"O"F` are `E OF`, `E OF`
    and `EOF`), and any of them makes the body literal text. A delimiter the lexer
    cannot read exactly as bash and zsh do (an expansion or substitution in it, an
    unterminated quote, nothing at all) is None: the line is not lexed.
    """
    strip = command.startswith("<<-", index)
    index += 3 if strip else 2
    while index < len(command) and command[index] in " \t":
        index += 1
    chars, quoted = [], False
    while index < len(command) and command[index] not in " \t\n;&|<>()":
        char = command[index]
        if char == "\\":
            if index + 1 >= len(command) or command[index + 1] == "\n":
                return None, strip, quoted, index
            chars.append(command[index + 1])
            quoted = True
            index += 2
            continue
        if char == "'":
            close = command.find("'", index + 1)
            if close == -1:
                return None, strip, quoted, index
            chars.append(command[index + 1:close])
            quoted = True
            index = close + 1
            continue
        if char == '"':
            close = command.find('"', index + 1)
            body = command[index + 1:close] if close != -1 else ""
            if close == -1 or any(c in body for c in "$`\\"):
                return None, strip, quoted, index
            chars.append(body)
            quoted = True
            index = close + 1
            continue
        if char in "$`":
            return None, strip, quoted, index
        chars.append(char)
        index += 1
    delimiter = "".join(chars)
    return (delimiter if delimiter else None), strip, quoted, index


def _read_heredocs(command, index, pending):
    """Consume heredoc bodies up to their delimiters, attaching each to the
    segment that opened it. Returns the new index, or None when a body is
    never closed."""
    while pending:
        delim, strip, quoted, owner = pending.pop(0)
        lines = []
        while True:
            end = command.find("\n", index)
            line = command[index:] if end == -1 else command[index:end]
            candidate = line.lstrip("\t") if strip else line
            if candidate == delim:
                index = length_or_end(command, end)
                break
            if end == -1:
                return None
            lines.append(line)
            index = end + 1
        if owner is not None:
            body = "\n".join(lines)
            owner.heredocs.append((body, not quoted))
            if not quoted:
                owner.substitutions.extend(_substitutions_in(body))
    return index


def length_or_end(command, end):
    return len(command) if end == -1 else end + 1


def _close_ansi_c(text, index):
    """Index of the `'` that closes a `$'...'` whose body starts at `index`, or -1.
    A backslash escapes the next character, `\\'` included."""
    while index < len(text):
        if text[index] == "\\":
            index += 2
            continue
        if text[index] == "'":
            return index
        index += 1
    return -1


def _close_backtick(text, index):
    """Index of the backtick that closes one opened just before `index`, or -1."""
    while index < len(text):
        if text[index] == "\\":
            index += 2
            continue
        if text[index] == "`":
            return index
        index += 1
    return -1


def _unescape_backtick(text):
    """Inside backticks a backslash quotes only `$`, a backtick and itself."""
    return re.sub(r"\\([$`\\])", r"\1", text)


def _close_double(text, index):
    """Index of the `"` that closes a string opened just before `index`, or -1.

    A substitution inside the string is skipped whole: the quotes inside
    `"$(cd "app" && ls)"` belong to the substitution, not to the string.
    """
    while index < len(text):
        plain = _DOUBLE_PLAIN.match(text, index)
        if plain:
            index = plain.end()
            continue
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == '"':
            return index
        if text.startswith("$(", index) or char == "`":
            close = (_close_paren(text, index + 2) if char == "$"
                     else _close_backtick(text, index + 1))
            if close == -1:
                return -1
            index = close + 1
            continue
        index += 1
    return -1


def _close_paren(text, index):
    """Index of the `)` closing a `$(`, `<(` or `>(` whose body starts at
    `index`, or -1. Quotes, nested substitutions, comments and heredoc bodies
    inside it are skipped, so a `)` or a quote in them does not end it."""
    depth = 1
    heredocs = []
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == "\n" and heredocs:
            index = _read_heredocs(text, index + 1, [(d, s, q, None) for d, s, q in heredocs])
            heredocs = []
            if index is None:
                return -1
            continue
        if char == "$" and text[index + 1:index + 2] in _SPECIAL_PARAMETERS:
            if text[index + 2:index + 3] in ("'", '"'):
                # Inside `$(...)` bash reads `$$'x'` as `$` and an ANSI-C string, zsh as `$$`
                # and a plain quote: the two shells disagree, so this is not read at all.
                return -1
            index += 2
            continue
        if text.startswith("$'", index):
            close = _close_ansi_c(text, index + 2)
            if close == -1:
                return -1
            index = close + 1
            continue
        if char == "'":
            close = text.find("'", index + 1)
            if close == -1:
                return -1
            index = close + 1
            continue
        if char == '"':
            close = _close_double(text, index + 1)
            if close == -1:
                return -1
            index = close + 1
            continue
        if char == "`":
            close = _close_backtick(text, index + 1)
            if close == -1:
                return -1
            index = close + 1
            continue
        if char == "#" and (index == 0 or text[index - 1] in " \t\n;&|("):
            newline = text.find("\n", index)
            if newline == -1:
                return -1
            index = newline
            continue
        if text.startswith("<<", index) and not text.startswith("<<<", index):
            delim, strip, quoted, index = _heredoc_delimiter(text, index)
            if delim is None:
                return -1
            if delim:
                heredocs.append((delim, strip, quoted))
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return -1


def _double_quoted(raw):
    """The text of a double-quoted string, and the substitutions in it.

    A backslash quotes only `$`, a backtick, `"`, itself and a newline, as in
    the shell; before any other character it stays, so `"npm\\_x"` keeps its
    backslash for whoever reads the text next (`env -S` applies escapes of
    its own).
    """
    out, found = [], []
    index = 0
    while index < len(raw):
        plain = _DOUBLE_TEXT.match(raw, index)
        if plain:
            out.append(plain.group(0))
            index = plain.end()
            continue
        char = raw[index]
        if char == "\\" and index + 1 < len(raw):
            following = raw[index + 1]
            if following == "\n":
                index += 2
                continue
            if following in '$`"\\':
                out.append(following)
                index += 2
                continue
            out.append(char)
            index += 1
            continue
        if raw.startswith("$(", index) or char == "`":
            if char == "`":
                close = _close_backtick(raw, index + 1)
                inner = None if close == -1 else _unescape_backtick(raw[index + 1:close])
            else:
                close = _close_paren(raw, index + 2)
                inner = None if close == -1 else raw[index + 2:close]
            if close != -1:
                found.append(inner)
                out.append(raw[index:close + 1])
                index = close + 1
                continue
        out.append(char)
        index += 1
    return "".join(out), found


def _substitutions_in(text):
    """The substitutions in an expanding heredoc body, where quotes are text."""
    found = []
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if text.startswith("$(", index) or char == "`":
            if char == "`":
                close = _close_backtick(text, index + 1)
                inner = None if close == -1 else _unescape_backtick(text[index + 1:close])
            else:
                close = _close_paren(text, index + 2)
                inner = None if close == -1 else text[index + 2:close]
            if close == -1:
                break
            found.append(inner)
            index = close + 1
            continue
        index += 1
    return found


def strip_assignments(words, loose=False):
    """Split leading NAME=VALUE words off the front of a segment.

    `CI=1 npm install react` must dispatch on `npm`, not on `CI=1`, and so
    must `CI="1" npm install react`: the shell reads a word as an assignment
    when its `NAME=` is unquoted, whatever the value's quoting. Returns
    (assignments, remaining_words).

    `loose` is for wrappers such as `env` and `sudo`, which parse their own
    arguments: to them `"X=a b"` is an assignment too, quotes and all.
    """
    assignments = []
    index = 0
    for word in words:
        if word.assign or (loose and re.match(r"^[^=\s-][^=\s]*=", word.text)):
            assignments.append(word)
            index += 1
            continue
        break
    return assignments, words[index:]


def strip_keywords(words):
    """Drop leading shell keywords so the real head is reachable.

    `time` takes `-p`. Followed by any other option it is the time utility,
    not the keyword: it is then kept as the head, a peel wrapper whose options
    the recognition table reads, so `time -v npm i x` is not read as `-v`.
    """
    index = 0
    while index < len(words) and words[index].text in KEYWORDS:
        if words[index].text == "time":
            start = index
            index += 1
            while index < len(words) and words[index].text in ("-p", "--"):
                index += 1
            if index < len(words) and words[index].text.startswith("-"):
                return words[start:]
            continue
        index += 1
    return words[index:]
