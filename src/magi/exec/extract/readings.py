"""The languages a line writes a source in (`_LANGUAGES`, by the name a row's slot gives) and where on the line a source's
own names stand, which name no host (`own_names`).

A name in a string or a comment of a source is read as the line's others are, and so is every name of a source that may
not reach its tool as written or that holds a command its client runs itself (`Slot.commands`)."""
from __future__ import annotations

import collections
import re
from collections.abc import Iterator
from typing import NamedTuple

from magi.exec.extract.arguments import named_whole
from magi.exec.extract.resolve import likely, slots
from magi.exec.extract.shell import literal_text
from magi.exec.extract.specs import rows
from magi.exec.extract.walk import Line, Span, made_at


class _Language(NamedTuple):
    """How a language writes strings and comments (`_code`), and which names of its code are its own (`_own`)."""
    strings: dict[str, tuple[str, str, str]]  # per text that opens a string: the one that closes it, the character
                                              # that escapes the next in it ("" none), the text that opens a field of
                                              # code in it ("" none)
    comments: tuple[tuple[str, str], ...]     # each text that opens a comment, the longest first, with the one that
                                              # ends it
    continues: str = ""                       # what continues a comment over the newline that ends it ("" nothing)
    names: re.Pattern[str] | None = None      # the names of its code that name no host; None: every one
    unsure: re.Pattern[str] | None = None     # text no source read so may hold


_LANGUAGES = {
    "jq": _Language({'"': ('"', "\\", "\\(")}, (("#", "\n"),), continues="\\"),
    # a variable and its members standing alone (`$x.Name`): text glued on makes the word an expandable string
    "powershell": _Language({'"': ('"', "`", "$("), "'": ("'", "", "")}, (("<#", "#>"), ("#", "\n")), names=re.compile(
        r"(?<![^\s({\[;,=|!])\$[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+(?![^\s;)}\],|(\[])"), unsure=re.compile("@[\"']")),
    # an identifier chain of three parts at most (`db.dbo.t`): a fourth names a linked server. `unsure`: what a shell other
    # than bash hands the client otherwise (an escape, `$`, `!`, `&`, a second `%`), a control character, a client's `:name`
    "sql": _Language({"'": ("'", "", ""), "[": ("]", "", "")}, (("--", "\n"), ("/*", "*/")), names=re.compile(
        r"(?<![\w.@#$])[A-Za-z_@#][\w@#$]*(?:\.[A-Za-z_@#][\w@#$]*){1,2}(?![\w@#$]|\.[A-Za-z_@#])"), unsure=re.compile(
        r"[\"\\`$!&\x00-\x1f\x7f]|%[^%]*%|(?<![:\w]):['A-Za-z!]")),
}
# A word of a source, where it may be a command of the client's (`Slot.commands`).
_WORD = re.compile(r"(?<![\w.])\w+(?![\w.])")
# PowerShell's assignment of a literal string to a variable.
_ASSIGNS = re.compile(r"\$([A-Za-z_]\w*)[ \t]*=[ \t]*(\"[^\"$`]*\"|'[^']*')")
# The commands a slot of whose row holds a source of one of them.
HOLDERS = frozenset(n for r in rows() if any({s.language, s.shell} & _LANGUAGES.keys() for s in r.slots())
                    for n in r.names)
_HOLDER = re.compile("|".join(map(re.escape, sorted(HOLDERS))), re.IGNORECASE)


def uncommented(src: str, language: str) -> str:
    """Source `src` of `language` with a blank for each character of its comments, but a newline that ends one."""
    syntax, found, out, at = _LANGUAGES.get(language), list[Span](), list[str](), 0
    if syntax is None or not any(opener in src for opener, _end in syntax.comments):
        return src
    _code(src, syntax, found)
    for start, end in found:
        out += (src[at:start], " " * (end - start - 1), "\n" if src[end - 1] == "\n" else " ")
        at = end
    return "".join((*out, src[at:]))


def _code(src: str, syntax: _Language, comments: list[Span] | None = None) -> list[Span] | None:
    """The spans of source `src` that are code: outside its strings and comments, and inside the fields a string opens.
    None where a string is left open or a comment's end is not certain. `comments` takes the spans of those read."""
    code: list[Span] = []
    stack: list[str | int] = []                         # each string open, by its opener; each field, by its `(`s
    start = i = 0
    while i < len(src):
        top = stack[-1] if stack else 0
        if isinstance(top, str):
            i, start = _in_string(src, i, syntax.strings[top], stack, start)
            continue
        comment = next((pair for pair in syntax.comments if src.startswith(pair[0], i)), None)
        if comment is not None:
            end = _comment_end(src, i + len(comment[0]), comment[1], syntax.continues)
            if end is None:
                return None
            if comments is not None:
                comments.append((i, end))
            code.append((start, i))
            start = i = end
            continue
        if src[i] in syntax.strings:
            code.append((start, i))
            stack.append(src[i])
        elif stack and src[i] in "()":
            stack[-1] = top + (1 if src[i] == "(" else -1)
            if stack[-1] == -1:
                code.append((start, i))
                stack.pop()
        i += 1
    return None if stack else [*code, (start, len(src))]


def _in_string(src: str, i: int, string: tuple[str, str, str], stack: list[str | int], start: int) -> tuple[int, int]:
    """One step of `_code` at `src[i]` in the string `string` describes (its closer, escape and field), the top of
    `stack`: (where the next step is, where the code after the string or in its field starts)."""
    closer, escape, field = string                      # a closer doubled in the string is that character
    if field and src.startswith(field, i):
        stack.append(0)
        return i + len(field), i + len(field)
    if src[i] == escape or src[i] == closer == src[i + 1:i + 2]:
        return i + 2, start
    if src[i] == closer:
        stack.pop()
        return i + 1, i + 1
    return i + 1, start


def _comment_end(src: str, at: int, end: str, continues: str) -> int | None:
    """Where the comment whose text starts at `at` of `src` ends, past `end`; None where that is not certain: one left
    open, or a line that ends in `continues`."""
    k = src.find(end, at)
    if k < 0:
        return len(src) if end == "\n" else None
    return None if continues and src[k - 1:k] == continues else k + len(end)


def _own(src: str, language: _Language) -> list[Span]:
    """Where in source `src` of `language` its own names stand: those of its code, none where it is not read so."""
    code = None if language.unsure is not None and language.unsure.search(src) else _code(src, language)
    if code is None or language.names is None:
        return code or []
    return [m.span() for m in language.names.finditer(src) if any(s <= m.start() and m.end() <= e for s, e in code)]


def _assigned(src: str) -> str:
    """PowerShell `src` with each variable it assigns a literal string, and names at one other place, assigned as bash
    assigns one, at the same offsets, so that a command called through it is the one it names."""
    named = collections.Counter(re.findall(r"\w+", src.lower()))
    # a blank in the value would split the command word
    return _ASSIGNS.sub(lambda m: f"{m[1]}={re.sub(r'\s', '_', m[2])}".rjust(len(m[0]))
                        if named[m[1].lower()] == 2 else m[0], src)


def own_names(line: Line) -> Iterator[Span]:
    """Where in `line` the own names of the sources it writes stand, for each argument in a language that stands on the line
    as written; of a line another shell runs, its commands' sources too (`sqlcmd -Q "…"` in PowerShell)."""
    for i in line.invocations() if _HOLDER.search(line.text) else ():
        name, words, args = i.invocation.name, i.command.words, i.args
        if name not in HOLDERS or name in line.defined or likely(i.words, i.invocation.word) or line.part(i.text).open \
                or (base := line.stands(i.text)) is None:
            continue
        first = len(words) - len(i.words) + i.invocation.word + 1            # which word its arguments start at
        for arg in slots(name, args):
            slot, w = arg.slot, words[first + arg.words[-1]]
            language = None if slot is None else _LANGUAGES.get(slot.language or slot.shell or "")
            if slot is None or language is None or not arg.value or not literal_text(w.text) or not named_whole(arg, args) \
                    or not set(slot.commands).isdisjoint(_WORD.findall(arg.value.lower())) \
                    or (at := made_at(w, len(args[arg.words[-1]]) - len(arg.value))) is None:
                continue
            inner = own_names(line.of(_assigned(arg.value))) if slot.kind == "line" else ()
            yield from ((base + at + s, base + at + e) for s, e in (*_own(arg.value, language), *inner))
