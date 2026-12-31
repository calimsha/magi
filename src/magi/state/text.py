"""A recorded text as a brief, a lens or a console line shows it, on one line. What a record holds starts no line of its
own there, whoever wrote it."""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Sequence
from typing import Any

# Each character `str.splitlines` ends a line at, as `repr` spells it. `verbatim` doubles a backslash in the same pass,
# so that of a spelled-out break stays single.
_BREAKS = {ord(c): repr(c)[1:-1] for c in "\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029"}
_SPELLED = {ord("\\"): "\\\\", **_BREAKS}


def _capped(text: str, cap: int) -> str:
    return text if len(text) <= cap else text[:cap - 1] + "…"


def one_line(text: str) -> str:
    """`text` as written, each line break in it spelled out."""
    return text.translate(_BREAKS)


_STRING = r'"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"'
# a word of a console line: an option's value may be a JSON string or a flat JSON object, spaces and all
LINE_WORD = re.compile(rf'--[\w-]+=(?:{_STRING}|\{{(?:[^{{}}"]|{_STRING})*\}})(?!\S)|\S+')


def json_word(value: Any) -> str:
    """`value` as JSON that keeps its runs of spaces when the whitespace of a console line is collapsed."""
    return json.dumps(value, ensure_ascii=False).replace("  ", " \\u0020")


def option_word(value: str) -> str:
    """An option's `value` as a console line holds it: a JSON string where the line would not read it back as it is."""
    return value if LINE_WORD.fullmatch(f"--x={value}") and not value.startswith('"') else json_word(value)


def option_value(word: str) -> str:
    """The value that `option_word` wrote as `word`."""
    return json.loads(word) if re.fullmatch(_STRING, word) else word


def on_lines(rows: Iterable[str]) -> str:
    """`rows` as the text of a lens, a brief or a digest, each held to its line."""
    return "\n".join(map(one_line, rows))


def fitted(rows: Sequence[str], most: int, more: Callable[[int], str], *, later: int = 0) -> list[str]:
    """The first of `rows` that fit `most` characters as lines, each whole. A last line inside that bound, `more` of how
    many, counts those left out with the `later` rows the caller did not hand over."""
    rows, size = [one_line(r) for r in rows], 0
    if not later and sum(len(r) + 1 for r in rows) - 1 <= most:
        return rows
    total = len(rows) + later
    for n, r in enumerate(rows, 1):
        size += len(r) + 1
        if size + len(more(total - n)) > most:
            return [*rows[:n - 1], more(total - n + 1)]
    return [*rows, more(later)]


def cut(text: str, cap: int) -> str:
    """Prose `text` on one line, each run of whitespace one space, within `cap` characters."""
    return _capped(" ".join(text.split()), cap)


NAME_MAX = 80                                   # the characters of a short name
_NAME_FROM, _WORD_LOST = 24, 20                 # a clause ends past the first; a longer word is cut inside, not left out
_SCOUTS = re.compile(r"^Settle (?:lead )?F-\d+ on \S+?(?: by looking)?: ")      # the objective of the scout a lead was given
_LINK, _MARKS = re.compile(r"!?\[([^\]]*)\]\([^)\s]*\)"), re.compile(r"\*\*|`|^(?:#{1,6}|>|[-*]) ")
_WORD = re.compile(r"[a-z]+(?=[\s,;:?!]|$)")          # a first word that is no host, path or command
_CLAUSE = re.compile(rf"\?(?=\s|$)|\.(?=\s|$)|;| [-–—] | \((?=.{{{_NAME_FROM}}})")


def short_name(text: str, name: str | None = None) -> str:
    """What a list calls a record: the `name` its recorder gave it, whole, else the start of `text` up to a clause's
    end, within `NAME_MAX` characters."""
    given = " ".join((name or "").split())
    said = _MARKS.sub("", _LINK.sub(r"\1", _SCOUTS.sub("", given or " ".join(text.split()))))
    if not given and (end := _CLAUSE.search(said, _NAME_FROM)) is not None:
        said = said[:end.end() if end[0] == "?" else end.start()]
    if not given and len(said) > NAME_MAX:
        head = said[:NAME_MAX - 1]
        word = head.rfind(" ")
        said = (head if len(head) - word > _WORD_LOST else head[:word]).rstrip(" ,:") + "…"
    return said[:1].upper() + said[1:] if _WORD.match(said) else said


def verbatim(text: str, cap: int) -> str:
    """`text` on one line, exact but for the cap: backslashes are doubled, so no two texts read alike. The cap counts
    what is spelled out."""
    return _capped(text.translate(_SPELLED), cap)
