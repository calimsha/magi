"""The scrub (GLOSSARY: Scrub): what keeps internal names (`state/internal_names.py`) out of a client's document. The
internal ledger document does not pass it.

A secondary fact that holds one, such as a command or a cell of the attack chain, is left out whole, and the document
says so at its place (`Facts`). The finished document is then read for every name it still holds (`hits`): in a title,
an observed sentence, the report text or an asset. A document with any is refused and has no text."""
from __future__ import annotations

import posixpath
import re
import shlex
from collections.abc import Mapping

from magi.state import internal_names as IN

from .model import Hit

NOT_PRINTED = "_not printed: it holds a reference internal to the assessment_"
OPENING = "opening"                  # where a hit stands before a document's first heading
TITLE, FACTS = "title", "facts"      # where a hit stands in an entry's heading, and between it and the next one
_ANCHOR = re.compile(r'<a id="([^"]+)"></a>')
_HEADING = re.compile(r"(#{1,6}) (.+)")
_ROW = re.compile(r"\| \[[^\]]+\]\(#([^)]+)\) \|")      # a table row whose first cell links an entry


def _begins_word(before: str) -> bool:
    """Whether what follows `before` on a command line begins a word of it. Nothing does on a line below a here-doc's
    operator, which may be the here-doc's text."""
    lex = shlex.shlex(before + "x", posix=True, punctuation_chars=True)
    lex.whitespace_split, lex.commenters = True, ""
    try:
        return list(lex)[-1] == "x" and "<<" not in before.rpartition("\n")[0]
    except ValueError:                   # an open quote
        return False


class Facts:
    """The secondary facts of one client document. A value that may not be printed is kept in `withheld`."""

    def __init__(self, slug: str) -> None:
        self._slug = slug
        self.withheld: list[Hit] = []

    def clean(self, value: object, entry: str, where: str) -> bool:
        """Whether `value` holds no internal name; one that does is recorded as withheld from `where` of `entry`."""
        names = IN.find(str(value if value is not None else ""), self._slug)
        self.withheld += [Hit(entry, n.kind, n.text, where) for n in names]
        return not names

    def command(self, command: str, entry: str, where: str) -> str | None:
        """`command` with each `evidence/` path that begins a word cut to its file name. Any other such path may be a
        value sent or a pattern, and stays. None when what is left holds an internal name."""
        for n in reversed(IN.find(command, self._slug)):
            if n.kind == IN.EVIDENCE and (name := posixpath.basename(n.text)) and _begins_word(command[:n.start]):
                command = command[:n.start] + name + command[n.start + len(n.text):]
        return command if self.clean(command, entry, where) else None

    def cell(self, value: object, entry: str, where: str) -> object:
        """`value` as a document prints it: itself, or NOT_PRINTED when it holds an internal name."""
        return value if self.clean(value, entry, where) else NOT_PRINTED


def hits(text: str, ids: Mapping[str, str], slug: str) -> tuple[Hit, ...]:
    """Every internal name the document `text` holds, with the entry whose anchor or table row it stands at and the part
    its nearest heading names. `ids`: the document's rendered ids."""
    by_anchor = {rid.lower(): rid for rid in ids}
    entry, where = "", OPENING
    out: list[Hit] = []
    for line in text.splitlines():
        if (m := _ANCHOR.fullmatch(line)) is not None and m.group(1) in by_anchor:
            entry = by_anchor[m.group(1)]
            continue
        then = where
        if (m := _HEADING.fullmatch(line)) is not None:
            if len(m.group(1)) <= 2:
                entry = ""
            heads = bool(entry) and m.group(2).startswith(f"{entry}:")
            where, then = (TITLE, FACTS) if heads else (m.group(2).lower(),) * 2
        row = _ROW.match(line)
        under = by_anchor.get(row.group(1), entry) if row is not None else entry
        out += [Hit(under, n.kind, n.text, where) for n in IN.find(line, slug)]
        where = then
    return tuple(out)
