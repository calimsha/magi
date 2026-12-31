"""The Markdown that the documents of both audiences share, and the sections they read the same way. A section given
`facts` is a client's: it prints no internal name, and says where it left out a command or a marker that holds one."""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from functools import partial

from magi.state import cve_tries as CT
from magi.state import lifecycle as LC
from magi.state import not_tested as NT
from magi.state.models import SEVERITIES

from .model import Entry, Row
from .scrub import NOT_PRINTED, Facts

NONE = "-"


def cell(value: object) -> str:
    """`value` as one table cell: on one line, a `|` escaped; NONE when empty."""
    text = " ".join(str(value if value is not None else "").split()).replace("|", "\\|")
    return text or NONE


def plain(text: str) -> str:
    """`text` on one line, no mark in it read as Markdown."""
    return re.sub(r"[*`<\[]", r"\\\g<0>", " ".join(text.split()))


def table(head: Sequence[str], rows: Iterable[Sequence[object]], *, once: bool = False) -> list[str]:
    """A table under `head`, one line per row; no lines at all without a row. With `once`, rows that read alike are one,
    and a last column says of each row how many times it stands, when any stands more than once."""
    body = [" | ".join(cell(v) for v in row) for row in rows]
    if once and len(times := Counter(body)) < len(body):
        head, body = [*head, "Times"], [f"{line} | {n}" for line, n in times.items()]
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head), *(f"| {line} |" for line in body), ""] if body else []


def fenced(text: str) -> list[str]:
    """`text` as a fenced code block, its fence longer than any run of backticks inside."""
    fence = "`" * max(3, 1 + max((len(m) for m in re.findall(r"`+", text)), default=0))
    return [fence, *text.splitlines(), fence]


def code(text: str) -> str:
    """`text` as inline code, whatever backticks it holds."""
    ticks = "`" * (1 + max((len(m) for m in re.findall(r"`+", text)), default=0))
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def anchor(rid: str) -> str:
    """The anchor a section of rendered id `rid` opens with."""
    return f'<a id="{rid.lower()}"></a>'


def link(rid: str) -> str:
    """A reference to the section of rendered id `rid` in the same document."""
    return f"[{rid}](#{rid.lower()})"


def grade_word(grade: str | None) -> str:
    """A proof grade as a document names it; a record without a checked proof has none."""
    return grade or "no checked proof"


def tally(entries: Sequence[Entry]) -> dict[str, int]:
    """How many of `entries` carry each severity, every severity named, then `unrated` when any is."""
    out = {s: sum(1 for e in entries if e.severity == s) for s in SEVERITIES}
    rest = sum(1 for e in entries if e.severity not in SEVERITIES)
    return {**out, **({"unrated": rest} if rest else {})}


def tally_words(entries: Sequence[Entry]) -> str:
    """`tally` as a clause: `1 critical, 2 high`; `none` for no entry."""
    return ", ".join(f"{n} {s}" for s, n in tally(entries).items() if n) or "none"


def reproduction(e: Entry, label: Callable[[Row], str], *, always: bool = False, facts: Facts | None = None) -> list[str]:
    """The reproduction of entry `e`: the commands of each row in order, and the text the last one's output holds.
    `label` heads a row's steps when several rows have some, or with `always`."""
    rows = [r for r in e.rows if r.steps]
    if not rows:
        return ["No checked proof of this finding names a command the ledger holds: no reproduction is given.", ""]
    out: list[str] = []
    for r in rows:
        if always or len(rows) > 1:
            out += [f"**{label(r)}**", ""]
        for n, s in enumerate(r.steps, 1):
            command = s.command if facts is None else facts.command(s.command, r.id, f"reproduction step {n}")
            out += ([f"Step {n}, {s.label}: {NOT_PRINTED}.", ""] if command is None
                    else [f"Step {n}, {s.label}:", "", *fenced(command), ""])
        if r.marker and (facts is None or facts.clean(r.marker, r.id, "expected output")):
            out += [f"Expected: the output of the last command holds {code(r.marker)}.", ""]
        elif r.marker:
            out += [f"Expected: a text in the output of the last command, {NOT_PRINTED}.", ""]
    return out


def not_tested(nt: NT.NotTested, facts: Facts | None = None) -> list[str]:
    """The section "Not tested". A client's leaves out the records behind a line (`Gap.refs`), and rows that then read
    alike are one."""
    names = facts is None
    tabled = partial(table, once=not names)

    def said(value: str, where: str) -> str:
        return value if facts is None else str(facts.cell(value, "", f"not tested, {where}"))

    def rows(gaps: Iterable[NT.Gap], where: str, *first: str) -> list[list[object]]:
        return [[*first, g.said, said(g.at, where), "; ".join(said(t, where) for t in g.text),
                 *(["; ".join(g.refs)] if names else [])] for g in gaps]
    record = ["Record"] if names else []
    out = ["### Not tested", ""]
    if nt.questions:
        out += ["#### Questions only the client can answer", "",
                *table(["Host", "What was seen", "Question", *record],
                       [[said(q.host, "question"), said(q.seen, "question"), said(q.asks, "question"),
                         *(["; ".join(q.refs)] if names else [])] for q in nt.questions])]
    for h in (*nt.left, *nt.looked):
        out += [f"#### {said(h.host, 'target')}", "",
                *tabled(["Part", "What", "Where", "Detail", *record],
                        [r for part, gaps in h.parts.items() for r in rows(gaps, h.host, NT.PARTS[part])])]
        accounts = "; ".join(said(a.line(refs=names), h.host) for a in h.accounts) or "nobody: no account was held"
        lists = ", ".join(x if names else x.replace("-", " ") for x in h.checklists) or "none"
        lacked = ("" if (g := h.unshared) is None else
                  f" {g.said.capitalize()} ({'; '.join(said(t, h.host) for t in g.text)}).")
        out += [f"Worked as {accounts}.{lacked} Lists of steps applied: {lists}.", ""]
        out += ["Answered steps, each on recorded evidence: "
                + "; ".join(said(g.line(refs=names), h.host) for g in h.rests) + ".", ""] if h.rests else []
    if nt.census or nt.seeds:
        out += ["#### Networks and wildcards", "", *table(["Range", "Assets"], [[s.seed, s.said] for s in nt.seeds]),
                *tabled(["Range", "What", "Where", "Detail", *record], [r for s in nt.seeds for r in rows(s.left, s.seed, s.seed)]),
                *([nt.census, ""] if nt.census else []),
                *tabled(["Group", *record], [[g.said, *(["; ".join(g.refs)] if names else [])] for g in nt.groups])]
    if nt.cves:
        out += ["#### A vulnerability tried on another host alone", "",
                *table(["Product", "Vulnerability", *(w.capitalize() for w in CT.WORDS.values())],
                       [[said(u.product, "product"), ", ".join(u.cves), *map(", ".join, u.hosts.values())] for u in nt.cves])]
    return out + ([nt.clear, ""] if nt.clear else [])


def coverage_counts(rows: Sequence[dict]) -> str:
    """The coverage rows `rows` counted by verdict in the client's words: `3 clean, 1 finding`; `none` without a row."""
    counts = Counter(LC.VERDICTS["client"][r["verdict"]] for r in rows)
    return ", ".join(f"{n} {v}" for v, n in sorted(counts.items())) or "none"
