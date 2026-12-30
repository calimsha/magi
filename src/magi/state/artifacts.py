"""The artifacts the ledger holds (`artifact.recorded`, ADR-0033), as every layer reads them: pure readers over the
snapshot's `artifacts` section, one row per content hash (`fold/artifacts.py`). The files are in the engagement
directory (`engagement/artifacts.py`); nothing here reads one."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Final, NamedTuple
from urllib.parse import quote

from magi.addresses import host_of, hostname, in_domain

from .frozen import rows_by

SECTION = "artifacts"
READINGS: Final = "known"  # the section of the known tables: a row a source, what its last reading gave
PREFIX_MIN = 8            # the hex digits of a hash a reader may name an artifact by
KNOWN: Final = "known"    # the `state` of a known table's line that the runs read
UPLOAD: Final = "upload"  # the `state` of a line, of a listing or a known table, whose request uploads a file
SOCKET: Final = "socket"  # the `state` of a listing's line of a WebSocket
READ: Final = (KNOWN, UPLOAD)    # the states of the lines of a known table a probe's table has
ANY: Final = "any"        # the port of a known table whose endpoints name none
IN_PART: Final = "read in part"        # what the `state` of a listing's line of a script the crawl cut opens with


def rows(st: Mapping) -> list[dict]:
    """Every artifact the ledger holds, in the order recorded."""
    return st.get(SECTION) or []


def listing(st: Mapping, *, kind: str | None = None, cover: str | None = None) -> list[dict]:
    """The artifacts of kind `kind` (any when None) that cover `cover` (any when None): a cover is a host or domain the
    artifact is about, and an artifact covers a host that is one of its covers or lies under one (case-insensitive)."""
    out = []
    for a in rows(st):
        if kind is not None and a["kind"] != kind:
            continue
        if cover is not None and not covers(a, cover):
            continue
        out.append(a)
    return out


def covers(artifact: Mapping, host: str) -> bool:
    """Whether `artifact` is about `host`: one of its covers, or a name under a cover."""
    h = hostname(host)
    return any(in_domain(h, hostname(c)) for c in artifact.get("covers") or ())


def find(st: Mapping, ref: str) -> dict | None:
    """The artifact whose hash is `ref` or starts with it (at least `PREFIX_MIN` digits), None for none or an ambiguous
    prefix."""
    ref = ref.strip().lower()
    if len(ref) < PREFIX_MIN:
        return None
    found = [a for a in rows(st) if a["hash"].startswith(ref)]
    return found[0] if len(found) == 1 else None


def counted(row: Mapping) -> str:
    """What the table artifact `row` holds, as its record counts it: its lines of hosts in scope and, of a table with a
    `state` column, how many of them hold each word."""
    return "; ".join(x for x in (f"{row.get('count', 0)} line(s)",
                                 ", ".join(f"{word} {n}" for word, n in (row.get("counts") or {}).items())) if x)


def field(text: str) -> str:
    """`text` as one field of a table's line: a character no line holds percent-encoded."""
    return "".join(c if c.isprintable() else quote(c, safe="", errors="replace") for c in text)


class Known(NamedTuple):
    """A known table (its artifact `row`): the endpoints of one host that `what`, no crawl, names, on `port`
    (a number, or `ANY`). `since`: the position of the reading that first listed the table as it is."""
    row: Mapping
    port: str
    what: str
    since: int


def reading(st: Mapping, source: str) -> Sequence[Mapping]:
    """The known tables the last reading of `source` gave (`models.KnownKept`)."""
    return next((r["tables"] for r in rows_by(st.get(READINGS) or (), "source", source)), ())


def entry(table: Mapping) -> tuple[str, str, str, str]:
    """What makes a known table of one reading and of the next the same: its host, port, what names it and its content."""
    return table["host"], table["port"], table["what"], table["artifact"]


def known(st: Mapping, host: str) -> list[Known]:
    """The known tables of `host`, one address or name as hosts compare, that the last reading of each source gave."""
    key = host_of(host)
    return [Known(rows_by(rows(st), "hash", t["artifact"])[0], t["port"], t["what"], t["since"])
            for r in st.get(READINGS) or () for t in r["tables"] if t["host"] == key]
