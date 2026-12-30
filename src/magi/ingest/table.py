"""The `table` artifact kind (ADR-0033): the lines a pipeline lists, tab-separated under a line of column names, the
first of them `host`. The file is kept whole and read by column, by a later pipeline (`Artifact.rows`) and by `query`.

No line is an observation, so `select` returns no event. The artifact's own record says how many lines the table holds
of hosts in scope and, where a column is named `state`, how many of them hold each word of it. A target may have written
a field, so a text is counted by its name only when `models.STATE_WORD_RE` takes it. Any other, and any word past the
first `models.STATE_WORDS_MAX`, is counted under `other`."""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping

from magi.addresses import host_matches
from magi.engagement.artifacts import Artifact
from magi.state import models as M

from . import web as W
from .artifacts import Context, Entry, Kind, Page, Query, Selection, matcher

RULES_VERSION = 2                 # a change of what `select` returns bumps it
SHOWN_CHARS = 600                 # of an entry: a line of a dozen named columns, its URL among them
OTHER = "other"
_COLUMN = re.compile(r"[a-z][a-z0-9_]*")
_WORD = re.compile(M.STATE_WORD_RE)


def sniff(head: bytes) -> bool:
    """Whether `head`, a file's first bytes, is a table: every line has as many fields as the first has columns."""
    first, *rest = head.decode("utf-8", "replace").split("\n")
    names = first.removesuffix("\r").split("\t")
    return (len(names) > 1 and names[0] == "host" and len(set(names)) == len(names)
            and all(_COLUMN.fullmatch(n) for n in names)
            and all(line.count("\t") == len(names) - 1 for line in rest[:-1]))      # the last is cut, or empty


def _host(row: Mapping[str, str]) -> str:
    """The host a line is about, "" for a field that names none, which no scope holds."""
    try:
        return W.map_host(row["host"])
    except ValueError:
        return ""


def select(artifact: Artifact, ctx: Context) -> Selection:
    hosts: Counter[str] = Counter()
    outside: Counter[str] = Counter()
    words: Counter[str] = Counter()
    other = 0
    for _n, row in artifact.rows():
        host = _host(row)
        if host not in hosts and (host in outside or not ctx.in_scope(host)):
            outside[host] += 1
            continue
        hosts[host] += 1
        if "state" in row:
            word = row["state"]
            if _WORD.fullmatch(word) and (word in words or len(words) < M.STATE_WORDS_MAX):
                words[word] += 1
            else:
                other += 1
    out = Selection(count=hosts.total(), counts=dict(words),
                    covers=sorted({ctx.cover_of(h) for h in hosts})[:M.ARTIFACT_COVERS_MAX])
    if other:
        out.counts[OTHER] = out.counts.get(OTHER, 0) + other
    if outside:
        out.dropped.append(("out-of-scope host", ", ".join(h or "no host named" for h in sorted(outside)[:5]),
                            outside.total()))
    return out


def query(artifact: Artifact, q: Query) -> Page:
    """The lines that hold `q.text`. `<column>=<text>` asks one column of the table (`state=differs`), any other text
    the whole line."""
    column, given, text = (q.text or "").partition("=")
    named = bool(given) and column in artifact.columns()
    match = matcher(text if named else q.text, regex=q.regex)
    entries: list[Entry] = []
    matched = withheld = 0
    for n, row in artifact.rows():
        host = _host(row)
        if not host_matches(host, q.host) or not match(row[column] if named else "\t".join(row.values())):
            continue
        if not q.allowed(host):
            withheld += 1
            continue
        matched += 1
        if matched <= q.offset:
            continue
        if len(entries) == q.limit:
            return Page(entries, True, withheld, matched)
        entries.append(Entry(host, f"line {n}", " | ".join(f"{k}: {v}" for k, v in row.items())))
    return Page(entries, False, withheld, matched)


KIND = Kind("table", RULES_VERSION,
            "the lines a pipeline lists, tab-separated under a line of column names, `host` first: kept whole, its lines "
            "and the words of its `state` column counted in the ledger",
            sniff, select, query, SHOWN_CHARS)
