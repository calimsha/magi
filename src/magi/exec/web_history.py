"""What the pod asked of the web, as a session and the operator read it (docs/architecture/operator.md, "The web
history"): the lines of the gateway's `web.log` (`gateway.web`), newest first under one filter, each with the job at
work when it went out."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, NamedTuple
from urllib.parse import urlsplit

from magi.addresses import host_matches
from magi.state import EventStore

from . import gateway as G
from . import requests as RQ
from .gateway_report import COMMAND_MAX, Span, held, spans_of

PAGE = 50
SCANNED = 400_000        # the lines one read looks at before it says how far back it came
LINE_SHOWN = 400         # the characters of a long line shown before the text looked for
WORDS: Final = ("host", "method", "status", "job", "verdict")


class FilterError(ValueError):
    """A filter that says nothing a line can be held to: the reason, as its reader is told it."""


@dataclass(frozen=True)
class Filter:
    """The lines asked for: `words` as `<word>=<text>` (`WORDS`), each of `texts` a part of the path."""
    words: dict[str, str]
    texts: tuple[str, ...]

    @classmethod
    def read(cls, q: str, host: str = "") -> Filter:
        words, texts = {"host": host.strip()} if host.strip() else {}, []
        for part in q.split():
            word, eq, value = part.partition("=")
            if eq and word in WORDS:
                words[word] = value.casefold()
            else:
                texts.append(part.casefold())
        if words.get("verdict") and not any(v.startswith(words["verdict"]) for v in G.VERDICTS):
            raise FilterError(f"no verdict {words['verdict']!r}: open, would or refused")
        return cls(words, tuple(texts))

    def takes(self, line: dict[str, Any]) -> bool:
        w = self.words
        return (host_matches(host_of(line), w.get("host")) and line["verdict"].startswith(w.get("verdict", ""))
                and w.get("method", line["method"].casefold()) == line["method"].casefold()
                and str(line["status"] or "").startswith(w.get("status", "").rstrip("x"))
                and all(t in line["path"].casefold() for t in self.texts))


class Row(NamedTuple):
    """A line of `web.log` and what was at work when it went out: one job, or several of which one sent it."""
    line: dict[str, Any]
    by: list[Span]


class Page(NamedTuple):
    """`rows`, and how many lines were left out since the reader may not see their host; `more`: the id older lines
    come before, "" at the end of the log; `back_to`: the time the read stopped at with the log not at its end."""
    rows: list[Row]
    withheld: int
    more: str
    back_to: float | None


def host_of(line: dict[str, Any]) -> str:
    """The host of a line: the name it bore, else the address it went to."""
    return line["name"] or line["addr"]


def page(store: EventStore, wanted: Filter, *, holds: Callable[[str], bool] | None = None, before: str = "") -> Page:
    """The first `PAGE` lines `wanted` takes, older than the line of id `before` where one is given, of the hosts
    `holds` allows (None: every one)."""
    spans, since, until, job = spans_of(store), 0.0, float("inf"), wanted.words.get("job")
    its = [s for s in spans if s.id == job]
    if its:
        since, until = min(s.start for s in its), max(s.end for s in its)
    elif job:
        raise FilterError(f"no job {job!r} is on record")
    lines = G.web(store.dir, since, until)
    if before:
        for line in lines:                      # the log to that line, which is read no further
            if line["id"] == before:
                break
    seen, rows, withheld, last, more = dict[str, bool](), list[dict[str, Any]](), 0, None, False
    for n, line in enumerate(lines):
        if more := len(rows) == PAGE or n == SCANNED:
            break
        last = line
        if not wanted.takes(line) or its and not any(s.start <= line["t"] <= s.end for s in its):
            continue
        host = host_of(line)
        if holds is not None and host not in seen:
            seen[host] = holds(host)
        if seen.get(host, True):
            rows.append(line)
        else:
            withheld += 1
    by = held(spans, (r["t"] for r in rows))
    at = last if more else None
    return Page([Row(r, by[r["t"]]) for r in rows], withheld, at["id"] if at else "",
                at["t"] if at and len(rows) < PAGE else None)


def address(line: dict[str, Any]) -> str:
    """Where a line went: an address as a browser writes it, or `host:port` of a session nobody read."""
    host, port = host_of(line), line["port"]
    host = f"[{host}]" if ":" in host else host
    if line["how"] == "splice":
        return f"{host}:{port}"
    return f"{'https' if line['how'] == 'bump' else 'http'}://{host}" + line["path"]


def command(span: Span) -> str:
    """The command of a job as shown beside a line."""
    return span.command[:COMMAND_MAX]


class Unread(ValueError):
    """An exchange nobody is shown: why, as its reader is told."""


def line_of(store: EventStore, ident: str) -> Row | None:
    """The line of id `ident` with what was at work; None when the log holds none."""
    line = next((x for x in G.web(store.dir, 0.0, float("inf"), f'"{ident}"') if x["id"] == ident), None)
    return None if line is None else Row(line, held(spans_of(store), [line["t"]])[line["t"]])


def opened(store: EventStore, ident: str, holds: Callable[[str], bool] | None = None) -> G.Exchange:
    """The exchange of id `ident`, of a host `holds` allows (None: any). `Unread` otherwise, naming what sent an
    exchange whose contents are not kept."""
    if (found := G.exchange(store.dir, ident)) is not None:
        if holds is not None and not holds(urlsplit(found.address).hostname or ""):
            raise Unread(f"exchange {ident} is on a host outside your scope")
        return found
    if (row := line_of(store, ident)) is None or holds is not None and not holds(host_of(row.line)):
        raise Unread(f"no line of the history your scope holds has the id {ident[:40]!r}")
    by = f" (job {', '.join(s.id for s in row.by)})" if row.by else ""
    raise Unread(f"the contents of {ident}{by} are not kept: " + (
        "the gateway did not open this session" if row.line["how"] == "splice" else
        "the gateway was not keeping them then, or they left for newer ones"))


class Shown(NamedTuple):
    """A message as a reader sees it: its first line and headers, the part of its body, and what is said of the rest."""
    head: str
    body: str
    note: str


def shown(m: G.Message, *, size: int, find: str = "") -> Shown:
    """`m` as shown, `size` characters of its body: from its start, or from the line `find` stands in where that is past
    them."""
    text = (m.read or b"").decode("utf-8", "replace") if is_text(m) else ""
    at = text.find(find) if find else 0
    start = max(text.rfind("\n", 0, at) + 1, at - LINE_SHOWN) if at + len(find) > size and at > 0 else 0
    body = text[start:start + size]
    if m.length and not text and m.read is not None:
        note = f"{m.header('content-type')[:80] or 'no text'}, {m.length} bytes, sha256 {m.sha256}"
    else:
        cut = f"{len(body)} of {len(text)} characters shown" if len(body) < len(text) else ""
        note = "; ".join(filter(None, (m.lacks, cut)))
    return Shown(m.head.decode("latin-1").replace("\r\n", "\n").rstrip(), body, note)


def is_text(m: G.Message) -> bool:
    """Whether what is kept of a body reads as text."""
    return m.read is not None and b"\0" not in m.read[:4000]


def request_of(found: G.Exchange) -> dict[str, Any]:
    """The request in the form the `request` tool takes, but for the headers the harness writes."""
    heads: dict[str, str] = {}
    for name, value in found.asked.headers():
        if not RQ.CARRIES.fullmatch(name) and name.casefold() != "user-agent":
            heads[name] = f"{heads[name]}, {value}" if name in heads else value
    body = (found.asked.read or b"").decode("utf-8", "replace") if is_text(found.asked) else ""
    return {"method": found.asked.head.split(b" ", 1)[0].decode("latin-1"), "address": found.address,
            **({"headers": heads} if heads else {}), **({"body": body} if body else {})}


def standing(d: Path) -> dict[str, Any] | None:
    """Since when the contents of what the gateway opened are kept and what they lack, as it last said; None while only
    the lines are kept."""
    return (G.last_state(d) or {}).get("history")
