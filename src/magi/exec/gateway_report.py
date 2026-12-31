"""What a pod's gateway recorded, as the operator reads it (docs/architecture/operator.md, "The gateway's record"): the
contacts it refused, or would refuse once it enforces, each with the job at work when the first of them went out, and
the names nobody listed as the rows to commit. It reads the gateway's files and the ledger's run tables, and writes
nothing."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import groupby
from pathlib import Path
from typing import Any, Final, NamedTuple

from magi.addresses import hostname, in_domain
from magi.clock import parse_stamp
from magi.engagement.loader import engagement_in
from magi.state import EventStore
from magi.state import engagement_rules as ER
from magi.state.text import cut

from . import gateway as G
from .scope import ScopeCheck

SHOWN = 10               # the ports, names or paths of one destination listed before the rest is counted
LISTED = 500             # the destinations listed under one heading before the rest is counted
COMMAND_MAX = 120        # the characters of a job's command
NO_JOB: Final = "no job: the harness's own exec or your shell"
FAILED: Final = "answered 502 or 503 on HTTPS the gateway read inside: its own failure, or the site's"
MIRRORS: Final = "harness.default.yaml, under `pods.egress_extras.package_mirrors`"
FORBIDDEN: Final = "forbidden path"         # the keeper's reason for a refused page (docker/gateway/keeper.py)
OUT, IN, BROKEN = range(3)                                      # what a hit is, in the order the report gives them
_NAME = re.compile(r"([a-z0-9-]+\.)+[a-z][a-z0-9-]*")           # a name a row of `reaches` takes (`pipelines.Pipeline`)


class Span(NamedTuple):
    """Something that sent contacts from `start` to `end`: a job, or an install. `row`: where a host it needs is listed,
    "" for a worker's own command."""
    start: float
    end: float
    id: str
    command: str
    row: str = ""


class Hit(NamedTuple):
    """One recorded line the report counts, under `heading`."""
    side: int
    heading: str
    t: float
    refused: bool
    dst: str
    proto: str
    port: int
    names: tuple[str, ...]
    path: str = ""


def install(ended: float, seconds: float, what: str) -> Span:
    """The span of an install that ended at time `ended`, a whole second, after `seconds`."""
    return Span(ended - seconds, ended + 1, "an install", f"of {what}", MIRRORS)


def spans_of(store: EventStore) -> list[Span]:
    """The jobs the ledger's index holds. One whose end nobody saw may still run."""
    pipeline: dict[str, str] = {}
    ended: dict[str, float] = {}
    for e in store.log.tail(0, ("pipeline.run",)):
        if job := e.get("job"):
            pipeline[job] = e["pipeline"]
            if e["status"] == "ended" and (at := parse_stamp(e["ts"])) is not None:
                ended[job] = at.timestamp() + 1
    out = []
    for j in store.runs.jobs():
        name, over = pipeline.get(j.id), min((t for t in (j.end, ended.get(j.id)) if t is not None), default=None)
        said = (f"pipeline {name}: " if name else "") + cut(j.command, COMMAND_MAX) + (" (its end not recorded)" if over is None else "")
        out.append(Span(j.start, float("inf") if over is None else over, j.id, said,
                        f"content/pipelines/{name}.yaml, under `reaches`" if name else ""))
    return out


def held(spans: Iterable[Span], times: Iterable[float]) -> dict[float, list[Span]]:
    """The spans that hold each of `times`."""
    todo, live, out = sorted(spans, key=lambda s: s.start, reverse=True), [], {}
    for t in sorted(set(times)):
        while todo and todo[-1].start <= t:
            live.append(todo.pop())
        live = [s for s in live if s.end >= t]
        out[t] = [*live]
    return out


def _hits(d: Path, since: float) -> Iterator[Hit]:
    for c in G.contacts(d, since, float("inf")):
        if c["verdict"] != G.OPEN:
            inward = c["dir"] == "in"
            why = f"inward, {c['reason']}" if inward and not c["reason"].startswith("inward") else c["reason"]
            yield Hit(IN if inward else OUT, f"{c['verdict']}, {why}", c["t"], c["verdict"] == G.REFUSED, c["dst"], c["proto"],
                      c["port"], tuple(c["names"]))
    for w in G.web(d, since, float("inf")):
        to = (w["name"] or w["addr"], "", w["port"], (w["name"],) if w["name"] else (), w["path"])
        if w["verdict"] != G.OPEN:
            yield Hit(OUT, f"{w['verdict']}, {w['reason']}", w["t"], w["verdict"] == G.REFUSED, *to)
        if w["how"] == "bump" and w["status"] in (502, 503):
            yield Hit(BROKEN, FAILED, w["t"], False, *to)


def counted(d: Path, since: float) -> tuple[int, int]:
    """How many contacts since time `since` the gateway listed as refused or to refuse, and how many of them it
    refused."""
    kept = [h.refused for h in _hits(d, since) if h.side != BROKEN]
    return len(kept), sum(kept)


def network(d: Path) -> ER.Network | None:
    """What the client's report says of the outward contacts the gateway listed; None where none recorded anything."""
    if not G.recorded(d):
        return None
    out = [h for h in _hits(d, 0.0) if h.side == OUT]
    record = (G.last_state(d) or {}).get("record") or {}
    return ER.Network(len(out), sum(h.refused for h in out), sum(h.refused and h.heading.endswith(FORBIDDEN) for h in out),
                      bool(record.get("complete")) and not G.kept_from(d))


# ---------------------------------------------------------------- the text

def clock_of(now: float) -> Callable[[float], str]:
    """A time as the report writes it, UTC: with its date unless that is the day of `now`."""
    today = datetime.fromtimestamp(now, UTC).date()

    def said(t: float) -> str:
        at = datetime.fromtimestamp(t, UTC)
        return at.strftime("%H:%M:%S" if at.date() == today else "%Y-%m-%d %H:%M:%S")
    return said


def _some(items: Iterable[Any]) -> str:
    """The first `SHOWN` of `items` in order, then how many more."""
    every = sorted(items)
    more = f" and {len(every) - SHOWN} more" if len(every) > SHOWN else ""
    return ", ".join(map(str, every[:SHOWN])) + more


def printable(lines: Iterable[str]) -> str:
    """`lines` without a character that moves a terminal: names and paths are what a command of the pod sent."""
    return "\n".join("".join(c if c.isprintable() else "\ufffd" for c in line) for line in lines)


def _whole(d: Path, since: float, clock: Callable[[float], str]) -> list[str]:
    """What the record leaves out, as far as the gateway says; nothing for a whole one."""
    st = G.last_state(d) or {}
    record, out = st.get("record"), []
    if record is None:
        out.append("the gateway left no word on whether its record is whole")
    elif not record["complete"]:
        out.append(f"record incomplete since {clock(record['since'])}: {record['missed']} contacts not listed")
    if (st.get("names") or {}).get("capped"):
        out.append("the gateway learnt more names than it keeps")
    if (oldest := G.kept_from(d)) > since:
        out.append(f"lines before {clock(oldest)} may be gone: the gateway keeps its newest files alone")
    return out


def _names(d: Path) -> list[str]:
    """Which domains the gateway asks at the client's DNS server; nothing where it carries no VPN."""
    if (found := G.inside_domains(d)) is None:
        return []
    alone, first = map(_some, found)
    return [(f"DNS: asked at the client's server alone: {alone + ', ' if alone else ''}.local and the like; "
             f"there first: {first or 'no domain'}; outside first: any other name")]


@dataclass
class _Entry:
    """The hits of one destination under one heading."""
    hits: int = 0
    first: float = float("inf")
    last: float = float("-inf")
    ports: set[int] = field(default_factory=set)
    names: set[str] = field(default_factory=set)
    paths: set[str] = field(default_factory=set)

    def add(self, h: Hit) -> None:
        self.hits += 1
        self.first, self.last = min(self.first, h.t), max(self.last, h.t)
        self.ports.add(h.port)
        self.names |= {*h.names} - {h.dst}
        self.paths |= {h.path} - {""}


def _sent_by(spans: list[Span]) -> str:
    if len(spans) == 1:
        return f"job {spans[0].id}: {spans[0].command}"
    return f"one of: {', '.join(f'{s.id} {s.command}' for s in spans)}" if spans else NO_JOB


def report(store: EventStore, since: float, now: float) -> str:
    """The contacts since time `since` that were refused, or would be, by reason and destination, then the inward ones,
    then what failed in the gateway. What its record leaves out comes first, then who is asked for which names."""
    clock = clock_of(now)
    found: dict[tuple[int, str, str, str], _Entry] = {}
    for h in _hits(store.dir, since):
        found.setdefault((h.side, h.heading, h.dst, h.proto), _Entry()).add(h)
    lines, spans = [*_whole(store.dir, since, clock), *_names(store.dir)], spans_of(store)
    if not found:
        lines.append("no contact listed that was refused, or that `enforce` would refuse")
    entries = sorted(found.items(), key=lambda x: (*x[0][:2], x[1].first))
    for (side, heading), group in groupby(entries, key=lambda x: x[0][:2]):
        lines.append(heading)
        rows, every = [], list(group)
        holding = held(spans, (e.first for _, e in every[:LISTED])) if side != IN else {}
        for (_, _, dst, proto), e in every[:LISTED]:
            to = " ".join(filter(None, (dst, proto, _some(e.ports), _some(set(e.paths)))))
            when = clock(e.first) + (f" to {clock(e.last)}" if clock(e.last) != clock(e.first) else "")
            rows.append((to + (f" ({_some(e.names)})" if e.names else ""), f"{e.hits} contact{'s' * (e.hits > 1)} {when}",
                         "" if side == IN else _sent_by(holding[e.first])))
        wide = [min(max(len(r[n]) for r in rows), 60) for n in (0, 1)]
        lines += [f"  {to:<{wide[0]}}   {when:<{wide[1]}}   {by}".rstrip() for to, when, by in rows]
        if len(every) > LISTED:
            lines.append(f"  and {len(every) - LISTED} more destinations, in gateway/out/")
    return printable(lines)


def rows(store: EventStore, cfg: dict[str, Any], installs: Iterable[Span], since: float, now: float) -> str:
    """The names a pipeline's run or an install contacted since time `since` that were refused, or would be, and that no
    entry, rule or list names, as the rows to add to the file each goes to. `cfg`: harness.yaml."""
    known = G.rules(store, cfg)
    scope = ScopeCheck.from_engagement(engagement_in(store))
    exact, under = set(), []
    for p in (*known["names"], *known["deny_names"]):
        exact.add(p.removeprefix("*."))
        under += [p[2:]] if p.startswith("*.") else []
    asked: dict[str, set[float]] = {}
    for h in _hits(store.dir, since):
        for name in map(hostname, h.names if h.side == OUT else ()):
            asked.setdefault(name, set()).add(h.t)
    unlisted = {n: times for n, times in asked.items() if _NAME.fullmatch(n) and n not in exact
                and not any(in_domain(n, s) for s in under) and scope.entry_for(n) is None}
    holding = held([*spans_of(store), *installs], (t for times in unlisted.values() for t in times))
    found: dict[str, dict[str, str]] = {}
    for name, times in unlisted.items():
        for t in sorted(times):
            alone = len({s.row or s.id for s in holding[t]}) == 1
            for row in {s.row for s in holding[t]} - {""}:
                doubt = "" if alone else f"    # one of: {', '.join(f'{s.id} {s.command}' for s in holding[t])}"
                have = found.setdefault(row, {})
                have[name] = doubt and have.get(name, doubt)
    lines = _whole(store.dir, since, clock_of(now))
    for row in sorted(found):
        lines += [row, *(f"  - {name}{doubt}" for name, doubt in sorted(found[row].items()))]
    return printable(lines if found else [*lines, "no row to add: no pipeline's run and no install contacted a name nobody listed"])
