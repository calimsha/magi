"""The endpoints of a target that the coordinator learns without a crawl: from the documents in the engagement's
directory (`read`) and from the audit of the target's source code (`step`). The probe of a target's inputs reads them
beside what a crawl listed.

Each source's tables are those of its last reading: what a document or an audit no longer names is no longer known.
The documents are read at the run's start alone, so a changed one counts from the next start. Both sources are recorded
as the harness's driver, on no row."""
from __future__ import annotations

import asyncio
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from magi.addresses import host_of
from magi.engagement import endpoints as EP
from magi.engagement.models import ScopeEntry
from magi.engagement.scope_order import unfinished
from magi.mcp import artifacts as MA
from magi.redaction import redact_secret_text
from magi.state import artifacts as SA
from magi.state import changes as CH
from magi.state import rows as RW

from . import driver as DV
from . import passes as PS

if TYPE_CHECKING:
    from .loop import Coordinator

Tables = Mapping[tuple[str, str], bytes]
Found = Sequence[tuple[str, Tables, Mapping[str, int]]]         # (what names the endpoints, their tables, what no table takes)


def _one_host(e: ScopeEntry) -> str | None:
    """The host scope entry `e` names, None for one that names a range, a domain or no host."""
    return host_of(e.host or "") if e.kind in ("host", "url", "local_instance") else None


def _documents(eng_dir: Path, only: str | None) -> Found:
    """What each document of the engagement's directory names."""
    return [(d.name, EP.tables(got := EP.read(d, only)), got.unplaced) for d in EP.documents(eng_dir)]


async def read(c: Coordinator) -> None:
    """Read and record the documents of the engagement's directory. The parse runs off the event loop, because a large
    YAML file takes seconds."""
    hosts = {h for e in c.eng.scope.in_ if (h := _one_host(e)) is not None}
    _record(c, "documents", await asyncio.to_thread(_documents, c.eng_dir, next(iter(hosts)) if len(hosts) == 1 else None))


def _record(c: Coordinator, source: str, found: Found) -> None:
    """Record what a reading of `source` gave. Each new table is a line of the log; the endpoints that no table took
    are a line and a journal entry."""
    held = {SA.entry(t) for t in SA.reading(c.store.state, source)}
    if not (held or any(tables or unplaced for _, tables, unplaced in found)) or (ctx := DV.context(c, None)).scope is None:
        return
    event, left = MA.known(ctx, source, [(what, tables) for what, tables, _ in found])
    for t in event["tables"] if event is not None else ():
        if SA.entry(t) not in held:
            at = t["host"] if t["port"] == SA.ANY else f"{t['host']} port {t['port']}"
            c.log(f"  known endpoints of {at}, from {t['what']}: {SA.counted(SA.find(c.store.state, t['artifact']) or {})}")
    for n, (what, _, unplaced) in enumerate(found):
        if said := [*(f"{k} {why}" for why, k in unplaced.items()), *(f"those of {at}: {why}" for i, at, why in left if i == n)]:
            text = redact_secret_text(f"endpoints {what} names that no table holds: {'; '.join(said)}")
            c.log(f"  {text}")
            c.journal("run", text)


def _code(c: Coordinator) -> dict[str, tuple[str, ...]]:
    """The targets that run each repository, by the scope entries that name it as their source code."""
    out: dict[str, tuple[str, ...]] = {}
    for e in c.eng.scope.in_:
        if e.code and (host := _one_host(e)) is not None:
            out[e.code] = (*out.get(e.code, ()), host)
    return out


# what closes a repository (`scope_order.unfinished`), and the entry points its map holds
ROUTES = PS.Declared(frozenset({"coverage", "findings", "scope", "components"}), inputs=lambda c: tuple(_code(c).items()))


def step(c: Coordinator) -> None:
    """Record the routes of each repository a target runs, once the scope order counts the repository as closed."""
    def routes(lent: PS.Read, _moved: CH.Changes) -> list[tuple[str, Tables]]:
        if not (code := _code(c)):
            return []
        left = unfinished(lent.st, code)
        return [(repo, EP.tables(EP.routes(repo, RW.components_of(lent.st, lent.mp, repo), hosts)))
                for repo, hosts in code.items() if repo not in left]

    def record(found: list[tuple[str, Tables]]) -> bool:
        for repo, tables in found:
            what = f"source/{re.sub(r'[^A-Za-z0-9._-]+', '-', repo).strip('-')}"
            _record(c, f"source {repo}", [(what, tables, {})] if tables else [])
        return True
    c.steps.run(ROUTES, routes, record)
