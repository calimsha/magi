"""The `github-code-search` artifact kind (ADR-0033): the hits of GitHub code searches for a client's domains and
names, as magi-core's `github-code` fetcher writes them (`exec/fetchers.py`). A hit names a repository and a file and
holds the fragments of it that matched.

The hostnames in the fragments that are in scope and that the inventory does not hold become assets of it, never
targets. A name out of scope is dropped and counted, since code names other parties' hosts too. The rest of a fragment
may hold anything a developer wrote: it is never recorded, and a query shows the line that holds the name but does not
match its text against it."""
from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

from magi.addresses import host_matches
from magi.engagement.artifacts import Artifact
from magi.state import inventory as IV
from magi.state import models as M

from .artifacts import Context, Entry, Kind, Page, Query, Selection, matcher

RULES_VERSION = 1            # a change of what `select` returns bumps it
NAMES_CAP = 5000             # the names one selection offers the inventory
SOURCE = "github"
LINE_SHOWN = 300             # the characters of a fragment line an entry shows
SNIFF_PREFIX = '{"fetch":"github-code-search"'
_NAME = re.compile(r"(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9-])")


def sniff(head: bytes) -> bool:
    return head.decode("utf-8", "replace").lstrip("\ufeff \t\r\n").startswith(SNIFF_PREFIX)


def _hit(line: str) -> dict[str, Any] | None:
    try:
        raw = json.loads(line)
    except ValueError:
        return None
    ok = isinstance(raw, dict) and isinstance(raw.get("repo"), str) and isinstance(raw.get("url"), str)
    return raw if ok else None


def _email_domain(before: str) -> bool:
    """Whether a name that follows `before` is the domain of an email address (`bob@`), not a host after the userinfo of
    a connection string (`postgres://user:pass@`)."""
    return before.endswith("@") and "://" not in (before.rsplit(None, 1) or [""])[-1]


def _names(hit: dict[str, Any]) -> Iterator[tuple[str, str]]:
    """Each hostname of `hit` once, with the first fragment line that holds it."""
    seen: set[str] = set()
    for frag in hit.get("fragments") or ():
        for text in str(frag).splitlines():
            for m in _NAME.finditer(text):
                if _email_domain(text[:m.start()]):
                    continue
                name = IV.keyed_host(m.group(0))
                if name is not None and name not in seen:
                    seen.add(name)
                    yield name, " ".join(text.split())[:LINE_SHOWN]


def select(artifact: Artifact, ctx: Context) -> Selection:
    out = Selection()
    found: dict[str, int] = {}                 # an in-scope name -> the first line that names it
    refused: dict[str, int] = {}
    scope: dict[str, bool] = {}
    for n, line in artifact.lines():
        if (hit := _hit(line)) is None:
            continue
        out.count += 1
        for name, _text in _names(hit):
            if name not in scope:
                scope[name] = ctx.in_scope(name)
            if not scope[name]:
                refused[name] = refused.get(name, 0) + 1
            elif len(found) < NAMES_CAP:
                found.setdefault(name, n)
    held = ctx.known_names(found)
    out.events = [M.InventoryUpsert(asset=k, cls="unknown", sources=[SOURCE], confidence="low",
                                    pointer=M.ArtifactPointer(artifact=ctx.artifact, at=f"line {n}")).model_dump(
        exclude={"actor"}, exclude_none=True) for k, n in sorted(found.items()) if k not in held]
    out.covers = sorted({ctx.cover_of(name) for name in found})[:M.ARTIFACT_COVERS_MAX]
    if refused:
        out.dropped.append(("out-of-scope name", ", ".join(sorted(refused)[:5]), sum(refused.values())))
    return out


def query(artifact: Artifact, q: Query) -> Page:
    """An entry for each hostname of each hit, whose host is that name."""
    match = matcher(q.text, regex=q.regex)
    entries: list[Entry] = []
    matched = withheld = 0
    for n, line in artifact.lines():
        if (hit := _hit(line)) is None:
            continue
        where = f"{hit['repo']}:{hit.get('path') or ''}"
        for name, fragment in _names(hit):
            if not host_matches(name, q.host) or not match(f"{name} {where} {hit['url']}"):
                continue
            if not q.allowed(name):
                withheld += 1
                continue
            matched += 1
            if matched <= q.offset:
                continue
            if len(entries) == q.limit:
                return Page(entries, True, withheld, matched)
            entries.append(Entry(name, f"line {n}", f"{where} {hit['url']} | {fragment}"))
    return Page(entries, False, withheld, matched)


KIND = Kind("github-code-search", RULES_VERSION,
            "GitHub code-search hits for the client's domain strings (magi-core's github-code fetcher): kept whole, the "
            "in-scope hostnames the fragments show selected into the inventory",
            sniff, select, query)
