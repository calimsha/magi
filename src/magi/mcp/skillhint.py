"""The skill hint: the line that ends the reply to a handler's record and names skill material the session has not
opened that may cover what the record names (docs/architecture/worker-tools.md, Skills; rules/core.md §7). It is given
on a row that names no `TRACK`, whose brief points at no class of its own.

Only a record's specific fields are read, never its free text (`_FIELDS`). Each is one strict query of its words
without versions and numbers, and of a finding's URL the hint says the path alone. Past the share of the session's
context that takes new material (`WorkerContext.context_late`) the hint asks for a hand-back that carries the files to
the next stage. It records nothing."""
from __future__ import annotations

import contextlib
import functools
import re
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from itertools import takewhile
from typing import Any
from urllib.parse import urlsplit

from magi.skills.service import Open, SkillsService
from magi.state import models as M
from magi.state import tracks as TR
from magi.state.fold.findings import cred_targets
from magi.state.fold.map import fact_row, port_parts
from magi.state.text import cut
from magi.state.triggers import SERVICE_FACT_WHATS

from .results import with_note

HINTED = 2                          # the files one hint names at most
QUERIES = 6                         # the queries one record's hint runs at most, its first distinct ones
LABEL_MAX = 80                      # the characters the hint says of one field at most
_TOKEN = re.compile(r"[^\W_]+")     # a word's tokens, as the skills index splits it

Snapshot = Callable[[], tuple[dict, dict]]
Field = tuple[str, str]             # (what the record names, as the hint words it; the query it makes)


def hinted(ctx, evs: Sequence[Mapping[str, Any]], reply: str) -> str:
    """`reply` to the call that recorded `evs`, with its hint after it (`hint`). The record is made by then, so a hint
    that fails is a status line at most and never the reply's failure."""
    try:
        line = hint(ctx, evs)
    except Exception as e:  # noqa: BLE001 - the record stands: what fails here is only its reply's hint
        with contextlib.suppress(Exception):            # and the status line that says so
            if ctx.on_notice is not None:
                ctx.on_notice(f"skill hint not given: {type(e).__name__}: {e}")
        return reply
    return with_note(reply, line)


def hint(ctx, evs: Sequence[Mapping[str, Any]]) -> str:
    """The one hint for the records `evs` of a call, "" for none. What the session holds is read by skill and reference
    (`WorkerContext.opened`)."""
    if ctx.role != "handler" or not ctx.scope_item:
        return ""
    snapshot: Snapshot = functools.cache(ctx.store.snapshot)
    fields = [f for ev in evs if (read := _FIELDS.get(ev["kind"])) for f in read(ev, snapshot)]
    row = TR.coverage_row(snapshot()[0], ctx.scope_item) if fields else None
    if row is None or TR.is_track(row):
        return ""
    picked = _picked(ctx.skills, ctx.opened, fields)
    if not picked:
        return ""
    return _words([(o, _label(named)) for o, named in picked], late=ctx.context_late)


def _map(ev: Mapping[str, Any], snapshot: Snapshot) -> list[Field]:
    """The service and the product of each open port of a map record, then its facts that name one
    (`triggers.SERVICE_FACT_WHATS`)."""
    rec = (M.MapUpsertHost if ev["kind"] == "map.upsert_host" else M.MapUpsertComponent).model_validate(ev)
    out: list[Field] = []
    for spec in getattr(rec, "ports", ()):
        port, proto, state, (service, product, *_) = port_parts(spec)
        if state in (None, "open"):
            out += [(f"{port}/{proto} {name}", name) for name in (service, product) if name]
    for spec in rec.facts:
        fact = fact_row(spec if isinstance(spec, str) else spec.spec(), None, "medium")
        if fact["what"] in SERVICE_FACT_WHATS:
            out.append((f"{fact['what']}={fact['value']}", fact["value"]))
    return out


def _cred(ev: Mapping[str, Any], snapshot: Snapshot) -> list[Field]:
    """The services a credential record names, each with its target, as the store reads them."""
    if not (ev.get("valid_on") or ev.get("suspected_on") or ev.get("services")):
        return []
    st, mp = snapshot()
    named = cred_targets(st, mp, M.CredSet.model_validate(ev)).services
    return [(f"{service} on {target}", service) for target, services in named.items() for service in services]


def _finding(ev: Mapping[str, Any], snapshot: Snapshot) -> list[Field]:
    """The path of a finding's affected URL, never its userinfo, query or fragment, which can hold a secret. A host, an
    address or a sentence names none."""
    affected = str(ev.get("affected") or "")
    path = urlsplit(affected).path if "://" in affected else ""
    return [(path, path)] if path.strip("/") else []


# the records a hint follows, by kind: what of each names a service or a product
_FIELDS: dict[str, Callable[[Mapping[str, Any], Snapshot], list[Field]]] = {
    "map.upsert_host": _map, "map.upsert_component": _map, "cred.set": _cred, "finding.add": _finding}


def _query(value: str) -> str:
    """`value` as a strict query: each word up to its first token that starts with a digit (a version, a port), its
    tokens as one phrase: `nginx/1.18.0` is `nginx`, `ms-sql-s` stays."""
    words = ("-".join(takewhile(lambda t: not t[0].isdigit(), _TOKEN.findall(w))) for w in value.split())
    return " ".join(w for w in words if w)


def _picked(skills: SkillsService, held: Collection[Open], fields: Sequence[Field]) -> list[tuple[Open, str]]:
    """At most HINTED files, none of `held`, each with what of the record it may cover."""
    queries: dict[str, str] = {}
    for named, value in fields:
        if (q := _query(value)) and len(queries) < QUERIES:
            queries.setdefault(q, named)
    out: dict[Open, str] = {}
    for o, named in _offers(skills, held, queries):
        out.setdefault(o, named)
        if len(out) == HINTED:
            break
    return list(out.items())


def _offers(skills: SkillsService, held: Collection[Open], queries: Mapping[str, str]) -> Iterator[tuple[Open, str]]:
    """The files of `queries`, each with what of the record it may cover: the best of every query, then the second best
    of every one, and so on. A query runs only once its best is wanted."""
    ranked: list[tuple[str, list[Open]]] = []
    for q, named in queries.items():
        ranked.append((named, files := _covered(skills, q, held)))
        yield from ((o, named) for o in files[:1])
    for rank in range(1, max((len(files) for _, files in ranked), default=0)):
        yield from ((files[rank], named) for named, files in ranked if rank < len(files))


def _covered(skills: SkillsService, query: str, held: Collection[Open]) -> list[Open]:
    """The files `query` points at (`SkillsService.covering`), best first, none of `held`: its references, and its
    spines only when it matches no reference (rules/core.md §6)."""
    files = skills.covering(query)
    refs = [o for o in files if o.ref]
    return [o for o in refs or files if o not in held]


def _label(text: str) -> str:
    """`text`, a field of the record, on one line without control characters, cut at LABEL_MAX characters."""
    return cut("".join(c if c.isprintable() else " " for c in text), LABEL_MAX)


def _words(picked: Sequence[tuple[Open, str]], *, late: bool) -> str:
    """The hint's line: each file's call and what it may cover. When `late`, also the hand-back that carries the files
    to the next stage; without a `next_objective` no stage would carry them."""
    covers = "; ".join(f"{o.call} may cover {named}" for o, named in picked)
    if not late:
        return f"[harness] Skill hint, not opened in this session: {covers} (rules/core.md §7)."
    skill = picked[0][0].skill
    refs = [f"'{o.skill}/{o.ref}'" if o.ref else f"'{o.skill}'" for o, _ in picked if o != Open(skill)]
    them = "it" if len(picked) == 1 else "them"
    fields = [f"a next_objective that works {them}", f"next_skill='{skill}'",
              *([f"next_refs=[{', '.join(refs)}]"] if refs else [])]
    return (f"[harness] Skill hint, not opened in this session: {covers}. Your context is past its share for new "
            f"material: rather than open {them}, hand back with {', '.join(fields[:-1])} and {fields[-1]} "
            "(rules/core.md §7).")
