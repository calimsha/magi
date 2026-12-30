"""What answers a goal while the run only looks (`roe.depth: recon`): the records that the planner names for it
(`goal.records`). A naming declares nothing: the operator does, by approving the ask that shows them. The same naming
holds the leads that the planner finds worth a scout's look (`worth`); the operator alone picks.

A record goes by its own name: a finding or a lead (`F-3`), a dead end (`DE-2`), a recon step whose run gave a result
(`FT-7`), a host of the one list (`a.example.com`), a fact by the host it is on and its name (`a.example.com tls:443`).
The newest naming stands whole. What it names for a goal answers the goal as it was stated then: a `goal.set` of the
goal since leaves it unanswered."""
from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from typing import TYPE_CHECKING, Any, Final, NamedTuple

from . import facets as FC
from . import holds as HD
from . import inventory as IV
from . import picks as PK
from . import rank as RK
from . import recon as RCN
from . import rows as RW
from .findings import is_lead, lead_name
from .models import UNRATED

if TYPE_CHECKING:
    from .store import EventStore

KIND: Final = "goal.records"
CHANGE: Final = "goal.set"      # after it, what was named for the goal answers it no more
PICKS: Final = ("lead.pick", "lead.add")       # a pick, and a lead made of a picked one for another host


def _finding(f: Mapping[str, Any]) -> str:
    what, review = ("lead", "") if is_lead(dict(f)) else ("finding", f", review {f.get('review')}")
    return f"{what}: {f.get('title')} ({f.get('severity') or UNRATED}{review}, on {f.get('affected') or f.get('scope_item')})"


def _step(store: EventStore, fid: str) -> str | None:
    """Recon step `fid` in words, None unless it has a result."""
    return next((f"{x.name}: {len(s.hosts) - len(x.unseen)} of {len(s.hosts)} host(s) seen ({x.pipeline} on {s.called})"
                 for s in RCN.recon(store) for x in s.steps if x.id == fid and not x.why), None)


def _host(store: EventStore, name: str) -> str | None:
    """What the ranked list says of host `name`."""
    if (h := RK.ranking(store).get(name)) is None:
        return None
    return "; ".join([h.told, *([h.gave.by] if h.gave is not None else []), *(x.says for x in h.labels)])


def _fact(mp: Mapping[str, Any], name: str, what: str) -> str | None:
    h = RW.host_keyed(mp, IV.keyed_host(name) or name)
    return next((str(f["value"]) for f in reversed((h or {}).get("facts") or ()) if f["what"] == what), None)


def _said(store: EventStore, st: Mapping[str, Any], mp: Mapping[str, Any], ref: str) -> str | None:
    if (f := RW.find(st["findings"], "id", ref)) is not None:
        return _finding(f)
    if (d := RW.find(st["dead_ends"], "id", ref)) is not None:
        return f"dead end: {d['objective']}: {d['failure_signature']} (on {d['target']})"
    if FC.FACET_ID.fullmatch(ref):
        return _step(store, ref)
    name, _, what = ref.partition(" ")
    return _fact(mp, name, what) if what else _host(store, name)


def said(store: EventStore, refs: Iterable[str]) -> dict[str, str]:
    """What the ledger holds of each record of `refs`; one it does not hold is absent."""
    with store.pinned():
        st, mp = store.snapshot()
        found = {ref: _said(store, st, mp, ref) for ref in dict.fromkeys(refs)}
    return {ref: words for ref, words in found.items() if words is not None}


def changed(store: EventStore, at: int) -> set[str]:
    """The goals with a `goal.set` after position `at`."""
    return {e["id"] for e in store.log.tail(at, (CHANGE,))}


def named(store: EventStore) -> dict[str, list[str]]:
    """Goal -> the records the newest naming gives it; a goal changed since is absent."""
    if (ev := store.log.last(KIND)) is None:
        return {}
    since = changed(store, ev["seq"])
    return {a["goal"]: a["records"] for a in ev["answers"] if a["goal"] not in since}


class Worth(NamedTuple):
    """A lead named as worth a look."""
    lead: str
    pick: str       # as `lead settle` takes it
    host: str
    name: str
    why: str        # what the answer would change


def worth(store: EventStore) -> list[Worth]:
    """The leads of the newest naming that the operator has not picked since and may still pick; none while the run
    tests."""
    with store.pinned():
        if not HD.recon(st := store.state) or (ev := store.log.last(KIND)) is None or not ev.get("leads"):
            return []
        picked = {x for e in store.log.tail(ev["seq"], PICKS) for x in ([e["lead"], *e.get("leads", ())] if "lead" in e else e["basis"] if e.get("asset") else ())}
        named = [(x, PK.host_for(st, x["lead"], x.get("host") or "")) for x in ev["leads"] if x["lead"] not in picked]
        return [Worth(x["lead"], f"{x['lead']}={x['host']}" if x.get("host") else x["lead"], host, lead_name(FC.goes_by(st, x["lead"]) or {}), x["why"])
                for x, host in named if not PK.refusal(store, x["lead"], host)]


def answers(store: EventStore, goals: Collection[Mapping[str, Any]]) -> dict[str, dict[str, str]] | None:
    """Goal -> the records that answer it, each with what the ledger holds of it. None while the run tests: a goal is
    then met by the achieved facet that shows it."""
    with store.pinned():
        if not HD.recon(store.state):
            return None
        by = named(store)
        words = said(store, (r for g in goals for r in by.get(g["id"], ())))
    return {g["id"]: {r: words[r] for r in by.get(g["id"], ()) if r in words} for g in goals}
