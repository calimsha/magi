"""The Targets tab: the list of targets (`list_model`) and one of them (`detail`), the list of hosts by band (`build`)
and one of these (`frag_host`).

The list of hosts is that of `state/rank.py`, in its order, and the content files word its bands, signals, labels and
floor. Its text filter `?q=` takes an address, a CIDR or a text, over a host's name, its addresses, the names the map
gives these and its cluster's label. `?label=` takes several labels joined by a comma, and a host must have each.
`?firsts=1` keeps the first host of each cluster. A facet counts the hosts that match every filter but its own, a
label's but those of its group, so a count tells what picking it would leave."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from magi import addresses as A
from magi.commands import REGISTRY
from magi.commands.core import offered_at
from magi.commands.paging import whole_number
from magi.coordinator.gates import operator_waits
from magi.engagement.layout import worker_rows
from magi.engagement.loader import facet_places
from magi.state import EventStore
from magi.state import access as AC
from magi.state import closures as CL
from magi.state import facets as FC
from magi.state import findings as F
from magi.state import gates as GT
from magi.state import inventory as IV
from magi.state import lifecycle as LC
from magi.state import picks as PK
from magi.state import placement as HP
from magi.state import rank as RK
from magi.state import receipts as RC
from magi.state import recon as RCN
from magi.state import rows as RW
from magi.state import scanned as SC
from magi.state import supports as SU
from magi.state import tracks as TR
from magi.state.allocation import rank
from magi.state.db import TAIL_MAX
from magi.state.fold.control import SETTINGS
from magi.state.fold.handlers import SESSIONS
from magi.state.views import plan as PL

from .. import console as C
from ..gates import by_row, hold_shown, pending_gates
from ..viewmodels import TARGET_SORTS, filter_targets, scouted, targets
from . import Fragment, Reads, TabView
from .findings import LISTED, grouped, on_host, search, tallies
from .intel import fact_groups

# the commands the detail offers: on the target, its workers, its names, its facets and its past decisions
DETAIL_COMMANDS = offered_at("row", "worker", "vhost", "facet", "opening")
STARTS_SHOWN = 20       # a target's newest starts the detail lists
PORTS_SHOWN = 4         # the open ports that say what a host is where nothing else does
OWES = "owes"           # the state filter's word for the rows that owe a facet, whatever their status
STUCK = "stuck"         # its word for a row with no worker, and for one the stuck rule marked, whatever its status
SESSION = "session"     # who recorded what no run's newest record says: a session, the harness, or a run before it
_TRUE = frozenset({"1", "true", "yes", "on"})


def rows_of(st: EventStore, co: dict[str, Any]) -> tuple[dict[str, Any], list[dict]]:
    """The state of `st` and every target row of it, read in one pin; `co` is the coordinator's status."""
    with st.pinned():
        state, leases, _ = st.leased()
        t = st.projected(SESSIONS).tally()
        return state, targets(state, t.fresh, t.resumes, st.runs.sessions(), co, kept_back=SU.kept_back(state, st.map), leases=leases,
                              picked=PK.of(state, scouted(co)))


def annotate(rows: list[dict], pending: Mapping[str, list[dict]], alive: bool) -> None:
    """Give each row its `status`, and the gate that holds it the opening its answer is bound to. `pending`: the pending
    gates by row."""
    for x in rows:
        gates = pending.get(x["si"], [])
        x["status"], x["hold"] = C.status_of(x, gates, alive), hold_shown(x, gates)


def _ends(x: dict[str, Any]) -> list[dict[str, Any]]:
    """The leads of target row `x`, a picked host's, and what its scout met there; none for any other row."""
    return [*x["pick"]["leads"], *x["pick"]["met"]] if x["pick"] else []


def _line(x: dict[str, Any], counts: Mapping[str, int]) -> dict[str, Any]:
    """Annotated target row `x` as the list shows it; `counts`: its facets by state. `closed` and `live` count its child
    rows too, `calls` is the first worker's, and `pick` is set for a picked host, which is no target."""
    p, ru, w, g = x["pick"], x["rollup"], next(iter(x["workers"]), None), x["gate"]
    return {"id": x["si"], "name": p["host"] if p else x["name"], "where": "", "parent": None if p else x["parent"],
            "pick": {part: [{k: e[k] for k in ("id", "name", "state")} for e in p[part]] for part in ("leads", "met")} if p else None,
            "status": x["status"], "verdict": x["cov"].get("verdict"), "attempts": x["attempts"], "cap": x["cap"],
            "started": x["handler"] is not None, "closed": {k: ru[k] for k in ("rows", "closed")} if ru else None,
            "live": len(x["workers"]) + x["tracks_live"],
            "calls": {k: w[k] for k in ("calls", "budget")} if w and w["known"] else None,
            "stale": x["session_stale"], "marked": x["marked"] is not None, "gate": {k: g.get(k) for k in ("kind", "ask")} if g else None,
            "owes": sum(counts.get(k, 0) for k in FC.OWES)}


def _states(x: dict[str, Any]) -> set[str]:
    """What the state filter finds annotated target row `x` by, the facets it owes aside."""
    return {x["status"], *((STUCK,) if x["marked"] else ())}


def _flat(rows: list[dict]) -> list[dict]:
    """The rows `filter_targets` gives, each followed by those shown under it."""
    return [r for x in rows for r in (x, *x.get("shown", ()))]


def list_model(ctx, t: str, s: str, st: EventStore, d: Path, q: Mapping[str, str]) -> dict[str, Any]:
    """The Targets list for the query `q`: the lines of the targets, each followed by its rows, and of the picked hosts.
    The counts beside them are of the whole engagement, whatever the filter."""
    co = ctx.runs.status(d)
    state, rows = rows_of(st, co)
    annotate(rows, by_row(pending_gates(st, state, operator_waits(d, ctx.cfg, st))), co["alive"])
    f = {k: q.get(k, "") for k in ("q", "state", "sort")}
    mp = st.snapshot()[1]
    owing = {si for si, fs in PL.held(state, mp) if any(how in FC.OWES for _, how in fs)} if f["state"] == OWES else set()

    def text(x: dict[str, Any]) -> str:
        return " ".join((x["si"], x["name"], *(e[k] for e in _ends(x) for k in ("id", "name", "title")))).lower()
    found, named = search(f["q"], lambda x: [A.host_of(TR.host_of(x["si"])) or ""], text, text), f["q"].strip().lower()

    def hit(x: dict[str, Any]) -> bool:
        return ((found(x) or named in x["si"].lower())
                and (not f["state"] or f["state"] in _states(x) or x["si"] in owing))
    every, shown = _flat(filter_targets(rows, lambda _x: True, f["sort"])), {x["si"] for x in _flat(filter_targets(rows, hit))}
    top = [x for x in rows if not TR.is_track(x)]
    a, _pod = ctx.actions(t, s, slugs=("steer",), pod=False, store=st, state=state)
    picked = [x for x in rows if x["pick"]]
    return {**grouped(q, {"targets": [x for x in every if not x["pick"]], "picked": [x for x in every if x["pick"]]},
                      lambda x: x["si"] in shown, lambda x: _line(x, PL.row_counts(state, mp, x["si"]))),
            "targets": len(top), "covered": TR.tally(x["cov"] for x in top)[LC.COVERED],
            "held": sum(1 for x in top if x["held"]), "under": len(rows) - len(top) - len(picked),
            "picks": Counter(e["state"] for x in picked for e in _ends(x)),
            "f": f, "sorts": TARGET_SORTS, "states": [k for k in LC.STATUSES if any(k in _states(x) for x in rows)],
            "live_handlers": sum(1 for w in worker_rows(co) if w["key"].startswith("handler:")), "a": a}


def _linked_findings(state: dict[str, Any], x: dict) -> list[dict[str, Any]]:
    """The findings about row `x` or one of its child rows, in the order the ledger recorded them."""
    sis = {x["si"], *(k["si"] for k in x["tracks"])}
    return [{"id": f["id"], "title": f.get("title"), "severity": f.get("severity"), "review": f.get("review"),
             "scope_item": f.get("scope_item")}
            for f in F.findings(state) if F.rows_linked(f, sis)]


def detail(ctx, t: str, s: str, st: EventStore, d: Path, si: str) -> dict[str, Any] | None:
    """What the pane of row `si` shows, None when there is no such row. A command on a thing within the row, such as a
    facet or a past decision, lists among its `choices` only the things of this row it takes now."""
    co = ctx.runs.status(d)
    state, rows = rows_of(st, co)
    waits = operator_waits(d, ctx.cfg, st)
    pending = by_row(pending_gates(st, state, waits))
    annotate(rows, pending, co["alive"])
    x = next((r for r in rows if r["si"] == si), None)
    if x is None:
        return None
    held, kept_back = st.read(lambda snap, mp: (AC.by_name(snap, mp, AC.held(snap, mp, si)), SU.kept_back(snap, mp)))
    cands, _ = rank(state, held, kept_back, leases=st.leased()[1], places=facet_places(st))
    x["rank_why"] = next((c["why"] for c in cands if c["scope_item"] == si), None)
    with ctx.listing(t, s, pod=False, store=st, state=state) as c:
        a = ctx.records(c, slugs=DETAIL_COMMANDS, target=si)
        for slug, rec in a.items():
            for arg in REGISTRY[slug].takes if rec["available"] else ():
                rec["choices"][arg] = [k.value for k in REGISTRY[slug].candidates(c, arg, {"target": si}) if not k.why]
    card = C.card(st, x, state, co, pending.get(si, []))
    attempts = [{k: e.get(k) for k in ("ts", "facet", "outcome", "note")}
                for e in reversed(st.log.newest(("attempt",), limit=TAIL_MAX, scope_item=si))]
    with st.pinned():
        standing = RC.gate_rows(st.state, st.projected(GT.HISTORY), waits, row=si)
        opened = st.projected(GT.HISTORY).decided_under(si)
        snap, mp = st.snapshot()
    said = {GT.identity(g): g["answered"] for g in pending.get(si, []) if g["answered"]}
    for g in standing:
        if answer := said.get((g["handler"], g["step"])):           # answered already: the next pass applies it
            g["waits"] = GT.waits_for(True, answer)
    starts = [PL.start_data(e, st.log) for e in st.log.newest(("handler.spawn",), limit=STARTS_SHOWN, scope_item=si)]
    name = A.host_of(TR.host_of(si))
    mapped = bool(name and RW.hosts_naming(mp, (name,), lists=False, limit=1))
    return {"type": t, "slug": s, "x": x, "host": name if mapped else None, "co": co, "a": a, "card": card,
            "standing": standing, "decisions": [{**e, "opening": opened.get(e["at"])} for e in RC.row_decisions(st.log, si)],
            "attempts": attempts, "facets": PL.row_facets(snap, mp, si), "rank": PL.rank_data(snap),
            "starts": starts,
            "findings": _linked_findings(state, x)}


# ---------------------------------------------------------------- the list of hosts

@dataclass(frozen=True, slots=True)
class _Filter:
    """The filters of a request. A port that is no number, or a signal or label the content files do not hold, is no
    filter."""
    q: str
    port: int | None
    service: str
    signal: str
    labels: tuple[str, ...]
    cluster: str
    firsts: bool


def _filter(q: Mapping[str, str], file: RK.File) -> _Filter:
    signal, labels = q.get("signal", ""), q.get("label", "").split(",")
    return _Filter(q.get("q", "").strip(), whole_number(q.get("port")), q.get("service", "").strip().lower(),
                   signal if any(s.id == signal for s, _ in file.signals) else "",
                   tuple(x.id for x, _ in RK.labels().labels if x.id in labels), q.get("cluster", "").strip(),
                   q.get("firsts", "").lower() in _TRUE)


def _kept(v: TabView, f: _Filter, ranked: RK.Ranking) -> Callable[[RK.Host], bool]:
    """Whether a host passes the filters of `f` that are no facet."""
    mp = v.st.map
    at = SC.addresses(mp) if f.q or f.port is not None or f.service else {}
    names = RW.hostnames(mp) if f.q else {}
    held = RW.hosts_open(mp, f.port, f.service) if f.port is not None or f.service else None

    def places(h: RK.Host) -> tuple[str, ...]:
        return h.host, *at.get(h.host, ())

    def text(h: RK.Host) -> str:
        c = ranked.cluster(h.cluster)
        return "\n".join((*(n for p in places(h) for n in names.get(p, ())), c.label if c is not None else "")).lower()
    found = search(f.q, places, text, text) if f.q else None

    def kept(h: RK.Host) -> bool:
        c = ranked.cluster(h.cluster)
        return ((not f.cluster or h.cluster == f.cluster) and (not f.firsts or c is None or c.members[0] == h.host)
                and (held is None or not held.isdisjoint(places(h))) and (found is None or found(h)))
    return kept


def _why(h: RK.Host) -> str:
    """Why host `h` stands where it does: its first signal, else its best web reply, else where it was found; "" for
    none."""
    if h.signals:
        return h.signals[0].says + (f" (+{len(h.signals) - 1})" if len(h.signals) > 1 else "")
    return h.gave.by if h.gave is not None else h.found.said() if h.found is not None else ""


def _maps(mp: Mapping[str, Any], at: Mapping[str, list[str]], hosts: list[str]) -> dict[str, list[dict[str, Any]]]:
    """Each host of `hosts` -> what the map holds under its name and under its addresses (`at`)."""
    keyed = {m["host"]: m for m in RW.hosts_naming(mp, [n for h in hosts for n in (h, *at.get(h, ()))])}
    return {h: [keyed[n] for n in (h, *at.get(h, ())) if n in keyed] for h in hosts}


def build(v: TabView, out: dict[str, Any]) -> None:
    """The list of hosts under the request's filters, a group a band. A facet in use is kept at zero. `accounts` and
    `left` say what became of each seed's hosts, and what the recon left."""
    ranked, mp, file = v.st.ranking(), v.st.map, RK.table()
    f = _filter(v.q, file)
    known = {x.id: x for x, _ in RK.labels().labels}
    chosen = [known[x] for x in f.labels]

    def shows(h: RK.Host) -> bool:
        return not f.signal or any(s.id == f.signal for s in h.signals)

    def has(h: RK.Host, but: str = "") -> bool:
        return all(x in h.labels for x in chosen if x.group != but)
    base = [*filter(_kept(v, f, ranked), ranked.hosts)]
    by_signal = Counter(s.id for h in base if has(h) for s in h.signals)
    by_label = Counter(x.id for h in base if shows(h) for x in h.labels if has(h, x.group))
    matched = {h.host for h in base if shows(h) and has(h)}
    bands: dict[str, list[RK.Host]] = {b: [] for b in file.bands}
    for h in ranked.hosts:
        bands[h.band.id].append(h)
    page = grouped(v.q, bands, lambda h: h.host in matched, lambda h: h)
    names, rows = [h.host for g in page["groups"] for h in g["rows"]], RW.own_names(v.state)
    maps = _maps(mp, SC.addresses(mp, names), names)

    def line(h: RK.Host) -> dict[str, Any]:
        c = ranked.cluster(h.cluster)
        ports = {(p["proto"], p["port"]): p.get("service") for m in maps[h.host] for p in m.get("ports") or ()
                 if RW.port_open(p, None, "")}
        seen = ", ".join(f"{n}/{proto} {ports[proto, n] or ''}".rstrip() for proto, n in sorted(ports)[:PORTS_SHOWN])
        return {"id": h.host, "name": h.host, "where": _why(h) or seen, "place": h.place, "ports": len(ports),
                "alike": len(c.members) if c is not None else 1, "target": h.host in rows}
    for g in page["groups"]:
        g["rows"] = [line(h) for h in g["rows"]]
    seeds = RK.recon(v.st)
    cluster = ranked.cluster(f.cluster)
    out.update(page, f=asdict(f), cluster=cluster.label if cluster is not None else "",
               bands={b: {k: getattr(file.bands[b], k) for k in ("says", "promotes", "asks")} for b in page["tally"]},
               signals=[{"id": s.id, "says": s.says, "total": by_signal[s.id]} for s, _ in file.signals
                        if by_signal[s.id] or s.id == f.signal],
               labels=[{**x._asdict(), "total": by_label[x.id]} for x in known.values() if by_label[x.id] or x.id in f.labels],
               floor={"says": file.floor, "above": sum(h.band.promotes for h in base if h.host in matched)},
               accounts=RCN.accounts(seeds, RCN.HOSTS_SAID), left=RCN.words(seeds, RCN.HOSTS_SAID))


# ---------------------------------------------------------------- one host

def _told(st: Mapping[str, Any], mp: Mapping[str, Any], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The map hosts `rows` with who recorded each fact and port (`by`): the runs that said it, else SESSION. SESSION
    also stands beside the runs of a port on which the map differs from what they said."""
    keys = [h["host"] for h in rows]
    said, seen, ran = SC.facts(mp, keys), SC.ports(mp, keys), SC.port_runs(mp, keys)
    out = []
    for h in rows:
        runs: dict[tuple[str, str, str], list[str]] = {}
        for f in said.get(h["host"], ()):
            runs.setdefault((f["what"], f["method"], f["value"]), []).append(f["run"])
        facts = [{**f, "by": runs.get((f["what"], f["method"], f["value"]), [SESSION])} for f in h.get("facts") or []]
        scans = {(p["port"], p["proto"]): p for p in seen.get(h["host"], ())}
        ports = []
        for p in h.get("ports") or []:
            at = p["port"], p["proto"]
            alike = at in scans and all((p.get(k) or "") == v for k, v in scans[at].items())
            ports.append({**p, "by": [*ran.get(h["host"], {}).get(at, ()), *(() if alike else (SESSION,))]})
        out.append({**{k: h.get(k) for k in ("host", "hostnames", "tags", "os", "notes")},
                    "addresses": HP.recorded(st, h["host"]), "ports": ports, "facts_n": len(facts),
                    "fact_groups": fact_groups(facts)})
    return out


def _record(entry: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """What the inventory's `entry` says of the owner and of the client's register; None when it says no more than that
    the scope names the host, or that its owner is unknown."""
    if entry is None or (entry["cls"] in ("in", "unknown") and entry["evidence"] in ("", IV.NAMED) and not entry.get("bucket")):
        return None
    return {k: entry.get(k) for k in ("cls", "evidence", "bucket")}


def _listed(v: TabView, ranked: RK.Ranking, h: RK.Host) -> dict[str, Any]:
    """What the list says of host `h`. `missed`: the looks that have not reached it; `gave`: its web's best reply;
    `read`: what a scout read of it; `target`: a coverage row goes by it; `key`: what a promotion names it by."""
    c, asset = ranked.cluster(h.cluster), ranked.asset(h.host)
    reading = v.st.projected(IV.READINGS).all().get(h.host)
    return {"place": h.place, "of": len(ranked.hosts), "band": h.band.says, "asks": h.band.asks,
            "signals": [s.says for s in h.signals],
            "labels": [x.says for x in h.labels], "missed": list(h.missed), "gave": h.gave and h.gave._asdict(),
            "found": h.found and h.found.said(), "read": reading.says if reading is not None else None,
            "record": _record(v.st.inventory.get_many([asset]).get(asset) if asset is not None else None),
            "cluster": None if c is None else {"key": c.key, "label": c.label, "size": len(c.members), "first": c.members[0]},
            "target": h.host in RW.own_names(v.state), "key": ranked.key(h.host)}


def frag_host(v: TabView, out: dict[str, Any]) -> None:
    """The host `?host=` by its name or an address of it, None when no record holds it. `listed` is None for a host that
    the list does not hold, and `a` has commands for a host of the list alone."""
    out["host"], out["a"] = None, {}
    if (asked := A.host_of(v.q.get("host", ""))) is None:
        return
    mp, ranked = v.st.map, v.st.ranking()
    h = ranked.get(asked)
    host = h.host if h is not None else asked
    at = SC.addresses(mp, [host])
    names = dict.fromkeys((host, *at.get(host, ())))
    held = on_host(v, names.keys())
    row = next(filter(None, (RW.row_named(v.state, n) for n in names)), None)
    maps = _told(v.state, mp, _maps(mp, at, [host])[host])
    if h is not None or maps or row or any(held.values()):
        out["host"] = {"host": host, "listed": _listed(v, ranked, h) if h is not None else None, "addresses": at.get(host, []),
                       "maps": maps, "row": row, **held}
    if h is not None:
        why = ("it is a target already" if h.host in RW.own_names(v.state) else
               "" if h.found is None else "no entry of the scope holds it: add it to the scope first")
        out["a"] = v.actions_on("asset", ranked.key(h.host), why)


def frag_counts(v: TabView, out: dict[str, Any]) -> None:
    """How much the engagement holds, whatever a list's filter."""
    out.update(tallies(v), hosts=len(v.st.ranking().hosts), targets=sum(1 for r in v.state["coverage"] if not TR.is_track(r)))


# the list of hosts: `recon` reads a seed's leads with its steps, and what was recorded of a step
HOSTS = Reads(RK.SECTIONS | {"engagement", "coverage", "findings", "attempts", "dead_ends", "hosts", "host_addresses", "scope_rules", IV.READINGS, SC.SCANNED,
                             SETTINGS, *CL.KINDS},
              inputs={"settings": lambda v: v.settings, "tables": lambda v: v.tables})


EVERY = Reads(HOSTS.parts | LISTED.parts, inputs={**HOSTS.inputs, **LISTED.inputs})     # the hosts, and what the ledger holds on them


def reads(_v: TabView) -> Reads:
    return HOSTS


FRAGMENTS: dict[str, Fragment] = {
    "counts": Fragment(frag_counts, EVERY),
    "host": Fragment(frag_host, replace(EVERY, parts=EVERY.parts | {HP.ADDRESSES}, asked={"host": lambda v: v.q.get("host", "")}))}
