"""How each lead of the ledger stands (`leads`), and whether one may be picked for a host (`barred`).

docs/architecture/tracks.md (A picked host) tells what a pick is. One row works a picked host whole: its leads are those
the picks gave it and those it owes, and beside them stands what its scout ended there that no lead named (`Host.met`).
Once the host is a target, the row is a lead's row like any other and no picked host's.

How a row left a lead is read from that row's records alone (`ended`). What the row says of a lead with no end yet, or
of one whose finding was sent back, is added by `_standing`. A lead of no picked host is settled by a finding only once
its proof is checked (`_other`)."""
from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
from typing import TYPE_CHECKING, Any, Final, NamedTuple

from magi.addresses import address_key, hostname

from . import closures as CL
from . import dead_ends as DE
from . import facets as FC
from . import findings as F
from . import goals as GL
from . import holds as HD
from . import inventory as IV
from . import lifecycle as LC
from . import rows as RW
from . import scanned as SC
from . import tracks as TR
from .fold.scope import names_in_scope
from .rows import container_kind, find, row_named
from .text import short_name

if TYPE_CHECKING:
    from .log import Log
    from .store import EventStore

OPEN: Final = ""                                        # still owes its answer, and its host is no picked one
DUE, RUNNING, HELD, ASIDE = "due", "running", "held", "aside"
REVIEW, BACK, HOLDS, CLEAR, CLIENT, RULED_OUT, LEFT = "review", "back", "holds", "clear", "client", "ruled-out", "left"
DEPTH, SCOPE, BLOCK, UNPROVEN, DORMANT = "depth", "scope", "block", "unproven", FC.DORMANT
PROVEN: Final = (REVIEW, BACK, HOLDS)
WAITING: Final = (CLIENT, DEPTH, SCOPE, BLOCK)          # what a lead with an end may still wait for (`models.Waits`)
# how each reads after the lead's name; `{by}` is the id of the record that says so
WORDS: Final[Mapping[str, str]] = {
    DUE: "is not settled yet: its scout is due or runs", RUNNING: "is being settled by its scout",
    HELD: "is not settled yet: its row is on hold", ASIDE: "is not settled: the operator set it aside",
    REVIEW: "holds, and waits for its review: finding {by}", BACK: "holds, and its review sent finding {by} back",
    HOLDS: "holds: finding {by}", CLEAR: "does not hold ({by})", CLIENT: "is the client's to settle ({by})",
    DEPTH: "waits for a request roe.depth recon does not send ({by})", SCOPE: "waits for a host the scope does not hold ({by})",
    BLOCK: "waits for the host to answer us again ({by})", RULED_OUT: "was ruled out", LEFT: "is not settled",
    UNPROVEN: "ended without a checked proof", DORMANT: "waits for a condition ({by})"}
STATES: Final = tuple(WORDS)
UNSEEN: Final = frozenset({DUE, HELD, ASIDE, RULED_OUT})       # those that say nothing of whether a scout looked


class Pick(NamedTuple):
    """How one lead stands, or what a picked host's scout ended that no lead named, which goes by its record's id."""
    si: str                                     # the row that owes or ended it, "" for none
    id: str
    lead: Mapping[str, Any]                     # the findings row it is now, empty for what no lead named
    state: str
    record: Mapping[str, Any] = {}              # what gives its state
    why: str = ""
    asks: tuple[Mapping[str, Any], ...] = ()    # the dead ends that ask the client
    at: str = ""                                # what it is about, "" for the host of its row
    free: bool = False                          # a scout may be sent to it

    @property
    def host(self) -> str:
        return self.at or TR.host_of(self.si)

    @property
    def by(self) -> str:
        return str(self.record.get("id") or "the ledger")

    @property
    def title(self) -> str:
        return str(self.lead.get("title") or self.record.get("title") or self.record.get("objective") or "")

    @property
    def name(self) -> str:
        """Its short name."""
        return F.lead_name(self.lead) if self.lead else short_name(self.title, self.record.get("name"))

    @property
    def stands(self) -> str:
        return WORDS[self.state].format(by=self.by)

    @property
    def said(self) -> str:
        what = f"lead {self.id}" if self.lead else "a signal no lead named"
        return f"{what} on {self.host} {self.stands}" + (f": {self.why}" if self.why else "")


class Host(NamedTuple):
    """A picked host by its row: its `leads`, first the one it was opened for, and what its scout `met` beside them."""
    si: str
    leads: tuple[Pick, ...]
    met: tuple[Pick, ...]

    @property
    def host(self) -> str:
        return TR.host_of(self.si)

    @property
    def ends(self) -> tuple[Pick, ...]:
        return *self.leads, *self.met


def waits(log: Log) -> dict[str, str]:
    """What each dead end that names it waits for, by the id of the dead end."""
    return {e["id"]: e["waits"] for e in log.tail(0, ("deadend.add",)) if e.get("waits")}


def _unsettled(st: Mapping, si: str, lead: Mapping, facet: Mapping) -> str:
    """Why the lead still owes its answer though its scout is over: what undid the last one, else that it had none."""
    found, ended = FC.naming(st, si, facet)
    if (f := next((r for r in (*found, lead) if r.get("review") == "reject"), None)) is not None:
        return f"its review rejected finding {f['id']}" + (f": {f['note']}" if f.get("note") else "")
    if ended:
        d = ended[-1]
        return f"{d['id']} is {DE.status_of(d)}" if d["status"] in DE.OPEN else f"it was reopened after {d['id']}"
    return "its scout ended with no finding, no dead end and no question for the client"


def _judged(f: dict, si: str, fid: str) -> str:
    """How finding `f` stands (PROVEN) by what row `si` recorded of lead `fid`: the draft itself, an entry point or an
    instance of it. Of its instances the findings row says only how many wait for a review."""
    rid = next((rec for by, i, rec in reversed(f.get("facets") or []) if (by, i) == (si, fid)), f["id"])
    entry = find(f.get("entry_points") or (), "id", rid)
    waits = (F.review_pending(f) if rid == f["id"] else
             entry["status"] == F.PENDING if entry else F.instance_facts(f).get("n", {}).get(F.PENDING))
    return BACK if F.needs_revision(f) else REVIEW if waits else HOLDS


def _waiting(waited: Mapping[str, str], ds: Collection[Mapping]) -> dict[str, Any]:
    """The state, the reason and the client's questions of what the conditional dead ends `ds` keep waiting. One that
    asks the client goes before the others, and one that names nothing it waits for asks him."""
    asks = tuple(d for d in ds if waited.get(d["id"], CLIENT) == CLIENT)
    first = next(iter(asks or ds))
    return {"state": CLIENT if asks else waited[first["id"]], "record": dict(first), "asks": asks,
            "why": "; ".join(q for d in ds for q in d["unless"])}


def ended(st: Mapping, waited: Mapping[str, str], si: str, fid: str) -> Pick:
    """How the work of row `si` left lead `fid`, LEFT for one the row's records do not settle. `waited` is what `waits`
    gives, here and below."""
    host, lead = TR.host_of(si), FC.goes_by(st, fid)
    assert lead is not None, f"no findings row goes by lead {fid}"
    facet = FC.facet_on(st, si, lead)

    def told(state: str, record: Mapping | None = None, why: str = "") -> Pick:
        return Pick(si, fid, lead, state, record or {}, " ".join(why.split()))
    how, by, proof = FC.settled(st, si, facet)
    record = dict(by or {})
    if proof and lead["id"] == fid == record.get("id") and TR.host_of(lead["scope_item"]) != host:
        return told(LEFT, why=f"finding {fid} settles it on {TR.host_of(lead['scope_item'])}")       # picked there since
    if how == FC.CLOSED and "id" not in record:               # closed by a try, which only a handler records
        return told(HOLDS if proof else CLEAR, why=FC.settled_words(st, si, facet))
    if proof:
        state = _judged(record, si, facet["id"])
        return told(state, record, (record.get("note") if state == BACK else F.observed(record) or record.get("title")) or "")
    if how == FC.RULED_OUT:
        return told(RULED_OUT, why=record.get("reason") or "")
    if how == FC.CLOSED:
        return told(CLEAR, record, record.get("why") or seen(record))
    if how == FC.DORMANT:
        return Pick(si, fid, lead, **_waiting(waited, FC.waits_on(st, si, facet)))
    return told(LEFT, why=_unsettled(st, si, lead, facet))


def seen(d: Mapping) -> str:
    """What dead end `d` tried and how the target answered."""
    return ": ".join(str(d[k]) for k in ("objective", "failure_signature") if d.get(k))


def given(st: Mapping, si: str) -> list[str]:
    """The ids of the leads of picked host row `si`: the one it was opened for, those recorded on it that it owes or
    that became findings, and those a finding of it settled."""
    found = st["findings"]
    return list(dict.fromkeys([
        TR.lead_id(TR.split(si)[1] or ""),
        *(f["id"] for f in found if (f.get("lead_by") or {}).get("on") == si and (not F.is_lead(f) or FC.owing(st, f) == si)),
        *(i for f in found for by, i, *_ in f.get("facets") or () if by == si and i.startswith("F-"))]))


def unended(st: Mapping, si: str) -> list[Mapping[str, Any]]:
    """The findings rows of the leads that the scout of `si` still has to end; none on a row of no picked host."""
    return [p.lead for fid in given(st, si) if (p := ended(st, {}, si, fid)).state == LEFT] if TR.hostless(st, si) else []


def asked(lead: Mapping[str, Any]) -> str:
    """Lead `lead` as the scout that has to end it is told it."""
    saw = (lead.get("lead_by") or {}).get("saw")
    return f"lead {lead['id']}: {lead['title']}" + (f"\n  Seen: {saw}" if saw else "") + (
        f"\n  Where: {lead['fix_site']}" if lead.get("fix_site") else "")


def _met(st: Mapping, waited: Mapping[str, str], si: str) -> list[Pick]:
    """What the scouts of row `si` ended that no lead named: each finding its review did not reject, each dead end."""
    out = []
    for f in st["findings"]:
        if f.get("scope_item") == si and not f.get("lead_by") and f.get("review") != "reject" and not any(
                by == si for by, *_ in f.get("facets") or ()):
            state = _judged(f, si, f["id"])
            out.append(Pick(si, f["id"], {}, state, f, (f.get("note") if state == BACK else F.observed(f) or f.get("title")) or ""))
    for d in st["dead_ends"]:
        if d["target"] != si or any(n.startswith("F-") for n in DE.named(d)):
            continue
        if DE.conditional(d):
            out.append(Pick(si, d["id"], {}, **_waiting(waited, [d])))
        elif DE.closes(d):
            out.append(Pick(si, d["id"], {}, CLEAR, d, d.get("why") or seen(d)))
        else:
            out.append(Pick(si, d["id"], {}, LEFT, d, f"{d['id']} is {DE.status_of(d)}"))
    return out


def host(st: Mapping, waited: Mapping[str, str], si: str) -> Host:
    """Picked host row `si` as its records leave it."""
    return Host(si, tuple(ended(st, waited, si, fid) for fid in given(st, si)), tuple(_met(st, waited, si)))


def _standing(st: Mapping, row: Mapping, p: Pick, running: Collection[str]) -> Pick:
    """How lead `p` of `row` stands now, given the rows a scout is known to run on (`running`)."""
    if p.state not in (LEFT, BACK):
        return p
    if p.si in running:
        return p._replace(state=RUNNING, record={}, why="")
    if LC.row_held(st, row) is not None:
        return p._replace(state=HELD, record={}, why="")
    if p.state == LEFT and not LC.done(row):
        return p._replace(state=DUE, why="")
    if p.state == LEFT and row.get(LC.BY_OPERATOR):
        return p._replace(state=ASIDE, why="")
    return p


def of(st: Mapping, waited: Mapping[str, str], running: Collection[str] = ()) -> list[Host]:
    """Every picked host that is no target, in the order their rows were opened."""
    return [h._replace(leads=tuple(_standing(st, r, p, running) for p in h.leads)) for r in st["coverage"]
            if TR.hostless(st, r["scope_item"]) for h in (host(st, waited, r["scope_item"]),)]


def _other(st: Mapping, waited: Mapping[str, str], f: Mapping, owes: bool, proof: dict | None) -> Pick:
    """How lead `f` of no picked host stands. No finding but one with a checked proof (`proof`) settles it, and what it
    waits for is its target's to meet, so it reads DORMANT (`not_tested` asks the client what its dead end says he gives)."""
    fid, si, host = f["id"], FC.owing(st, f) or "", f.get("affected") or f["scope_item"]
    p = Pick(si, fid, f, OPEN, at=f["scope_item"] if TR.host_of(f["scope_item"]) == host else host)      # a repository's surface
    if owes:
        return p
    if proof is not None:
        return p._replace(state=_judged(proof, si, fid), record=proof, why=F.observed_of(proof) or proof.get("title") or "")
    end = ended(st, waited, si, fid)
    if end.state in PROVEN:
        return p._replace(state=UNPROVEN, why=f"{FC.settled_words(st, si, FC.facet_on(st, si, f))}, whose proof is not checked")
    return end._replace(state=DORMANT if end.state in WAITING else end.state, at=p.at)


def leads(store: EventStore, st: dict, running: Collection[str] = ()) -> tuple[list[Host], list[Pick]]:
    """How every lead of `st` stands, those of the picked hosts and the others as recorded, read in the caller's pin."""
    waited, proven = waits(store.log), FC.proofs(store, st)
    owed, may = {f["id"] for f in FC.unanswered(st)}, {f["id"] for f in pickable(st)}
    hosts = [h._replace(leads=tuple(p._replace(free=p.id in may) for p in h.leads)) for h in of(st, waited, running)]
    picked = {p.id for h in hosts for p in h.ends}
    return hosts, [_other(st, waited, f, fid in owed, find(st["findings"], "id", proven.get(fid)))._replace(free=fid in may)
                   for f in F.leads(st) if (fid := f["id"]) not in picked]


def looked(log: Log, fid: str) -> tuple[Mapping[str, Any], dict[str, str]]:
    """The record of the claim that lead `fid` asks, {} for none, and by host the lead each pick of that claim was for:
    the claim's first lead, or one made of it for that host."""
    recs = list(log.tail(0, ("lead.add", "lead.pick")))
    adds = {e["id"]: e for e in recs if e["kind"] == "lead.add"}
    while adds.get(fid, {}).get("asset"):
        fid = adds[fid]["basis"][0]
    alike = {fid}
    for lid, e in adds.items():
        if e.get("asset") and e["basis"][0] in alike:
            alike.add(lid)
    return adds.get(fid, {}), {TR.host_of(e["scope_item"]): lid for e in recs if e["kind"] == "lead.pick"
                               for lid in (e["lead"], *e.get("leads", ())) if lid in alike}


# ---------------------------------------------------------------- whether a lead may be picked for a host

OUT: Final = "{host} is not in scope, or an exclusion or a scope rule bars it: no scout looks at it"


def idle(st: Mapping) -> str:
    """Why the run sends a scout to no lead, "" while it may."""
    if not HD.recon(st):
        return ("roe.depth is not recon: a lead is settled by a handler once its host is a target: promote the host (inventory "
                "promote) and the run opens the lead's row")
    if GL.finish(st) is not None:
        return "your finish stands and the run starts nothing more: withdraw it first (finish-withdraw)"
    if GL.goals_met(st) and not any(g["kind"] == "coverage" for g in GL.in_force(st)):
        return "every goal in force is met, so the run starts no scout: add or reopen one first (goal add, goal reopen)"
    return ""


def _target(name: str) -> str:
    return f"{name} is a target: the run opens the rows of its leads itself, and works them once roe.depth is testing"


def _of_lead(st: dict, waited: Mapping[str, str]) -> Callable[[Mapping, str], str]:
    """A reader of why findings row `f`, which goes by lead id `fid`, is no lead a scout may be sent to, "" when it is.
    What an open row of a picked host owes is worked there already, picked itself or not."""
    owed = {f["id"] for f in FC.unanswered(st)}

    def why(f: Mapping, fid: str) -> str:
        si = FC.owing(st, f) or ""
        if f["id"] not in owed:
            si = next((by for by, i, *_ in f.get("facets") or () if i == fid), si)      # the row that settled it under its id
            return (f"{TR.host_of(si)} was looked at already: {ended(st, waited, si, fid).said}" if TR.hostless(st, si) else
                    f"{fid} is answered already: a finding or a dead end settles it, or it is ruled out (facet reopen opens it again)")
        if TR.kind_of(st, TR.host_of(f["scope_item"])).container:
            return f"{fid} is a repository's: its audit surfaces settle it, and no scout is sent to look at it"
        if not f.get("lead_by"):
            return f"{fid} was imported from another engagement: the row of its host reproduces it, once the host is a target"
        for name in (f["scope_item"], f.get("affected") or ""):
            if container_kind(st, name) is None and (target := row_named(st, name)) is not None:
                return _target(target)
        if TR.awaits_scout(st, si):
            return f"{fid} is picked already, or its host is: its scout is due or runs on {si}"
        return ""
    return why


def pickable(st: dict) -> list[dict]:
    """The leads nobody settled that a scout may be sent to, in the order recorded."""
    why = _of_lead(st, {})
    return [f for f in FC.unanswered(st) if not why(f, f["id"])]


def free(st: dict) -> dict[str, list[dict]]:
    """The leads a pick may still take, by the host each is about, or by its list or range where it names none. A pick
    of one takes all of its host's."""
    out: dict[str, list[dict]] = {}
    for f in pickable(st):
        out.setdefault(f.get("affected") or f["scope_item"], []).append(f)
    return out


def off(st: dict, fid: str, host: str) -> str:
    """Why lead `fid`, which nobody settled, may not be picked for `host` ("" when it names none), "" when the scope
    lets it. A target's leads need no pick."""
    if not host:
        return f"{fid} names no host: say which one of the inventory, as {fid}=<asset>"
    if (target := row_named(st, host)) is not None:
        return _target(target)
    if not names_in_scope(st, host) or CL.excluded(st)(host):
        return OUT.format(host=host)
    return ""


def barred(st: dict, waited: Mapping[str, str], fid: str, host: str, holds: Callable[[str], bool]) -> str:
    """Why no scout may be sent to look at lead `fid` on `host`, "" when one may. `fid` is "" for a lead still to be
    made for that host, `host` "" when none is named; `holds` says whether the inventory holds a host."""
    f = FC.goes_by(st, fid)
    if fid and (why := f"no lead {fid}" if f is None else _of_lead(st, waited)(f, fid)):
        return why
    return off(st, fid, host) or ("" if holds(host) else f"the inventory holds no {host}: name a host as it lists it")


def host_for(st: Mapping, fid: str, word: str = "") -> str:
    """The host a pick of lead `fid` is for: the one `word` names, else the lead's own, "" for a list or a range."""
    if not word and (f := find(st["findings"], "id", fid)) is not None and container_kind(st, f.get("affected") or "") is None:
        word = f.get("affected") or ""
    return IV.host(found[0]) if (found := IV.keyed(word)) else word


def refusal(store: EventStore, fid: str, host: str) -> str:
    """Why the claim of lead `fid` may not be picked for `host`, "" when it may. On a host where it was looked at, the
    lead picked there is asked about; where only others were looked at, a new lead for this host."""
    _, seen = looked(store.log, fid)
    lead = "" if host and seen and host not in seen else seen.get(host, fid)
    return barred(store.state, waits(store.log), lead, host, lambda h: bool(store.inventory.by_host(h)))


# ---------------------------------------------------------------- what its scout may ask

def goes_by(store: EventStore, name: str) -> set[str]:
    """What host `name` goes by: itself, and each name and address the map, a scan or the inventory gives it."""
    with store.borrowed() as (_, mp):
        known = RW.host_keyed(mp, name)
        at = {*SC.addresses(mp, [name]).get(name, ()), *(a for e in store.inventory.by_host(name) for a in e.get("resolves_to") or ())}
    return {name, *(RW.called(known) if known is not None else ()), *(k for a in at if (k := address_key(a)))}


def its_own(store: EventStore, si: str, named: str) -> bool:
    """Whether `named` is the host of picked row `si` (`goes_by`)."""
    return not goes_by(store, TR.host_of(si)).isdisjoint((hostname(named), address_key(named.strip())))
