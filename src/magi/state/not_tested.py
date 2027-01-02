"""What a run did not test, read from the ledger each time and recorded nowhere. The debrief, the internal document and
the client's technical report print it with the same content, so a `Gap` keeps what every reader may see apart from the
internal names of the records behind it.

A target that is no container has one entry (`HostGaps`), over its row and its child rows. Each lead has one line there,
which also tells the dead ends it ended or waits by. The evidence an answered step rests on is a file the harness knows
is there; whether the answer is true, it does not know. A picked host that is no target has an entry that says so.

The assets of a network or wildcard that never became a target are counted and not listed, since there can be tens of
thousands."""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import cache
from typing import TYPE_CHECKING, Final, NamedTuple

from magi.addresses import address_key

from . import artifacts as SA
from . import attempts as AT
from . import closures as CL
from . import cve_tries as CT
from . import dead_ends as DE
from . import facets as FC
from . import gate_ask as GA
from . import gates as GT
from . import inventory as IV
from . import lifecycle as LC
from . import picks as PK
from . import pipeline_runs as RN
from . import placement as PL
from . import rows as RW
from . import scanned as SC
from . import tracks as TR
from .findings import FINDING_ID, is_lead
from .fold.map import CVES
from .pipeline_runs import Run
from .runs import CrackEnd
from .secret_gate import shown_cred

if TYPE_CHECKING:
    from .store import EventStore

PARTS: Final[Mapping[str, str]] = {
    "narrowed": "Left to a lead or a finding", "tried": "Tried, nothing shown",
    "silent": "Silent and not looked at more deeply",
    "recon": "Limits of the recon", "later": "Steps after the recon not done in full", "parked": "Parked",
    "runs": "Not covered by an automated run"}
SWEEP: Final = "sweep"                            # the phase that looks more deeply at what stayed silent
PART_OF: Final[Mapping[str, str]] = {"recon": "recon", "foothold": "recon", SWEEP: "silent"}   # any other phase: `later`
PARTIAL: Final = ("partial", "blocked")           # the answers that close a step and say it was not done whole
SERVICE: Final = "service-access"                 # the fact that says what a port that is not web gives to nobody
# the `state` words of a table's line of which not all was learnt
UNSENT: Final = ("not probed", "blocked", "logged out", SA.IN_PART)
SHORT: Final = ("one-of", "flag", "count", "version")      # the shapes of an answer that is one word
FINDING_SAID: Final[Mapping[str, str]] = {
    "accept": "a finding", "pending": "a finding no review has judged", "revise": "a finding its review sent back",
    "reject": "a finding its review rejected"}
NO_TARGET: Final = "no target: only what is named here was looked at or was to be, and nothing else of it was tested"
_UNWORKED, _OPEN = ("narrowed", "a lead, not worked"), ("narrowed", "a lead, left open")
# The part and the words of a lead by how it stands (`picks`). A picked one with no end yet has none here: `_looked`.
LEAD_SAID: Final[Mapping[str, tuple[str, str]]] = {
    PK.OPEN: _OPEN, PK.LEFT: _OPEN, PK.UNPROVEN: ("narrowed", "a lead, closed without a proof"),
    PK.REVIEW: ("narrowed", FINDING_SAID["pending"]), PK.BACK: ("narrowed", FINDING_SAID["revise"]),
    PK.HOLDS: ("narrowed", FINDING_SAID["accept"]), PK.CLEAR: ("tried", "a lead, tried and no flaw shown"),
    PK.CLIENT: ("narrowed", "a lead, for the client to answer"), PK.RULED_OUT: ("parked", "a lead, ruled out"),
    **dict.fromkeys((PK.DEPTH, PK.SCOPE, PK.BLOCK, PK.RIGHT, PK.PORT, PK.DORMANT), ("narrowed", "a lead, waiting for a condition"))}
STEP_SAID: Final[Mapping[str, str]] = {
    FC.OPEN: "not done", FC.WAITING: "said not to apply, with no ruling on it", FC.RULED_OUT: "ruled out",
    FC.DORMANT: "waiting for a condition"}
LOOKED: Final = "not done: it does more than look, and waits for testing"      # a step of `facets.waits_for_testing`
RUN_SAID: Final[Mapping[str, str]] = {
    "started": "started, and no end of it is recorded", "ended": "did not complete", "empty": "found nothing to run on",
    "refused": "could not be started", "failed": "did not complete"}
VERDICT_SAID: Final[Mapping[str, str]] = {**LC.VERDICTS["client"], "finding": "a finding", "clean": "nothing found"}
NOT_SHARED: Final = ("access control between accounts was not tested in full: two accounts of each role were asked for, and "
                     "fewer were held")
LEFT_OUT: Final = "left out"                      # what a known table's `state` opens with for an endpoint no run reads
KNOWN_SAID: Final[Mapping[str, str]] = {          # by what a known table was read from; any other is a document
    "source": "the source code names", "served": "a description it serves lists"}
A_RUN: Final = "an automated run"                 # one whose pipeline has no words of its own (`Terms.runs`)


class Terms(NamedTuple):
    """What each pipeline does, in the content's words, which name no pipeline (`runs`), and the pipelines that send
    values to inputs without an account (`probes`)."""
    runs: Mapping[str, str] = {}
    probes: Collection[str] = frozenset()


class Gap(NamedTuple):
    """One thing left untested. A client's document leaves out `refs`, the internal names of the records behind it, and
    judges each recorded text it quotes (`text`) alone."""
    said: str
    at: str = ""                            # where on the target: a port, a route, an account, a product
    text: tuple[str, ...] = ()
    refs: tuple[str, ...] = ()

    def line(self, *, refs: bool = True) -> str:
        named = f" [{'; '.join(self.refs)}]" if refs and self.refs else ""
        return (f"{self.at}: " if self.at else "") + self.said + (f" — {'; '.join(self.text)}" if self.text else "") + named


@dataclass(frozen=True)
class HostGaps:
    """One target: what is left of it, by part (`PARTS`), and what the rest of its work stands on."""
    host: str
    parts: Mapping[str, tuple[Gap, ...]]
    accounts: tuple[Gap, ...]               # those it was worked as
    checklists: tuple[str, ...]             # those a step of which was opened on its rows, even if withdrawn since
    rests: tuple[Gap, ...]                  # its answered steps with their evidence
    unshared: Gap | None = None             # that it had too few accounts to test access control between them

    @property
    def nothing(self) -> bool:
        return not any(self.parts.values()) and self.unshared is None


class Question(NamedTuple):
    """What only the client can say of `host`: what was `seen` there and the question as it was asked (`asks`)."""
    host: str
    seen: str
    asks: str
    refs: tuple[str, ...]


class SeedGaps(NamedTuple):
    """A container row: how many of its assets were found, seen live and worked, and what is `left` of its census."""
    seed: str
    found: int
    live: int
    worked: int
    left: tuple[Gap, ...]

    @property
    def said(self) -> str:
        return f"{self.found} asset(s) found, {self.live} seen live, {self.worked} worked"


class Group(NamedTuple):
    """A cluster of the list of hosts with hosts nobody worked. A client reads `first` as it is, so it may hold no text
    of a target."""
    first: str                              # why its first host stands where it does (`Host.stands`)
    hosts: int
    worked: Mapping[str, int]               # the worked hosts by verdict
    checked: int                            # not worked, but looked at for one claim: a finding, or a pick
    refs: tuple[str, ...]

    @property
    def left(self) -> int:
        return self.hosts - sum(self.worked.values()) - self.checked

    @property
    def said(self) -> str:
        found = ", ".join(f"{n} {VERDICT_SAID[v]}" for v, n in self.worked.items())
        return "; ".join([
            f"{sum(self.worked.values()) or 'none'} of {self.hosts} hosts alike examined" + (f" ({found})" if found else ""),
            *([f"{self.checked} looked at for one claim alone"] if self.checked else []),
            f"{self.left} seen by the census alone", f"the first in the list: {self.first}"])


@dataclass(frozen=True)
class NotTested:
    """All that the run left untested."""
    hosts: tuple[HostGaps, ...] = ()        # the targets that are no container
    looked: tuple[HostGaps, ...] = ()       # the picked hosts, which are no targets
    questions: tuple[Question, ...] = ()
    cves: tuple[CT.Untested, ...] = ()      # tried on another host alone
    seeds: tuple[SeedGaps, ...] = ()
    groups: tuple[Group, ...] = ()          # of several hosts
    alone: int = 0                          # the clusters of one host, which nobody looked at
    bare: int = 0                           # the hosts in no cluster, which nobody looked at
    leads: tuple[Sequence[PK.Host], Sequence[PK.Pick]] = (), ()     # as `hosts` and `looked` were read from them

    @property
    def left(self) -> list[HostGaps]:
        return [h for h in self.hosts if not h.nothing]

    @property
    def clear(self) -> str:
        done = [h.host for h in self.hosts if h.nothing]
        return (f"Nothing is left of {', '.join(done)}: every step in force there is answered, and no lead, dead end or "
                "run is open.") if done else ""

    @property
    def census(self) -> str:
        hosts = self.alone + sum(g.left for g in self.groups)
        return " ".join([
            *([(f"{hosts} host(s) in {self.alone + len(self.groups)} group(s) were examined by the census alone; "
               f"{self.alone} of the groups hold one host, which nobody looked at.")] if hosts else []),
            *([(f"{self.bare} host(s) are in no group, since the census recorded nothing to compare them by, and nobody "
               "looked at them.")] if self.bare else [])])


NOTHING: Final = NotTested()


def not_tested(store: EventStore, st: dict, mp: Mapping) -> NotTested:
    """What the run of `store`'s ledger did not test. `st` and `mp` are borrowed from `store`, and the call belongs in
    the same pin."""
    terms = store.terms()
    units = TR.units(st)
    seeds = {si: kind for r in units if (kind := RW.container_kind(st, si := r["scope_item"])) is not None}
    rows = {si: TR.host_rows(st, si) for r in units if (si := r["scope_item"]) not in seeds}
    picked, others = PK.leads(store, st)
    picks = [p for h in picked for p in h.ends]
    read = _Read(st, FC.leads_by_row(st), {p.id: p for p in (*picks, *others)}, _placed(st),
                 DE.unconfirmed(st), terms, cache(lambda si: _stages(store, si)), cache(lambda: _starts(store)),
                 {si: (g["status"], held) for _, g in store.projected(GT.HISTORY).accounts_asks()
                  for si, held in GT.accounts_of(g).items()}, store.runs.cracks())
    mapped = RW.machines(st, mp, rows)
    verdicts = {n: r["verdict"] for r in units if any(map(worked, rows.get(si := r["scope_item"], ())))
                for n in (*RW.names_of(si), *(h["host"] for h in mapped.get(si, ()) if not RW.is_map_host(h, si)))}
    looked = {p.si: p.host for p in picks if p.state not in PK.UNSEEN or _closed(store, p.si)}
    groups, alone, bare = _groups(store, st, mp, seeds, verdicts, looked.values()) if seeds else ((), 0, 0)
    asks = [Question(p.host, PK.seen(d), q, (p.id, f"on {p.si}", d["id"])) for p in picks for d in p.asks for q in DE.questions(d)]
    asks += [Question(TR.host_of(d["target"]), PK.seen(d), q, (f"on {d['target']}", d["id"])) for d in st["dead_ends"]
             if DE.conditional(d) and not TR.hostless(st, d["target"]) for q in DE.questions(d)]
    return NotTested(tuple(_host(read, mp, si, rows[si], mapped[si], _runs(st, si)) for si in rows), _looked(picks, looked), tuple(asks),
                     tuple(CT.untested(st, mp, store.projected(CVES))), _seeds(store, read, mp, seeds, verdicts), groups, alone, bare, (picked, others))


def _closed(store: EventStore, si: str) -> bool:
    """Whether a scout of picked host row `si` ever ended, which closed it. The row itself forgets that at a second
    pick, so the log is asked."""
    return store.log.scoped(si, ("coverage.close",)) is not None


def _looked(picks: Sequence[PK.Pick], looked: Collection[str]) -> tuple[HostGaps, ...]:
    """The entry of each picked host: that it is no target, then a line for each lead and for what its scout ended
    beside them. `looked`: the rows a scout looked at."""
    out: dict[str, dict[str, list[Gap]]] = {}
    for p in picks:
        parts = out.setdefault(p.host, {name: [Gap(NO_TARGET)] if name == "recon" else [] for name in PARTS})
        part, said = LEAD_SAID.get(p.state) or (_OPEN if p.si in looked else _UNWORKED)
        parts[part].append(Gap(said, p.record.get("fix_site") or p.lead.get("fix_site") or "",
                               _texts(p.record.get("title") or p.title, PK.seen(p.record) if p.state == PK.CLEAR else None,
                                      p.why if p.state == PK.RULED_OUT else None),
                               (p.id, f"on {p.si}", *([p.by] if p.record else []))))
    return tuple(HostGaps(host, {name: tuple(gaps) for name, gaps in parts.items()}, (), (), ()) for host, parts in out.items())


class _About(NamedTuple):
    """What a step or a run is about, as every reader is told it, and the ledger's own name where that differs."""
    at: str = ""
    refs: tuple[str, ...] = ()


def _runs(st: Mapping, si: str) -> list[tuple[_About, Run]]:
    """The newest run of each pipeline of row `si` about each port or account."""
    return [(_About(k.subject, (k.account,) if k.account else ()), r) for k, r in RN.of(st, si).items()]


def _starts(store: EventStore) -> dict[str, int]:
    """The ledger position of the start of each pipeline's job, by the job."""
    return {e["job"]: e["seq"] for e in store.log.tail(0, ("pipeline.run",)) if e["status"] == "started" and e.get("job")}


def _stages(store: EventStore, si: str) -> dict[str, int]:
    """Per facet of row `si`, the number of stages that named it and ended with no record on it."""
    return FC.stages_on(store.log.tail(0, FC.STAGE_KINDS, scope_item=si))[0]


@dataclass(frozen=True)
class _Read:
    """What the reading of every target shares, read once."""
    st: dict
    leads: Mapping[str, Sequence[dict]]
    stands: Mapping[str, PK.Pick]                    # how each lead stands, by its id
    placed: Mapping[str, Sequence[dict]]
    lapsed: Collection[str]
    terms: Terms
    stages: Callable[[str], Mapping[str, int]]
    starts: Callable[[], Mapping[str, int]]
    accounts: Mapping[str, tuple[str, Mapping]]      # row -> how the newest ask for its accounts stands, and what it holds
    cracks: Mapping[str, CrackEnd]                   # job -> how it ended, for each that cracked hashes


def _placed(st: Mapping) -> dict[str, list[dict]]:
    """The findings and leads that name a site, by their target."""
    out: dict[str, list[dict]] = {}
    for f in st.get("findings") or ():
        if f.get("fix_site"):
            out.setdefault(TR.host_of(f.get("scope_item") or ""), []).append(f)
    return out


def worked(row: Mapping) -> bool:
    """Whether a session worked `row`. A row deferred later still shows it by its work calls."""
    return LC.state(row) in (LC.IN_PROGRESS, LC.COVERED, LC.REVISIT) or bool(row.get("work_calls"))


def _about(st: Mapping, f: Mapping) -> _About:
    s = f.get("subject") or {}
    label = str(s.get("label") or "")
    if s.get("per") == "account":       # the accounts of one credential go by its reference
        c = next((c for c in st.get("cred_approvals") or () if s["key"] == (k := FC.subject_key(c["cred"], c["cred"]))
                  or s["key"].endswith(f"/{k}")), None)
        ref = () if c is None else (shown_cred(c)[0],)
        return _About(label if c is None or label != c["cred"] else "an account with no name recorded", ref)
    if s.get("per") in ("row", "seed", "deadend", "goal"):         # the target itself, or a record only the ledger names
        return _About(refs=() if s["per"] in ("row", "seed") else (label,))
    return _About(label)


def _value(a: Mapping) -> str:
    """The answer in a step's records `a` (`facets.held`), its names joined."""
    v = (a.get("answer") or {}).get("value")
    return ", ".join(v) if isinstance(v, Sequence) and not isinstance(v, str) else str(v or "")


def _texts(*parts: str | None) -> tuple[str, ...]:
    return tuple(" ".join(p.split()) for p in parts if p)


def _step(st: Mapping, f: Mapping, state: str, a: Mapping, effort: str = "", refs: Sequence[str] = ()) -> Gap:
    """What declared step `f` leaves: how it stands, or the answer that closed it, and why. `a` is what stands of its
    records (`facets.held`)."""
    about = _about(st, f)
    why = (a.get("said") or {}).get("reason") if state == FC.WAITING else FC.ruling(st, f, state).get("reason")
    said = LOOKED if FC.waits_for_testing(st, f) else STEP_SAID.get(state) or f"answered {_value(a).lower()}"
    return Gap(f"{f['name']}: {said}", about.at, _texts(why, effort), (*about.refs, f["id"], *refs))


def _host(r: _Read, mp: Mapping, host: str, rows: Sequence[dict], mapped: Collection[Mapping],
          ran: Sequence[tuple[_About, Run]]) -> HostGaps:
    parts: dict[str, list[Gap]] = {name: [] for name in PARTS}
    accounts: dict[str, Gap] = {}
    rests: list[Gap] = []
    asked: dict[str, list[tuple[dict, str, dict]]] = {}          # the steps about each dead end, on the row that holds it
    checklists: dict[str, None] = {}
    told: set[str] = set()                                       # the dead ends a lead's line tells
    services: dict[str, tuple[str, str]] = {}                    # port -> how its question stands, and what it named
    swept, placed = False, r.placed.get(host, ())
    parts["narrowed"] += [Gap(FINDING_SAID[f["review"]], f["fix_site"], (f["title"],), (f["id"], f"on {f['scope_item']}"))
                          for f in placed if not is_lead(f)]      # a lead is read as its row's facet
    for row in rows:
        si = row["scope_item"]
        parts["later"] += [Gap(c.said, refs=(f"on {si}", f"job {j}")) for j, c in r.cracks.items() if c.row == si and not c.whole]
        for f, state in FC.states(r.st, si, mp, leads=r.leads):
            a = FC.held(r.st, si, f)
            if FC.is_lead_facet(f) and (p := r.stands[f["id"]]).state not in PK.PROVEN:      # the finding that proves one tells it
                ends = _lead_ends(r.st, row, f, state)
                told.update(d["id"] for d in ends)
                _lead(r.st, parts, row, f, p, a, [(d, asked.get(d["id"], ())) for d in ends])
            if not FC.declared(f):
                continue
            checklists[f["decl"]["declared"].partition("/")[0]] = None
            if state == FC.WITHDRAWN:
                continue
            subject, phase, value = f["subject"], f["decl"]["phase"], _value(a)
            about, evidence = _about(r.st, f), (a.get("answer") or {}).get("evidence")
            if subject["per"] == "deadend":
                asked.setdefault(subject["key"], []).append((f, state, a))
                if state != FC.CLOSED or value:
                    continue
            if subject["per"] == "account":
                accounts.setdefault(about.at, Gap(about.at, refs=about.refs))
            if (f.get("closes") or {}).get("fact") == SERVICE:
                services[subject["key"]] = state, value
            swept = swept or phase == SWEEP
            effort = _effort(r.stages(si).get(f["id"], 0), a) if phase == SWEEP else ""
            if state == FC.CLOSED and value.lower() not in PARTIAL:
                if evidence:
                    short = value if f["closes"].get("shape") in SHORT else ""
                    rests.append(Gap(f["name"], about.at, _texts(short, effort), (*about.refs, evidence)))
                continue
            tables = [t["name"] for on, run in ran if phase == SWEEP and on.at in ("", about.at) and (t := _table(r.st, run))]
            parts[PART_OF.get(phase, "later")].append(
                _step(r.st, f, state, a, effort, (*([evidence] if evidence else []), *tables)))
        for d in r.st.get("dead_ends") or ():
            if d.get("target") == si and d["id"] not in told and (
                    gap := _dead_end(d, asked.get(d["id"], ()), r.lapsed)) is not None:
                parts["parked"].append(gap)
    if not swept:
        parts["silent"].insert(0, Gap("no step that looks more deeply at what stayed silent was in force"))
    if not any(map(worked, rows)):
        parts["recon"].insert(0, Gap("no session worked it"))
    parts["recon"] += _ports(host, mapped, services, [f["fix_site"] for f in placed])
    parts["runs"] += [g for about, run in ran if (g := _run(r.st, about, run, r.terms)) is not None]
    for at in (None, *(h["host"] for h in mapped if not RW.is_map_host(h, host))):
        parts["runs"] += _known(r, host, at, [run for _, run in ran])
    return HostGaps(host, {name: tuple(gaps) for name, gaps in parts.items()}, tuple(accounts.values()),
                    tuple(checklists), tuple(rests), _unshared(r, host))


def _unshared(r: _Read, host: str) -> Gap | None:
    """That `host` had too few accounts, with what the newest ask for them says it held. None when that was enough or
    the ask was approved."""
    status, held = r.accounts.get(host, ("approved", {}))
    if status == "approved" or held["enough"]:
        return None
    return Gap(NOT_SHARED, text=(GA.accounts_words(held),), refs=(f"on {host}",))


def _lead_ends(st: Mapping, row: Mapping, f: Mapping, state: str) -> list[dict]:
    """The dead ends of `row` that lead `f` ended or waits by: those that name it and, on the lead's own row, every one.
    Left out are the open routes and those that a reopening superseded and it no longer waits by."""
    if state in FC.OWES:
        return []
    si, own = row["scope_item"], row.get("track") == TR.lead_slug(f["id"])
    waits = {d["id"] for d in FC.waits_on(st, si, f)}
    named = waits | {d["id"] for d in FC.naming(st, si, f)[1]}
    old = {*((f.get("superseded") or {}).get("dead_ends") or ())} - (waits if state == FC.DORMANT else set())
    return [d for d in st.get("dead_ends") or () if d.get("target") == si and (own or d["id"] in named)
            and d["id"] not in old and d["status"] not in DE.OPEN]


def _lead(st: Mapping, parts: Mapping[str, list[Gap]], row: Mapping, f: Mapping, p: PK.Pick, a: Mapping,
          ends: Sequence[tuple[dict, Sequence[tuple[dict, str, dict]]]]) -> None:
    """Adds to `parts` the one line of lead `f`, which no finding proves. It tells the lead's dead ends too (`ends`,
    each with the steps about it)."""
    si, tried = row["scope_item"], AT.tried(a) or bool(ends)
    # tried to an end, but one of its dead ends still waits for a condition
    state = PK.DORMANT if p.state in (PK.CLEAR, PK.UNPROVEN) and any(DE.conditional(d) for d, _ in ends) else p.state
    (part, said), why, by = LEAD_SAID[state], "", ""
    if state == PK.RULED_OUT:
        why = p.why
        part, said = ("tried", said) if tried else (part, "a lead ruled out without a try")
    elif state == PK.CLEAR:
        why = "" if ends else "its tries are exhausted"
    elif state == PK.UNPROVEN:
        record = FC.settled(st, si, f).record or {}
        why = record.get("settled") or record.get("id") or ""
        if FINDING_ID.match(why):
            why, by = "the finding that closed it has no checked proof, or does not stand", why
    elif LC.state(row) == LC.UNTOUCHED and not tried:
        part, said = _UNWORKED
    parts[part].append(Gap(
        said, f.get("site") or "",
        _texts(f["claim"], why, *(t for d, steps in ends for t in _dead_end_said(d, steps)), _effort(0, a)),
        (f["id"], f"on {si}", *([by] if by else []), *(x for d, steps in ends for x in (d["id"], *_evidence(steps))))))


def _effort(stages: int, a: Mapping) -> str:
    counted = ((stages, "stage(s) named it and recorded nothing on it"), (a.get("attempts"), "attempt(s) counted"),
               (a.get("advanced"), "partial step(s) recorded"))
    return ", ".join(f"{n} {what}" for n, what in counted if n)


def _dead_end_said(d: dict, steps: Sequence[tuple[dict, str, dict]]) -> tuple[str, ...]:
    """What was tried and how the target answered, what reopens the dead end, and what its tries left out by the steps
    about it."""
    answers = [f"{f['name']}: {STEP_SAID.get(state) or _value(a) or 'none named'}" for f, state, a in steps]
    return _texts(f"{d['objective']}: {d['failure_signature']}",
                  f"reopens when {'; '.join(f'({n}) {u}' for n, u, _ in DE.conditions(d))}" if DE.conditional(d) else None,
                  *(answers or ["no step asked what it leaves out"]))


def _evidence(steps: Sequence[tuple[dict, str, dict]]) -> list[str]:
    return [x["evidence"] for _, _, a in steps if (x := a.get("answer"))]


def _dead_end(d: dict, steps: Sequence[tuple[dict, str, dict]], lapsed: Collection[str]) -> Gap | None:
    """What dead end `d` leaves: a route closed until a condition is met, or a structural one whose tries may have left
    regions out. None for any other, and when the steps about it all say that nothing was left out."""
    waits = DE.conditional(d)
    if not waits and (d["kind"] != "structural" or DE.listed(d, lapsed) in DE.OPEN):
        return None
    if not waits and steps and all(state == FC.CLOSED and not _value(a) for _, state, a in steps):
        return None
    return Gap("a route closed until a condition is met" if waits else "a route closed, with regions its tries may have left out",
               text=_dead_end_said(d, steps), refs=(d["id"], f"on {d['target']}", *_evidence(steps)))


def _ports(si: str, mapped: Collection[Mapping], services: Mapping[str, tuple[str, str]], sites: Sequence[str]) -> list[Gap]:
    """The open ports of row `si`'s hosts `mapped` that are not web and that nothing asked: no answer names what the port
    gives, and no lead or finding is on it. A port whose question is still open is left out, since that step is told already."""
    out, asked = [], {port for s in sites for port in RW.ports_in(si, mapped, s)}
    for port, p in ((RW.port_key(si, h, p), p) for h in mapped for p in RW.open_ports([h]) if not TR.is_web(p)):
        state, named = services.get(port, (FC.CLOSED, ""))
        if state == FC.CLOSED and not named and port not in asked:
            out.append(Gap("not asked: no lead was recorded on this port", port,
                           _texts(" ".join(str(p[k]) for k in ("service", "product", "version") if p.get(k)))))
    return out


def _table(st: Mapping, run: Run) -> dict | None:
    return RW.find(SA.rows(st), "hash", run.table) if run.table else None


def _run(st: Mapping, about: _About, run: Run, terms: Terms) -> Gap | None:
    """What `run` did not cover: what a bad end or the gateway kept from it, and the lines of its table that were not
    fully learnt of. None when it covered everything."""
    what = terms.runs.get(run.pipeline, A_RUN)
    whole = run.ran and not run.cut
    table = (_table(st, run) if run.ran else None) or {}
    counts = table.get("counts") or {}
    words = ", ".join(f"{n} line(s) {w}" for w, n in counts.items() if w.partition(":")[0] in UNSENT)
    if whole and not words:
        return None
    why = f" ({run.reason})" if run.reason else ""
    return Gap((what if whole else f"{what} {RUN_SAID[run.status]}") + (f": {words}" if words else ""), about.at,
               refs=(*about.refs, run.pipeline if whole else f"{run.pipeline}: {run.said}{why}", *([table["name"]] if words else [])))


def _known(r: _Read, host: str, at: str | None, ran: Sequence[Run]) -> list[Gap]:
    """The endpoints of `host`, or of the address `at` it holds, that something other than a crawl names (`artifacts.known`)
    and that were left out when read, or that no probe asked. A probe asked only the tables the ledger held before the
    probe started."""
    held = SA.known(r.st, at or RW.own_host(r.st, host) or "")
    on = [(port[1].partition("/")[0], run) for run in ran if not run.account and (port := RW.port_at(run.subject))[0] == at]
    asked = {port: run for port, run in on if run.ran and run.pipeline in r.terms.probes}
    looked = dict.fromkeys(port for port, _ in on if port.isdecimal())
    out = []
    for k in held:
        said, counts = KNOWN_SAID.get(re.split("[/ ]", k.what, maxsplit=1)[0], "a document names"), k.row.get("counts") or {}
        if left := {w.partition(": ")[2]: n for w, n in counts.items() if w.partition(":")[0] == LEFT_OUT}:
            out.append(Gap(f"{sum(left.values())} endpoint(s) {said} were left out when it was read: "
                           + ", ".join(f"{n} {w}" for w, n in left.items()), refs=(k.what,)))
        ports = sorted(looked if k.port == SA.ANY else (k.port,), key=int)
        why = {"no automated probe ran there": [p for p in ports if p not in asked],
               "read after the probe there started": [
                   p for p in ports if p in asked and r.starts().get(asked[p].job or "", 0) < k.since]}
        missed = [f" on {', '.join(f'{p}/tcp' for p in at)}: {w}" for w, at in why.items() if at]
        if (n := sum(counts.get(w, 0) for w in SA.READ)) and (missed or not ports):
            out.append(Gap(f"{n} endpoint(s) {said} were not asked as nobody"
                           + (";".join(missed) or ": no automated probe ran there"), refs=(k.what,)))
    return out


# ---------------------------------------------------------------- the assets that never became a worked target


def _seeds(store: EventStore, r: _Read, mp: Mapping, seeds: Mapping[str, str],
           verdicts: Mapping[str, str]) -> tuple[SeedGaps, ...]:
    seen = store.inventory.seen() if seeds else []
    if seeds:       # a range whose hosts come from the map has no entry of them
        known, live = {host for host, _ in seen}, RW.hosts_open(mp, None, "")
        seen += [(host, host in live) for host in RW.hostnames(mp) if host not in known]
    out = []
    for si, kind in seeds.items():
        inside = IV.covers(r.st, kind, si)
        found = [(host, live) for host, live in seen if inside(host)]
        steps = [_step(r.st, f, state, FC.held(r.st, si, f)) for f, state in FC.states(r.st, si, mp, leads=r.leads)
                 if FC.declared(f) and state not in (FC.CLOSED, FC.WITHDRAWN)]
        runs = [g for about, run in _runs(r.st, si) if (g := _run(r.st, about, run, r.terms)) is not None]
        out.append(SeedGaps(si, len(found), sum(live for _, live in found), sum(host in verdicts for host, _ in found),
                            (*steps, *runs, *([] if found else _rowless(r.st, mp, inside)))))
    return tuple(out)


def _rowless(st: Mapping, mp: Mapping, inside: Callable[[str], bool]) -> list[Gap]:
    """The line on the addresses `inside` a range that the map holds and no row works, those excluded left out."""
    rows, out = RW.own_names(st), CL.excluded(st)
    n = sum((a := address_key(h["host"])) is not None and inside(a) and a not in rows and PL.holder(st, a) is None and not out(a)
            for h in RW.hosts(mp))
    return [Gap(f"{n} host(s) found there were made no target, and not tested")] if n else []


def _groups(store: EventStore, st: Mapping, mp: Mapping, seeds: Mapping[str, str], verdicts: Mapping[str, str],
            looked: Iterable[str]) -> tuple[tuple[Group, ...], int, int]:
    """The clusters of several hosts inside `seeds` with hosts that nobody worked or looked at, those with the most
    first; the number of clusters of one such host; and the number of such hosts in no cluster."""
    inside = [IV.covers(st, kind, si) for si, kind in seeds.items()]
    ranked, resolved = store.ranking(), SC.addresses(mp)

    def on_list(names: Iterable[str]) -> dict[str, str]:
        return {h.host: n for n in names if (h := ranked.get(n)) is not None}
    worked = {host: verdicts[n] for host, n in on_list(verdicts).items()}
    checked = on_list([*(h for f in st.get("findings") or () if not is_lead(f) and f["review"] != "reject"
                         for h in f.get("hosts") or ()), *looked]).keys() - worked.keys()

    def held(host: str) -> bool:
        return any(of(n) for of in inside for n in (host, *resolved.get(host, ())))
    groups, alone = [], 0
    for c in ranked.clusters:
        members = [m for m in c.members if held(m)]
        if not members or (first := ranked.get(members[0])) is None:
            continue
        g = Group(first.stands, len(members), Counter(worked[m] for m in members if m in worked),
                  sum(m in checked for m in members), (c.key, first.host))
        if g.left and g.hosts == 1:
            alone += 1
        elif g.left:
            groups.append(g)
    bare = sum(not h.cluster and h.host not in worked and h.host not in checked and held(h.host) for h in ranked.hosts)
    return tuple(sorted(groups, key=lambda g: -g.left)), alone, bare
