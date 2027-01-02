"""Which gates are open, what a gate does to its row and what its decision is worth. docs/architecture/gates.md
(Reading a gate) tells the standings and how long each approval lasts.

A gate is named by its handler and its step, and no two open gates share both. The snapshot holds the open gates (`of`).
A closed one is found in the gate history alone (`History`), the projection that `fold/gates.py` keeps with every gate
event and whose reference is `history`. A reader that holds no pin asks through `opened` or `recorded`, so that the
snapshot and the history are of one head.

The operator's decision is bound to an opening (`History.opening`) and applies while that opening leaves the gate
pending. The coordinator's is bound to none, and is not recorded on a gate written since the head it was taken at."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from copy import deepcopy
from typing import TYPE_CHECKING, Any, Final, Literal, NamedTuple, get_args

from . import gate_table as TB
from . import lifecycle as LC
from .frozen import FrozenList
from .gate_table import (  # noqa: F401  (the names of the kinds and of a hold's options, read through this module)
    ACCESS,
    ATTEMPT_CEILING,
    BLOCKED,
    BULK_DELETE,
    CAPABILITY,
    CHECK,
    CHOICE,
    CRACK,
    DESTROY,
    FAULT,
    FLOOD,
    GO_ON,
    HOLD,
    PIPELINE_RUN,
    RECON_COMPLETE,
    REVIEW_FAMILY,
    SET_ASIDE,
    SPAWN_BUDGET,
    STALL,
    STOP,
    TARGET_BLOCK,
)
from .models import PLANNER_QUESTION, GateStatus, parse_recorded
from .modes import ASKED_GATES
from .text import cut, verbatim
from .tracks import hostkey

if TYPE_CHECKING:
    from .store import EventStore

EVENTS = ("gate.open", "gate.decide", "gate.close")
USE = "gate.use"                                         # a worker's use of an approval that covers one use
TOLD = "session.read"           # the read that told a session decisions, by its `told`
DECIDED: tuple[str, ...] = get_args(GateStatus)          # a decided gate's status; an undecided one is pending


class Ruling(NamedTuple):
    """One decision of a gate, closed or not, with the gate as it was decided."""
    status: GateStatus
    by_policy: bool
    gate: dict


# What a pipeline gate's step starts with, as `gate_table.ONCE` says it of an ask whose approval covers one run of a command.
# The store takes each from its own gate alone (`fold/gates.py::_gate_open_admit`), so that no gate of another kind shares
# its identity and no decision of one lands on it.
PIPELINE_STEP = "pipeline run: "
# A pipeline gate's fact that the harness starts the run itself: no session waits for the gate or is told of it.
DRIVEN: Final = "driven"
PIPELINE_ENDPOINTS_SHOWN = 20     # the endpoints a pipeline gate names for the operator; its `count` is of all
# The fact that stands for the whole endpoint set when the gate shows a part of it. It is written `sha256:<hex>`, since
# the secret gate refuses a bare hex string (`redaction.looks_like_secret`).
PIPELINE_DIGEST = "digest"


def pipeline_step(pipeline: str, seed: str) -> str:
    """The step of the gate for `pipeline` on `seed`, an entry of the scope. It is fixed text, as an identity must be:
    the endpoints the operator decides on are the gate's facts."""
    return (f"{PIPELINE_STEP}{pipeline} on {seed} - approve: it runs once on the endpoints the gate names; deny: it "
            "never runs on this seed")


ENDS_WORK = "ends_work"       # a `hold` gate's fact: the operator's /cancel, which ends the row's pod work too
CANCELLED = "cancelled"       # the handler row's mark of that /cancel, which no answer of the gate takes back


def holds(g: Mapping[str, Any]) -> bool:
    """Whether gate `g`, a gate row or its opening, holds its row: while pending, no stage or scout of it starts."""
    return TB.of(g).holds in ("host", "stage")


def holds_host(g: Mapping[str, Any]) -> bool:
    """Whether gate `g`, which holds its row, holds the host's leads with it."""
    return TB.of(g).holds == "host"


def hold_gate(si: str, *, ends_work: bool = False) -> dict[str, Any]:
    """The operator's hold of row `si` (`/hold`), which with `ends_work` ends the row's pod work too (`/cancel`)."""
    return {"kind": "gate.open", "scope_item": si, "gate_kind": "operator", "ask": HOLD,
            "next_step": f"{si} is held by the operator: no stage or scout of it starts",
            **({"facts": {ENDS_WORK: True}} if ends_work else {})}


def ends_work(st: Mapping[str, Any], si: str) -> bool:
    """Whether the operator's hold of row `si` is a `/cancel`, which ends its pod work."""
    return bool(((hold_of(st, si) or {}).get("facts") or {}).get(ENDS_WORK))


def cancelled(st: Mapping[str, Any]) -> set[str]:
    """The rows whose pod work a `/cancel` ended or has still to end: from its record to the row's next start, whether
    or not the hold was answered since."""
    return {h["scope_item"] for h in st["handlers"] if h.get(CANCELLED)}


def work_over(st: Mapping[str, Any]) -> set[str]:
    """The rows that gave up their pod work: closed with a verdict, or cancelled by the operator (`cancelled`)."""
    return cancelled(st) | {r["scope_item"] for r in st["coverage"] if LC.ended(r)}


def released(e: Mapping[str, Any]) -> bool:
    """Whether event `e` puts a row back to work: a hold's `go on`, or a `coverage.set` that opens the row."""
    return e.get("choice") == GO_ON if e["kind"] == "gate.decide" else e.get("state") == "untouched"


# A toolchain gate's fact: the repository row it asks for, since the gate itself is on `coordinator`.
TOOLCHAIN_FOR = "for"
# The fact of the planner session's question, a `question` on `coordinator`. It holds no row and no start, and its
# decision wakes nothing: the planner's next turn reads it.
SESSION = "session"
# The facts of the run's question for accounts, an ACCESS gate on `coordinator`. ACCOUNTS is what each host it names
# holds, by row (`models.AccountsHeld`). GIVEN is how many provided accounts the ledger held as the question was first
# opened.
ACCOUNTS = "accounts"
GIVEN = "accounts_given"
# The denials a fresh session is told, and the characters kept of each step and note, so that a long one hides no other.
BRIEF_DENIALS = 6
BRIEF_CHARS = 240
DENIALS_HEAD = "These steps on this row were denied, newest first; the denial rules are in rules/core.md §2."
# The name of the gate history's projection (`EventStore.projected`).
HISTORY = "gate"


def pipeline_gate(row: str, pipeline: str, seed: str, endpoints: Sequence[str], *, logins: int = 0, of_one: int = 0,
                  untried: int = 0, driven: bool = False) -> dict[str, Any]:
    """The `gate.open` that asks for a run of `pipeline` on `seed` over `endpoints`: at most `logins` to an endpoint and
    `of_one` with one account name at one service, `untried` endpoints left out."""
    return {"kind": "gate.open", "scope_item": row, "gate_kind": "pipeline", "ask": PIPELINE_RUN,
            "next_step": pipeline_step(pipeline, seed),
            "facts": {"pipeline": pipeline, "seed": seed, **_covering(endpoints, logins, of_one),
                      **({"untried": untried} if untried else {}), **({DRIVEN: True} if driven else {})}}


def driven(g: Mapping[str, Any]) -> bool:
    """Whether gate `g` asks for a run the harness starts itself once it is approved."""
    return g.get("ask") == PIPELINE_RUN and bool((g.get("facts") or {}).get(DRIVEN))


def run_asked(st: Mapping[str, Any], row: str, pipeline: str) -> bool:
    """Whether a run of `pipeline` on row `row` waits for the operator's word."""
    return any((g.get("facts") or {}).get("pipeline") == pipeline for g in of(st, row, kind="pipeline", status="pending"))


def _covering(endpoints: Iterable[str], logins: int, of_one: int) -> dict[str, Any]:
    """The facts by which a pipeline gate names an endpoint set and the logins it is sent. A set too large to show is
    told apart by its digest."""
    ordered = sorted(set(endpoints))
    facts: dict[str, Any] = {"count": len(ordered), "endpoints": ordered[:PIPELINE_ENDPOINTS_SHOWN],
                             **{k: n for k, n in (("logins_each", logins), ("logins_account", of_one)) if n}}
    if len(ordered) > PIPELINE_ENDPOINTS_SHOWN:
        facts[PIPELINE_DIGEST] = "sha256:" + hashlib.sha256(
            json.dumps(ordered, separators=(",", ":")).encode()).hexdigest()
    return facts


def covers(facts: Mapping[str, Any], endpoints: Iterable[str], *, logins: int = 0, of_one: int = 0) -> bool:
    """Whether an approval of a pipeline gate with `facts` covers a run on `endpoints` at those numbers of logins: on
    exactly that set, never on a part of it."""
    return same_set(facts, _covering(endpoints, logins, of_one))


def same_set(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
    """Whether the facts of two pipeline gates name one endpoint set, sent as many logins."""
    return all(a.get(k) == b.get(k) for k in ("count", "endpoints", PIPELINE_DIGEST, "logins_each", "logins_account"))


def identity(g: Mapping[str, Any]) -> tuple[str, str]:
    """What names gate `g`: no two open gates share it."""
    return g["handler"], g["next_step"]


def row_of(g: Mapping[str, Any]) -> str:
    """The row gate `g` is about: the repository a toolchain gate names, else its handler."""
    return str((g.get("facts") or {}).get(TOOLCHAIN_FOR) or g["handler"])


def accounts_of(g: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """The rows a question for accounts names, each with what it holds; empty for any other gate."""
    return ((g.get("facts") or {}).get(ACCOUNTS) if g.get("kind") == ACCESS else None) or {}


def rows_of(g: Mapping[str, Any]) -> list[str]:
    """The rows gate `g` is about: several for a question for accounts, else one."""
    return list(accounts_of(g)) or [row_of(g)]


def session_question(g: Mapping[str, Any]) -> bool:
    """Whether gate `g`, a gate row or its opening, is the planner session's question."""
    return bool((g.get("facts") or {}).get(SESSION))


def planner_reads(g: Mapping[str, Any]) -> bool:
    """Whether the planner reads the decision of gate `g`: of its session's question, and of an ask about its proposal."""
    return session_question(g) or TB.of(g).proposal


def choice_mark(si: str) -> str:
    """What the step of row `si`'s choice starts with."""
    return f"choice for {si}: "


def asked_text(si: str, step: str) -> str:
    """The step of a gate on row `si` as the operator reads it: the marks of the planner's question and of a choice are
    for the ledger."""
    return step.removeprefix(PLANNER_QUESTION).removeprefix(choice_mark(si))


def gate_match(g: Mapping[str, Any], scope_item: str | None, next_step: str | None) -> bool:
    """Whether an event on `scope_item` (None: any) names gate `g`. With no `next_step` it names each of its gates."""
    handler, step = identity(g)
    return (scope_item is None or handler == scope_item) and (not next_step or step == next_step)


class _Index(NamedTuple):
    """The open gates of one gates section by what readers find them by, each list oldest first."""
    key: dict[tuple[str, str], dict]
    handler: dict[str, list[dict]]
    status: dict[str, list[dict]]
    decided: list[dict]
    kind: dict[str, list[dict]]
    held: dict[str, dict]            # row -> the pending gate that holds it


_kept: tuple[list, _Index] | None = None       # the lent gates section read last, and its index


def _index(gates: Sequence[dict]) -> _Index:
    out = _Index({}, {}, {}, [], {}, {})
    for g in gates:
        out.key[identity(g)] = g
        out.handler.setdefault(g["handler"], []).append(g)
        out.status.setdefault(g["status"], []).append(g)
        if g["status"] in DECIDED:
            out.decided.append(g)
        out.kind.setdefault(g["kind"], []).append(g)
        if g["status"] == "pending" and holds(g):
            out.held.setdefault(g["handler"], g)
    return out


def _indexed(st: Mapping[str, Any]) -> _Index | None:
    """The index of `st`'s gates, None for a section an apply is writing. A lent section is a frozen list that the
    snapshot's versions share until a gate event moves it, so the index kept answers until then."""
    global _kept
    gates = st["gates"]["open"]
    if not isinstance(gates, FrozenList):
        return None
    if (kept := _kept) is not None and kept[0] is gates:
        return kept[1]
    built = _index(gates)
    _kept = (gates, built)
    return built


def _candidates(st: Mapping[str, Any], handler: str | None, step: str | None, kind: str | None,
                want: Collection[str] | None) -> Sequence[dict]:
    """The shortest list of the index that holds every gate `of` looks for, or every open gate."""
    if (ix := _indexed(st)) is None:
        return st["gates"]["open"]
    if handler is not None:
        if step:
            return [g] if (g := ix.key.get((handler, step))) is not None else []
        return ix.handler.get(handler, ())
    by = [ix.kind.get(kind, [])] if kind is not None else []
    if want is not None and set(want) == set(DECIDED):
        by.append(ix.decided)
    elif want is not None and len(want) == 1:
        by.append(ix.status.get(next(iter(want)), []))
    return min(by, key=len) if by else st["gates"]["open"]


def of(st: Mapping[str, Any], handler: str | None = None, *, kind: str | None = None,
       status: str | Collection[str] | None = None, step: str | None = None) -> list[dict]:
    """The open gates of `st` that `handler` and `step` name, of gate kind `kind` (never an ask's name) and with
    `status`, or one of several; None for any. Oldest first."""
    want = (status,) if isinstance(status, str) else status
    named = handler is not None or bool(step)
    return [g for g in _candidates(st, handler, step, kind, want) if (not named or gate_match(g, handler, step))
            and (kind is None or g.get("kind") == kind) and (want is None or g.get("status") in want)]


def hold_of(st: Mapping[str, Any], si: str) -> dict | None:
    """The pending gate that holds row `si`. The store admits no second one (`fold/gates.py::_holds`)."""
    if (ix := _indexed(st)) is not None:
        return ix.held.get(si)
    return next((g for g in of(st, si, status="pending") if holds(g)), None)


def blocked_ask(g: Mapping[str, Any]) -> bool:
    """Whether gate `g` is an ask its row works past: for an access or accounts, or a blocked hand-back's choice. The
    hosts of a range within its bound work past the one for the rest."""
    return TB.of(g).holds == "nothing"


def unanswered_asks(st: Mapping[str, Any], si: str) -> list[dict]:
    """The pending asks row `si` works past, its own and the run's that names it. Until they are decided the row neither
    runs its own stage again nor closes: either would guess the answer."""
    return [g for on in (si, "coordinator") for g in of(st, on, status="pending") if blocked_ask(g) and si in rows_of(g)]


def apart(g: Mapping[str, Any]) -> bool:
    """Whether gate `g` is about work that is no session's of its row, so that it outlives the row's close."""
    return g.get("ask") == REVIEW_FAMILY or driven(g)


def parks(g: Mapping[str, Any]) -> bool:
    """Whether a session of its row parks on gate `g` until it is decided."""
    return not apart(g) and not blocked_ask(g) and not holds(g)


def holding(st: Mapping[str, Any], handler: str | None = None) -> list[dict]:
    """The pending gates a session parks on, of `handler` alone when given. A decided gate is none, as it waits for a
    session's read, nor is the one that holds the row (`hold_of`)."""
    return [g for g in of(st, handler, status="pending") if parks(g)]


def is_pending(g: Mapping[str, Any]) -> bool:
    return g.get("status") == "pending"


def pending(st: Mapping[str, Any]) -> list[dict]:
    """The open gates of `st` that await a decision, the operator's or the gate policy's."""
    return of(st, status="pending")


def session_question_pending(st: Mapping[str, Any], e: Mapping[str, Any] | None = None) -> dict | None:
    """The planner session's pending question, other than the gate that gate event `e` names, which would only be opened
    again. The session asks one at a time: the store refuses another while there is one."""
    return next((g for g in pending(st) if session_question(g)
                 and (e is None or identity(g) != (e["scope_item"], e["next_step"]))), None)


def named(st: Mapping[str, Any], e: Mapping[str, Any]) -> list[dict]:
    """The open gates of `st` that gate event `e` names."""
    return of(st, e["scope_item"], step=e.get("next_step"))


def replay(events: Iterable[dict], st: dict | None = None) -> dict:
    """Snapshot `st`, or a new one with no gate, once the gate events among `events` (oldest first) are folded into it.
    `st` is changed in place."""
    from .fold import FOLD  # the gate folds import this module
    st = {"gates": {"open": []}, "handlers": []} if st is None else st
    for e in events:
        if e["kind"] in EVENTS:
            FOLD[e["kind"]](st, {}, parse_recorded(e), e["ts"])
    return st


def _decision(g: Mapping[str, Any]) -> dict:
    """Decided gate row `g` as `History` lists it."""
    return {"handler": g["handler"], "kind": g["kind"], "next_step": g["next_step"], "ask": g.get("ask"),
            "facts": dict(g.get("facts") or {})}


def by_policy(g: Mapping[str, Any], actor: str | None) -> bool:
    """Whether the decision of gate `g` that `actor` recorded is the gate policy's: the coordinator's, with no note, on
    a gate that is no ask of the operator's alone. Every other decision is the operator's."""
    return actor == "coordinator" and not g.get("note") and (
        g.get("kind") not in ASKED_GATES or TB.of(g).decides != "operator")


_WAITED = ("kind", "ask", "by_policy", "opened", "decided")


def waits(events: Iterable[dict]) -> list[dict]:
    """The part of each of `settlements` that tells how long a gate waited for its decision, and whose it was."""
    return [{k: d[k] for k in _WAITED} for d in settlements(events)]


def settlements(events: Iterable[dict]) -> list[dict]:
    """Each decision of a gate that awaited one, in order, closed gates included: when it was `opened` as last asked,
    when a close `settled` it, and the opening that asked it again before that, which leaves it unsettled for good."""
    st, opened, out, unsettled = replay(()), {}, [], dict[tuple[str, str], dict]()
    closed: dict[tuple[str, str], dict] | None = None   # what a close settled, if that was the event before
    for e in events:
        withdrawn, closed = closed, None
        if e["kind"] == "gate.open":
            key = (e["scope_item"], e["next_step"])
            was = _asking(st, *key)
            replay((e,), st)
            if (now := _asking(st, *key)) and now != was:
                opened[key] = e["ts"]
                w = unsettled.pop(key, None)
                if w is None and withdrawn is not None and (w := withdrawn.get(key)) is not None:
                    # a close just before an opening of the same gate withdrew the decision, which no session was told
                    if w["settled_seq"] is not None and e.get("seq") == w["settled_seq"] + 1:
                        w["settled"] = w["settled_seq"] = None
                    else:
                        w = None
                if w is not None:
                    w["asked_again_seq"] = e.get("seq")
        elif e["kind"] in EVENTS:
            gates = named(st, e)
            awaiting = {identity(g) for g in gates if is_pending(g)}
            if e["kind"] == "gate.close":
                for g in gates:
                    if (w := unsettled.pop(identity(g), None)) is not None:
                        w.update(settled=e["ts"], settled_seq=e.get("seq"))
                        closed = {} if closed is None else closed
                        closed[identity(g)] = w
            replay((e,), st)
            if e["kind"] == "gate.decide":
                for g in named(st, e):
                    if identity(g) in awaiting:
                        w = {"handler": g["handler"], "step": g["next_step"], "kind": g["kind"], "ask": g.get("ask"),
                             "by_policy": by_policy(g, e.get("actor")), "opened": opened.get(identity(g)),
                             "decided": e["ts"], "decided_seq": e.get("seq"), "settled": None, "settled_seq": None,
                             "asked_again_seq": None}
                        out.append(w)
                        unsettled[identity(g)] = w
    return out


def _asking(st: Mapping[str, Any], handler: str, step: str) -> list[dict]:
    """A copy of each pending gate `handler` and `step` name, since a fold changes the row in place."""
    return deepcopy(of(st, handler, status="pending", step=step))


def _brief(st: Mapping[str, Any], changes: Iterable[tuple[tuple[str, str], dict, str]], history: History) -> str:
    """`History.denial_brief` from the `changes` of a row's gates, oldest first: identity, gate row then, time."""
    from . import gate_ask as GA  # gate_ask imports this module
    last = dict[tuple[str, str], tuple[dict, str]]()
    for key, g, ts in changes:
        held = last.get(key)
        if held is not None and held[0]["status"] == g["status"] == "denied":
            last[key] = (g, held[1])              # a denial recorded again keeps its time and place
        else:
            last.pop(key, None)
            last[key] = (g, ts)
    denials = [(g, ts) for g, ts in reversed(last.values())
               if g["status"] == "denied" and not GA.lifted(st, g, GA.rulings(history, g))]
    if not denials:
        return ""
    lines = [_denial_line(g, ts) for g, ts in denials[:BRIEF_DENIALS]]
    if len(denials) > BRIEF_DENIALS:
        lines.append(f"- ({len(denials) - BRIEF_DENIALS} older not listed)")
    return "\n".join((DENIALS_HEAD, *lines))


def _denial_line(g: Mapping[str, Any], ts: str) -> str:
    line = f"- {g.get('ask') or g['kind']} gate, denied {ts}: {verbatim(str(g['next_step']), BRIEF_CHARS)}"
    return line + (f" (operator: {cut(str(g['note']), BRIEF_CHARS)})" if g.get("note") else "")


CAPABILITY_FACT = "finding"    # the fact of a CAPABILITY gate that names the finding


# ---------------------------------------------------------------- an approval's terms and its standing

Standing = Literal["pending", "stands", "used", "resolved", "lapsed", "denied"]
Audience = Literal["operator", "session", "planner", "note"]
OPERATOR, POLICY = "the operator", "the gate policy"       # whose a gate's decision is, in every audience's words
# A gate's standing in words, by who reads them. The planner's have no slot, so none can hold a worker's text (I5). A
# note tells the decision as it was recorded, not what its approval came to since.
WORDS: Mapping[Audience, Mapping[Standing, str]] = {
    "operator": {"pending": "waits for {who}",
                 "stands": "an approval stands",
                 "used": "no use of it is left",
                 "resolved": "what it names is resolved",
                 "lapsed": "it lapsed with the stage that asked",
                 "denied": "a denial stands"},
    "session": {"pending": "Its decision comes later: rules/core.md §2 says what you do until then.",
                "stands": ("It covers {covers}. It permits the step and orders nothing: your objective and stop condition "
                           "say whether you take it."),
                "used": "No longer needed: the step ran under it{at}.",
                "resolved": "No longer needed: {items} resolved.",
                "lapsed": "No longer needed: the stage that asked ended; ask again if this stage needs the step.",
                "denied": "Denied by {who}{barred}."},
    "planner": {"pending": "waits for its decision",
                "stands": "approved",
                "used": "approved, no use of it left",
                "resolved": "approved, what it names is resolved",
                "lapsed": "approved, lapsed with the stage that asked",
                "denied": "denied"},
    "note": {"pending": "waits for {who}",
             **dict.fromkeys(("stands", "used", "resolved", "lapsed"), "approved by {who}"),
             "denied": "denied by {who}"},
}


def worded(standing: Standing, to: Audience, **slots: str) -> str:
    """What `to` reads of a gate of that standing."""
    return WORDS[to][standing].format(**slots)


def waits_for(operators: bool, answer: str | None = None) -> str:
    """Who a pending gate waits for, as the operator reads it. `answer` is his own that no pass has applied yet."""
    if answer:
        return f"the coordinator's next pass, which applies your answer ({answer})"
    return OPERATOR if operators else f"{POLICY}'s next pass"


def lapses_by_terms(ev: Mapping[str, Any]) -> bool:
    """Whether an approval of the gate that `gate.open` event `ev` opens lapses with the stage that asked it, in whole
    or for what it names that has no terms of its own (`gate_ask.Subject.terms`)."""
    # The store stamps the answer on the opening (`models.GateOpen.stage`), so an old approval keeps the terms it was
    # given. An ask does not lapse: an approval of one of `gate_table.ONCE` keeps its one use across stages.
    from . import gate_ask as GA  # gate_ask imports this module
    terms = {s.terms for s in GA.SUBJECTS.values() if s.of(ev)}
    return (TB.TABLE[ev["gate_kind"]].lapses and str(ev.get("actor") or "").startswith("worker:")
            and ev.get("scope_item") != "coordinator" and not ev.get("ask") and (not terms or None in terms))


def lapses_with_stage(g: Mapping[str, Any]) -> bool:
    """Whether gate row `g`'s approval lapses with the stage that asked it: its opening bears that stage's marker."""
    return g.get("stage") is not None


def stage_in_course(st: Mapping[str, Any], si: str) -> int:
    """The marker of row `si`'s stage in course, the stage aside before the row's own: the ledger position of the spawn
    that began it, 0 while none was begun."""
    h = next((x for x in st.get("handlers") or () if x.get("scope_item") == si), None) or {}
    return int(h.get("aside_at") or h.get("marker") or 0)


def lapsing(st: Mapping[str, Any], si: str, marker: int | None = None) -> list[dict]:
    """Row `si`'s open gates, pending or decided, whose approval lapses with the stage of `marker`, or with any stage.
    The write that ends that stage closes them."""
    return [g for g in of(st, si) if lapses_with_stage(g) and (marker is None or g["stage"] == marker)]


# The uses and the lapse of an approval of a burst, a build, a check or a type of object that stays.
STANDING_FOR_GOOD = ("standing for good", ("it never lapses: a later denial of what it names ends it, the operator's or, "
                                           "where the policy approved it, the policy's"))


def terms(g: Mapping[str, Any]) -> tuple[str, str]:
    """The uses that an approval of gate `g` allows and when it ends, in words. docs/architecture/gates.md (How long a
    decision stands) has the table."""
    from . import gate_ask as GA  # gate_ask imports this module
    if lapses_with_stage(g):
        return TB.of(g).uses, "it lapses when the stage that asked it ends"
    if named := next((s.terms for s in GA.SUBJECTS.values() if s.terms and s.of(g)), None):
        return named
    if g.get("ask") in TB.ONCE:
        return "one use", "it never lapses while unused"
    if g.get("ask") == PIPELINE_RUN:
        return "one run", "it lapses when its gate is opened again"
    return "standing", "it never lapses: the decision is written on the record it decides"


def standing(st: Mapping[str, Any], history: History, g: Mapping[str, Any]) -> Standing:
    """What gate `g` is worth at the head that `st` and `history` share. An approval reads `denied` while a denial
    stands of a thing it names that `--opening` turns round."""
    from . import gate_ask as GA  # gate_ask imports this module
    if is_pending(g):
        return "pending"
    if _denied(st, history, g, GA):
        return "denied"
    si = row_of(g)
    if lapses_with_stage(g) and not of(st, g["handler"], step=g["next_step"]):
        return "lapsed"
    items = GA.items(g)
    # a waived item is not resolved: its removal stays the gate's to decide
    resolved = {x.get("id") for x in st.get("cleanup") or () if x.get("status") == "resolved"}
    if items and items <= resolved:
        return "resolved"
    if (ask := str(g.get("ask"))) in TB.ONCE and not history.single_use(si, g["next_step"], ask):
        return "used"
    if g.get("ask") == PIPELINE_RUN and not history.run_approval(si, g["next_step"])[0]:
        return "used"
    return "stands"


def _denied(st: Mapping[str, Any], history: History, g: Mapping[str, Any], GA: Any) -> bool:
    ruled = GA.rulings(history, g)
    if g["status"] == "denied":
        return not GA.lifted(st, g, ruled)
    # An endpoint, an object and a fixture are not among the `turns`: an earlier denial of one does not undo a later
    # approval.
    return "denied" in GA.turns(st, g, ruled).values()


# ---------------------------------------------------------------- the gate history (HISTORY)


def encoded(g: Mapping[str, Any]) -> str:
    """Gate row `g` as the gate history stores it: canonical JSON. Whether an opening is new is read from the rows'
    values, not from this text, in which `1`, `True` and `1.0` differ."""
    return json.dumps(g, sort_keys=True, ensure_ascii=False)


def history(events: Iterable[dict]) -> tuple[list[tuple], list[tuple], list[tuple]]:
    """The rows of `p_gate_events`, `p_gate_pending` and `p_gate_told` that `events` (EVENTS, USE and TOLD, oldest
    first) give, each in its columns' order: the reference of the projection that `fold/gates.py` keeps."""
    # `at`: a pending gate's opening, the last event that made it pending or changed what it asks
    st, at, rows, told = replay(()), dict[tuple[str, str], int](), list[tuple](), dict[tuple[str, str], int]()
    for e in events:
        if e["kind"] == TOLD:
            told |= {(e["scope_item"], step): decided for step, decided in (e.get("told") or {}).items()}
            continue
        if e["kind"] == USE:
            rows.append((e["seq"], 0, USE, e.get("actor"), e["ts"], e["scope_item"], e["next_step"],
                         hostkey(e["scope_item"]), None, None, None, None))
            continue
        if e["kind"] not in EVENTS:
            continue
        was = {identity(g): dict(g) for g in named(st, e)}
        keys = [(e["scope_item"], e["next_step"])] if e["kind"] == "gate.open" else list(was)
        replay((e,), st)
        now = {identity(g): g for g in named(st, e)}
        for n, key in enumerate(keys):
            before, after = was.get(key), now.get(key)
            if after is None or not is_pending(after):
                at.pop(key, None)
            elif before is None or not is_pending(before) or before != after:
                at[key] = e["seq"]
            rows.append((e["seq"], n, e["kind"], e.get("actor"), e["ts"], *key, hostkey(key[0]),
                         before and before["status"], after and after["status"], at.get(key),
                         encoded(after if after is not None else was[key])))
    return rows, [(*identity(g), at[identity(g)]) for g in pending(st)], [(*g, decided) for g, decided in told.items()]


class Unopened(RuntimeError):
    """The gate history holds no opening of a gate pending in the snapshot: the two were read at two heads. It is raised
    because a decision bound to no opening would decide any opening of its gate."""


class History:
    """The gate history of a ledger at one head, read through `ask` from the tables that `fold/gates.py` keeps. A
    position is an event's place in the ledger (`seq`)."""
    __slots__ = ("ask",)

    def __init__(self, ask: Callable[[Callable[[sqlite3.Connection], Any]], Any]) -> None:
        self.ask = ask

    def _select(self, sql: str, *args: Any) -> list[Any]:
        return self.ask(lambda conn: conn.execute(sql, args).fetchall())

    def openings(self, st: Mapping[str, Any]) -> list[tuple[dict, int]]:
        """Each gate pending in snapshot `st`, oldest first, with the position of the opening that leaves it pending.
        `st` is read at the history's head, else `Unopened` may be raised."""
        at = {(h, s): n for h, s, n in self._select("SELECT handler, next_step, opening FROM p_gate_pending")}
        out = []
        for g in pending(st):
            if (n := at.get(identity(g))) is None:
                raise Unopened(f"gate on {g['handler']} {g['next_step']!r} is pending in the snapshot and the gate "
                               "history holds no opening of it: the two were read at two heads of the ledger")
            out.append((g, n))
        return out

    def opening(self, handler: str, step: str) -> int | None:
        """The position of the opening that left the gate pending, None when it is not. Opening a pending gate again
        counts as new only when it changes what the gate asks: an earlier decision would then decide another gate."""
        got = self._select("SELECT opening FROM p_gate_pending WHERE handler = ? AND next_step = ?", handler, step)
        return got[0][0] if got else None

    def opening_at(self, handler: str, step: str, seq: int) -> int | None:
        """`opening` as it was at position `seq`, the event there included."""
        got = self._select("SELECT opening FROM p_gate_events WHERE handler = ? AND next_step = ? AND seq <= ? "
                           "AND event != ? ORDER BY seq DESC LIMIT 1", handler, step, seq, USE)
        return got[0][0] if got else None

    def bound(self, handler: str, step: str, at: int) -> bool:
        """Whether a decision bound to the opening at position `at` still decides the gate."""
        return self.opening(handler, step) == at

    def opened_at(self, handler: str, step: str) -> str | None:
        """The time of the gate's newest `gate.open`, even one that left a pending gate as it was (unlike `opening`)."""
        got = self._select("SELECT ts FROM p_gate_events WHERE handler = ? AND next_step = ? AND event = 'gate.open' "
                           "ORDER BY seq DESC LIMIT 1", handler, step)
        return got[0][0] if got else None

    def opened_ts(self, identities: Iterable[tuple[str, str]]) -> dict[tuple[str, str], str]:
        """`opened_at` of each gate of `identities` in one select. A gate that was never opened is absent."""
        wanted = json.dumps(list(dict.fromkeys(identities)))
        return {(handler, step): ts for handler, step, ts, _ in self._select(
            "SELECT handler, next_step, ts, max(seq) FROM p_gate_events WHERE event = 'gate.open' "
            "AND (handler, next_step) IN (SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]') "
            "FROM json_each(?)) GROUP BY handler, next_step", wanted)}

    def opened_as(self, kind: str) -> list[dict]:
        """The gate row that each opening of gate kind `kind` left, oldest first, closed gates included."""
        return [json.loads(gate) for (gate,) in self._select(
            "SELECT gate FROM p_gate_events WHERE event = 'gate.open' AND json_extract(gate, '$.kind') = ? "
            "ORDER BY seq", kind)]

    def asked_aside(self, handler: str) -> dict[str, str]:
        """The step of each gate of `handler` that a session running the row aside opened last, with that session's
        worker. The gate stays that session's after it ends."""
        return dict(self._select(
            "SELECT o.next_step, o.actor FROM p_gate_events o WHERE o.handler = ? AND o.event = 'gate.open' "
            "AND o.seq = (SELECT max(seq) FROM p_gate_events WHERE handler = o.handler AND next_step = o.next_step "
            "AND event = 'gate.open') AND (SELECT json_extract(payload, '$.stage') = 'aside' "
            "AND json_extract(payload, '$.worker_id') = o.actor FROM events WHERE scope_item = o.handler "
            "AND kind = 'handler.spawn' AND seq < o.seq ORDER BY seq DESC LIMIT 1)", handler))

    def untold(self, handler: str) -> list[tuple[dict, int]]:
        """The decisions of `handler`'s gates that no session was told, oldest first, each as its gate and its position:
        those of gates still open, which telling closes, and of gates that lapsed before a session read them."""
        return [(json.loads(gate), at) for gate, at in self._select(
            "SELECT gate, at FROM (SELECT e.gate, e.status, e.was, e.event, e.seq, e.handler, e.next_step, (SELECT max(seq) FROM "
            "p_gate_events WHERE handler = e.handler AND next_step = e.next_step AND event = 'gate.decide') AS at "
            "FROM p_gate_events e WHERE e.handler = ? AND e.event != ? AND e.seq = (SELECT max(seq) FROM p_gate_events "
            "WHERE handler = e.handler AND next_step = e.next_step AND event != ?)) AS g WHERE at IS NOT NULL "
            "AND (status IN (?, ?) OR event = 'gate.close' AND was IN (?, ?) "
            "AND (SELECT json_extract(payload, '$.reason') FROM events WHERE seq = g.seq) = 'lapsed' "
            "AND (handler, next_step, at) NOT IN (SELECT handler, next_step, at FROM p_gate_told)) ORDER BY at",
            handler, USE, USE, *DECIDED, *DECIDED)]

    def _decided(self, status: str, handler: str | None, step: str | None = None) -> list[dict]:
        where = "".join(f" AND {column} = ?" for column, x in (("handler", handler), ("next_step", step)) if x is not None)
        return [_decision(json.loads(gate)) for (gate,) in self._select(
            f"SELECT gate FROM p_gate_events WHERE event = 'gate.decide' AND status = ?{where} ORDER BY seq, n",
            status, *(x for x in (handler, step) if x is not None))]

    def approved(self, *, handler: str | None = None) -> list[dict]:
        """The gate of each approval on record, in order, closed gates included."""
        return self._decided("approved", handler)

    def denied(self, *, handler: str | None = None, step: str | None = None) -> list[dict]:
        """The gate of each denial on record, in order, closed gates included; with `step` alone, on every row."""
        return self._decided("denied", handler, step)

    def rulings(self, *, handler: str | None = None, host: str | None = None) -> list[Ruling]:
        """Every decision on record, in order, closed gates included. `host` takes those of every row of that host, its
        leads' and its ports' among them (`tracks.hostkey`)."""
        where = "".join(f" AND {column} = ?" for column, x in (("handler", handler), ("host", host)) if x is not None)
        return [Ruling(status, by_policy(g := json.loads(gate), actor), _decision(g)) for status, actor, gate in
                self._select(f"SELECT status, actor, gate FROM p_gate_events WHERE event = 'gate.decide'{where} "
                             "ORDER BY seq, n", *(x for x in (handler, host) if x is not None))]

    def decisions(self, status: str, handler: str | None = None) -> list[tuple[int, dict]]:
        """Each opening (`opening`) whose last decision is `status`, closed gates included: its position and the gate as
        that decision left it."""
        return [(n, _decision(json.loads(gate))) for n, (_, left, gate) in self._last(handler) if left == status]

    def decided_under(self, handler: str) -> dict[int, int]:
        """The position of each opening of `handler`'s gates by the position of its last decision."""
        return {seq: n for n, (seq, _, _) in self._last(handler)}

    def approvals(self, handler: str, stage: int) -> list[dict]:
        """The gates of `handler` asked in the stage of marker `stage` whose last decision is an approval, closed ones
        included, but for those of an ask. Of a step asked twice the later opening decides."""
        last = {(g := json.loads(gate))["next_step"]: (at, left, g) for at, (_, left, gate) in self._last(handler)}
        return [g for at, left, g in last.values() if left == "approved" and not g.get("ask")
                and (g["stage"] == stage if lapses_with_stage(g) else at > stage)]

    def _last(self, handler: str | None) -> list[tuple[int, tuple[int, str, str]]]:
        """Each decided opening by position, with its last decision's position and status and the gate as that left it.
        A decision belongs to the newest opening before it, until the gate closes."""
        mine = "" if handler is None else " AND handler = ?"
        at, last = dict[tuple[str, str], int](), dict[int, tuple[int, str, str]]()
        for seq, event, h, step, left, opening, gate in self._select(
                f"SELECT seq, event, handler, next_step, status, opening, gate FROM p_gate_events WHERE event != ?{mine} "
                "ORDER BY seq, n", USE, *(() if handler is None else (handler,))):
            key = (h, step)
            if event == "gate.open":
                if opening == seq:
                    at[key] = seq
            elif event == "gate.close":
                at.pop(key, None)
            elif key in at:
                last[at[key]] = (seq, left, gate)
        return sorted(last.items())

    def accounts_asks(self) -> list[tuple[int, dict]]:
        """Each question for accounts of the run, oldest first, closed ones included: the position of its last opening
        before the answer, and the gate as its decision left it, pending while there is none."""
        at, out = dict[str, int](), dict[int, str]()
        for seq, event, step, gate in self._select(
                "SELECT seq, event, next_step, gate FROM p_gate_events WHERE handler = 'coordinator' AND event != ? "
                "AND json_extract(gate, '$.kind') = ? ORDER BY seq, n", USE, ACCESS):
            if event == "gate.close":
                at.pop(step, None)
                continue
            if event == "gate.open":
                out.pop(at.get(step, 0), None)              # opened again unanswered, with another host
                at[step] = seq
            if step in at:
                out[at[step]] = gate
        return [(n, g) for n, gate in out.items() if accounts_of(g := json.loads(gate))]

    def decision(self, opening: int, status: str) -> dict | None:
        """The gate that the opening at position `opening` opened, as its last decision left it. None unless that
        decision is `status`."""
        got = self._select("SELECT handler FROM p_gate_events WHERE seq = ? AND event = 'gate.open' AND opening = seq",
                           opening)
        return dict(self.decisions(status, got[0][0])).get(opening) if got else None

    def barred(self, handler: str) -> set[str]:
        """The statements the operator denied on `handler`'s gates of `gate_table.ONCE`. Each stays refused on that row for
        good, and no gate opens for it again. A denial of the gate policy is none: the rule it follows refuses for itself."""
        rows = self._select("SELECT gate, actor FROM p_gate_events WHERE handler = ? AND event = 'gate.decide' "
                            "AND status = 'denied' ORDER BY seq, n", handler)
        return {s for gate, actor in rows if (g := json.loads(gate)).get("ask") in TB.ONCE and not by_policy(g, actor)
                for s in (g.get("facts") or {}).get("statements") or ()}

    def single_use(self, handler: str, step: str, ask: str) -> int:
        """How many approvals of the gate as ask `ask` are left: each allows one use, and each `gate.use` takes one."""
        left = 0
        for event, status, gate in self._select("SELECT event, status, gate FROM p_gate_events WHERE handler = ? "
                                                "AND next_step = ? ORDER BY seq, n", handler, step):
            if event == USE:
                left -= left > 0
            elif event == "gate.decide" and status == "approved" and json.loads(gate).get("ask") == ask:
                left += 1
        return left

    def run_approval(self, handler: str, step: str) -> tuple[int, dict]:
        """How many runs the approvals of a pipeline gate still allow, and the facts it was last approved with, which
        name the endpoint set they cover. A new opening lapses what is left, since it asks about its own set."""
        left, facts = 0, {}
        for event, status, gate in self._select("SELECT event, status, gate FROM p_gate_events WHERE handler = ? "
                                                "AND next_step = ? ORDER BY seq, n", handler, step):
            if event == USE:
                left -= left > 0
            elif event == "gate.open":
                left, facts = 0, {}
            elif event == "gate.decide" and status == "approved" and (g := json.loads(gate)).get("ask") == PIPELINE_RUN:
                left, facts = left + 1, dict(g.get("facts") or {})
        return left, facts

    def run_opening(self, handler: str, step: str) -> int | None:
        """The position of a pipeline gate's newest `gate.open`, even one that left a pending gate as it was (unlike
        `opening`). A run's `gate.use` names it, so that it spends no approval of a later opening."""
        got = self._select("SELECT seq FROM p_gate_events WHERE handler = ? AND next_step = ? AND event = 'gate.open' "
                           "ORDER BY seq DESC LIMIT 1", handler, step)
        return got[0][0] if got else None

    def latest(self, handler: str | None = None) -> dict[str, dict]:
        """The gate opened last on each handler, or on `handler` alone, closed ones included. One that closed undecided
        has the status `closed`."""
        mine = "" if handler is None else " AND handler = ?"
        rows = self._select(
            "SELECT o.handler, e.event, e.was, e.gate FROM (SELECT handler, next_step, max(seq) FROM p_gate_events "
            f"WHERE event = 'gate.open'{mine} GROUP BY handler) AS o JOIN p_gate_events AS e "
            "ON e.handler = o.handler AND e.next_step = o.next_step AND e.seq = (SELECT max(seq) FROM p_gate_events "
            "WHERE handler = o.handler AND next_step = o.next_step AND event != ?)",
            *(() if handler is None else (handler,)), USE)
        return {h: {**g, "status": "closed"} if event == "gate.close" and was == "pending" else g
                for h, event, was, gate in rows for g in (json.loads(gate),)}

    def denial_brief(self, st: Mapping[str, Any], si: str) -> str:
        """What a fresh session on row `si` is told of the denials that still bar something: the newest BRIEF_DENIALS,
        newest first, and the count of the rest. No approval reaches it."""
        if si == "coordinator":                  # the run's own gates are no row's
            return ""
        rows = self._select("SELECT event, next_step, ts, gate FROM p_gate_events WHERE handler = ? AND event != ? "
                            "ORDER BY seq, n", si, USE)

        def changes() -> Iterator[tuple[tuple[str, str], dict, str]]:
            was: dict[str, str] = {}
            for event, step, ts, gate in rows:
                if event == "gate.close":
                    was.pop(step, None)
                elif was.get(step) != gate:
                    was[step] = gate
                    yield (si, step), json.loads(gate), ts
        return _brief(st, changes(), self)

    def closed_status(self, scope_item: str, same: Callable[[Mapping[str, Any]], bool]) -> str | None:
        """The status that the last closed gate on `scope_item` that `same` accepts had as it closed: its decision, or
        `pending` for one closed undecided."""
        last, taken = None, None
        for seq, gate in self._select("SELECT seq, gate FROM p_gate_events WHERE handler = ? AND event = 'gate.close' "
                                      "ORDER BY seq, n", scope_item):
            if seq != taken and same(g := json.loads(gate)):
                last, taken = g["status"], seq
        return last

    def decided(self, scope_item: str, same: Callable[[Mapping[str, Any]], bool]) -> bool:
        """Whether a gate on `scope_item` that `same` accepts was closed, decided or not."""
        return self.closed_status(scope_item, same) is not None

    def decided_at(self, handler: str, step: str) -> int | None:
        """The position of the gate's newest decision."""
        got = self._select("SELECT max(seq) FROM p_gate_events WHERE handler = ? AND next_step = ? "
                           "AND event = 'gate.decide'", handler, step)
        return got[0][0] if got else None

    def used_at(self, handler: str, step: str) -> int | None:
        """The position of the gate's newest `gate.use`."""
        got = self._select("SELECT max(seq) FROM p_gate_events WHERE handler = ? AND next_step = ? AND event = ?",
                           handler, step, USE)
        return got[0][0] if got else None

    def decided_by_policy(self, g: Mapping[str, Any]) -> bool:
        """Whether the last decision of decided gate row `g` is the gate policy's (`by_policy`)."""
        got = self._select("SELECT actor FROM p_gate_events WHERE handler = ? AND next_step = ? "
                           "AND event = 'gate.decide' ORDER BY seq DESC LIMIT 1", *identity(g))
        return by_policy(g, got[0][0] if got else None)

    def capability(self, fid: str) -> str | None:
        """`capabilities` of finding `fid` alone."""
        got = self._select(
            "SELECT status FROM p_gate_events WHERE event = 'gate.decide' AND json_extract(gate, '$.kind') = "
            f"'{CAPABILITY}' AND json_extract(gate, '$.facts.{CAPABILITY_FACT}') = ? AND status IN (?, ?) "
            "ORDER BY seq, n LIMIT 1", fid, *DECIDED)
        return got[0][0] if got else None

    def capabilities(self) -> dict[str, str]:
        """The status of the capability decision of each finding. The first one stands: a later one changes nothing."""
        out = dict[str, str]()
        for fid, status in self._select(
                f"SELECT json_extract(gate, '$.facts.{CAPABILITY_FACT}'), status FROM p_gate_events "
                f"WHERE event = 'gate.decide' AND json_extract(gate, '$.kind') = '{CAPABILITY}' AND status IN (?, ?) "
                "ORDER BY seq, n", *DECIDED):
            if isinstance(fid, str):
                out.setdefault(fid, status)
        return out


def opened(store: EventStore) -> list[tuple[dict, int]]:
    """`History.openings` of `store`'s ledger, the snapshot and the history read at one head."""
    with store.pinned():
        return store.projected(HISTORY).openings(store.state)


def recorded[T](store: EventStore, question: Callable[[History], T]) -> T:
    """What `question` asks of the gate history of `store`'s ledger, read at one head."""
    with store.pinned():
        return question(store.projected(HISTORY))
